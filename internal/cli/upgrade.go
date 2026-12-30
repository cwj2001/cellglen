package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

const upgradePreflightCommand = "upgrade preflight"

type upgradeCheck struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Details []string `json:"details,omitempty"`
}

func (c *upgradeCheck) note(status, detail string) {
	if status == "blocker" || c.Status != "blocker" && c.Status != "warning" {
		c.Status = status
	}
	c.Details = append(c.Details, detail)
}

type upgradeReport struct {
	Ready  bool           `json:"ready"`
	Role   string         `json:"role,omitempty"`
	Checks []upgradeCheck `json:"checks"`
}

func runUpgradePreflight(ctx context.Context, args []string, gf globalFlags, out, diag io.Writer) int {
	invalid := func(code, hint string) int {
		return renderProfileResult(out, diag, gf.mode, upgradePreflightCommand, nil, 0, &safeError{Code: code}, hint, 2)
	}
	if checkSubHelp(args) != helpNone {
		return writeHelp(out, upgradePreflightHelp)
	}
	if gf.mode != "table" && gf.mode != "json" {
		return invalid("unsupported_output", "use -o table or -o json")
	}
	f := flags(upgradePreflightCommand)
	dir := f.String("dir", "", "")
	origin := f.String("url", "", "")
	offline := f.Bool("offline", false, "")
	if err := f.Parse(args); err != nil {
		return invalid("invalid_arguments", errorHint(flagParseHint(err)))
	}
	if f.NArg() != 0 {
		return invalid("invalid_arguments", "unexpected positional arguments")
	}
	var badValue bool
	f.Visit(func(f *flag.Flag) { badValue = badValue || f.Value.String() == "" })
	if badValue || *origin != "" && !validOrigin(*origin) {
		return invalid("invalid_arguments", "provide a deployment directory or a valid HTTPS origin")
	}

	var p profile
	var configured bool
	var err error
	if *offline {
		if *origin != "" {
			return invalid("invalid_arguments", "--offline cannot be used with --url")
		}
		if *dir == "" {
			return invalid("invalid_arguments", "--offline requires --dir")
		}
	} else {
		p, configured, err = upgradeProfile(gf, *origin)
		if err != nil {
			return invalid("invalid_profile", errorHint(err))
		}
		if *dir == "" && !configured {
			return invalid("invalid_arguments", "provide --dir, --url, or a client profile")
		}
	}
	var deployment upgradeDeployment
	if *dir != "" {
		deployment, err = readUpgradeDeployment(*dir, *offline)
		if err != nil {
			return invalid("invalid_init_config", errorHint(err))
		}
	}

	report := upgradeReport{Ready: true, Role: deployment.role, Checks: []upgradeCheck{
		{Name: "async_202_queue", Status: "skipped"},
		{Name: "node_custody_and_fences", Status: "skipped"},
		{Name: "persisted_schema_compatibility", Status: "skipped"},
	}}
	if configured {
		management, err := newUpgradeAPI(p, false)
		if err != nil {
			return invalid("invalid_credentials_or_trust", errorHint(err))
		}
		defer closeClient(management.client)
		var role upgradeAPI
		if p.OperatorTLS.CertFile != "" {
			role, err = newUpgradeAPI(p, true)
			if err != nil {
				return invalid("invalid_credentials_or_trust", errorHint(err))
			}
			defer closeClient(role.client)
		}
		inspectUpgradeRemote(ctx, management, role, &report.Checks[0], &report.Checks[1])
	}
	if *dir != "" {
		deployment.inspect(ctx, &report.Checks[2])
	}
	for _, check := range report.Checks {
		report.Ready = report.Ready && check.Status != "blocker"
	}
	return renderUpgradeReport(out, diag, gf.mode, report)
}

func upgradeProfile(gf globalFlags, origin string) (profile, bool, error) {
	path := gf.config
	if path == "" {
		path = os.Getenv("CELLGLEN_CONFIG")
	}
	explicit := path != "" || gf.profile != "" || os.Getenv("CELLGLEN_PROFILE") != ""
	if !explicit {
		defaultPath, err := defaultConfigPath()
		if err == nil {
			if _, err := os.Lstat(defaultPath); !errors.Is(err, os.ErrNotExist) {
				path = defaultPath
			}
		}
		if path == "" {
			return profile{ManagementOrigin: origin, Timeout: 30}, origin != "", nil
		}
	}
	p, err := loadProfile(path, gf.profile)
	if err != nil {
		return profile{}, false, err
	}
	if origin != "" {
		from, fromOK := normalizedOriginKey(p.ManagementOrigin)
		to, toOK := normalizedOriginKey(origin)
		if !fromOK || !toOK || from != to {
			if explicit {
				return profile{}, false, hintErr("--url must match the client profile management origin to use its credentials")
			}
			return profile{ManagementOrigin: origin, Timeout: 30}, true, nil
		}
		p.ManagementOrigin = origin
	}
	return p, true, nil
}

func renderUpgradeReport(out, diag io.Writer, mode string, report upgradeReport) int {
	exit := 0
	r := envelope{SchemaVersion: 1, Command: upgradePreflightCommand, Status: "succeeded", Data: report}
	if !report.Ready {
		exit, r.Status, r.Error = 4, "failed", &safeError{Code: "upgrade_blocked"}
	}
	if mode == "json" {
		return renderEnvelope(out, diag, mode, r, exit)
	}
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "CHECK\tSTATUS\tDETAIL")
	for _, check := range report.Checks {
		fmt.Fprintf(table, "%s\t%s\t%s\n", check.Name, check.Status, strings.Join(check.Details, "; "))
	}
	fmt.Fprintf(table, "Ready: %t\n", report.Ready)
	if err := table.Flush(); err != nil {
		return 1
	}
	if r.Error != nil && writeDiagError(diag, r.Error.Code, "") != nil {
		return 1
	}
	return exit
}

type upgradeAPI struct {
	origin string
	key    string
	client *http.Client
}

func newUpgradeAPI(p profile, role bool) (upgradeAPI, error) {
	api := upgradeAPI{origin: strings.TrimRight(p.ManagementOrigin, "/")}
	if p.CAFile == "" {
		api.client = &http.Client{
			Transport:     &http.Transport{},
			Timeout:       time.Duration(p.Timeout) * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		return api, nil
	}
	authority := "management"
	if role {
		authority = "role"
	} else if p.ManagementKeyFile == "" {
		authority = "data"
	}
	client, key, err := newClient(p, authority)
	if err == nil {
		client.Timeout = time.Duration(p.Timeout) * time.Second
	}
	api.client, api.key = client, key
	return api, err
}

func (a upgradeAPI) get(ctx context.Context, path string, dst any) (http.Header, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.origin+path, nil)
	if err != nil {
		return nil, 0, errors.New("invalid request")
	}
	if a.key != "" {
		req.Header.Set("X-API-KEY", a.key)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, 0, errors.New("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(body) > maxResponse || json.Unmarshal(body, dst) != nil {
		return nil, resp.StatusCode, errors.New("invalid response")
	}
	return resp.Header, resp.StatusCode, nil
}

func inspectUpgradeRemote(ctx context.Context, management, role upgradeAPI, queue, custody *upgradeCheck) {
	queue.Status = "pass"
	count, legacy, err := countUpgradeQueued(ctx, management)
	if err != nil {
		queue.note("blocker", "cannot inspect sandbox queue: "+err.Error())
	}
	if count > 0 {
		queue.note("blocker", fmt.Sprintf("%d queued or starting sandboxes", count))
	}
	if role.client == nil {
		custody.note("skipped", "operator TLS credentials not configured")
		if legacy {
			queue.note("blocker", "controller does not expose queued states and operator TLS credentials are unavailable for backlog checks")
		}
		return
	}
	custody.Status = "pass"
	var nodes []struct {
		ID                string                          `json:"id"`
		LeaseFresh        bool                            `json:"leaseFresh"`
		FencedIncarnation string                          `json:"fencedIncarnation"`
		PendingPolicy     bool                            `json:"pendingPolicy"`
		Conditions        []nodeagent.NodeConditionReport `json:"conditions"`
	}
	if _, _, err := role.get(ctx, "/internal/nodes", &nodes); err != nil || nodes == nil {
		custody.note("blocker", "cannot inspect node custody")
		queue.note("blocker", "cannot discover nodes for backlog checks")
		return
	}
	if legacy {
		queue.note("warning", "controller does not expose queued states; checked the legacy sandbox list and inspecting node backlogs")
	}
	fenced := make(map[string]bool)
	var registry struct {
		Revision *uint64 `json:"revision"`
		Nodes    []struct {
			NodeID            string `json:"nodeId"`
			FencedIncarnation string `json:"fencedIncarnation"`
		} `json:"nodes"`
	}
	if _, status, err := role.get(ctx, "/internal/nodes/registry", &registry); status != http.StatusNotFound {
		if err != nil || registry.Revision == nil {
			custody.note("blocker", "cannot inspect node registry")
		} else {
			for _, node := range registry.Nodes {
				if node.FencedIncarnation != "" {
					fenced[node.NodeID] = true
				}
			}
		}
	}
	for _, node := range nodes {
		if !identifier(node.ID) {
			custody.note("blocker", "invalid node identifier in custody response")
			queue.note("blocker", "cannot discover a node for backlog checks")
			continue
		}
		if !node.LeaseFresh {
			custody.note("blocker", "node "+node.ID+" has a stale lease")
		}
		if node.FencedIncarnation != "" {
			fenced[node.ID] = true
		}
		if node.PendingPolicy {
			custody.note("blocker", "node "+node.ID+" has unfinished policy actions")
		}
		for _, condition := range node.Conditions {
			if condition.Status == nodeagent.ConditionTrue && (condition.Type == nodeagent.NodeConditionHelperDegraded ||
				condition.Type == nodeagent.NodeConditionKVMUnavailable || condition.Type == nodeagent.NodeConditionStorageUnreachable) {
				custody.note("blocker", "node "+node.ID+" reports "+condition.Type)
			}
		}
		count, err := countUpgradeBacklog(ctx, management, node.ID)
		if err != nil {
			queue.note("blocker", "cannot inspect backlog on node "+node.ID+": "+err.Error())
		}
		if count > 0 {
			queue.note("blocker", fmt.Sprintf("node %s has %d unsettled backlog entries", node.ID, count))
		}
	}
	for _, id := range slices.Sorted(maps.Keys(fenced)) {
		if !identifier(id) {
			custody.note("blocker", "invalid fenced node identifier in registry response")
			continue
		}
		custody.note("blocker", "node "+id+" has a fenced incarnation")
	}
}

func countUpgradeQueued(ctx context.Context, api upgradeAPI) (int, bool, error) {
	query := url.Values{"limit": {"100"}, "state": {"queued,starting"}}
	seen := make(map[string]bool)
	count, legacy := 0, false
	for {
		var page []struct {
			State string `json:"state"`
		}
		headers, status, err := api.get(ctx, "/v2/sandboxes?"+query.Encode(), &page)
		if status == http.StatusBadRequest && !legacy && len(seen) == 0 {
			legacy = true
			query.Del("state")
			continue
		}
		if err != nil {
			return count, legacy, err
		}
		if page == nil {
			return count, legacy, errors.New("missing sandbox list")
		}
		for _, sandbox := range page {
			if sandbox.State == "" {
				return count, legacy, errors.New("missing sandbox state")
			}
			if sandbox.State == "queued" || sandbox.State == "starting" {
				count++
			}
		}
		token := headers.Get("X-Next-Token")
		if token == "" {
			return count, legacy, nil
		}
		if seen[token] || len(token) > 4096 {
			return count, legacy, errors.New("invalid sandbox pagination token")
		}
		seen[token] = true
		query.Set("nextToken", token)
	}
}

func countUpgradeBacklog(ctx context.Context, api upgradeAPI, nodeID string) (int, error) {
	query := url.Values{"limit": {"100"}}
	path := "/v1/diagnostics/nodes/" + url.PathEscape(nodeID) + "/backlog?"
	seen := make(map[string]bool)
	count := 0
	for {
		var page struct {
			Backlog      []json.RawMessage `json:"backlog"`
			Availability string            `json:"availability"`
			NextCursor   string            `json:"nextCursor"`
			Truncated    bool              `json:"truncated"`
		}
		if _, _, err := api.get(ctx, path+query.Encode(), &page); err != nil {
			return count, err
		}
		count += len(page.Backlog)
		if page.Availability != "available" {
			return count, errors.New("backlog unavailable")
		}
		if page.NextCursor == "" && !page.Truncated {
			return count, nil
		}
		cursor := page.NextCursor
		if cursor == "" || seen[cursor] || len(cursor) > diagnostics.MaxCursorBytes {
			return count, errors.New("invalid backlog cursor")
		}
		seen[cursor] = true
		query.Set("cursor", cursor)
	}
}
