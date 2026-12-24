package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/store"
)

const nodeHelp = `Usage: cellglen node SUBCOMMAND

Inspect cluster nodes, desired node policy, and perform audited node
maintenance actions using controller-role mTLS credentials.

Subcommands:
  node list
  node sandboxes ID
  node policy get ID
  node drain ID [--grace-period DURATION] [--max-unavailable N] [--max-unavailable-percent N] [--dry-run] [--json]
  node drain ID [--reason TEXT] [--wait] [--wait-timeout DURATION] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]
  node ready ID [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]
  node action ACTION_ID
` + nodeRegistryHelp + `

Notes:
  - Use the node's revision from 'node registry' for label, taints, and
    remove, not the directory revision or policy revision.
  - Active drain uses the management API. Operator profiles keep bare drain
    policy-only; use --dry-run to preview or --max-unavailable N to evict.
  - When --incarnation/--expected-revision/--max-instances/--max-snapshots are
    omitted, drain/ready first reads GET /internal/nodes/ID/policy to obtain
    the current CAS tuple before submitting the 5-field policy action.
  - --reason is recorded locally in the private operation receipt and CLI
    output only; it is never sent in the strict 5-field wire action payload.
  - On UNKNOWN (exit 6), inspect the exact action ID with: cellglen node action ACTION_ID
`

var drainWaitPollInterval = time.Second

type nodeStateOptions struct {
	command          string
	nodeID           string
	verb             string // "drain" or "ready"
	targetState      string // "draining" or "ready"
	actionID         string
	incarnation      string
	expectedRevision uint64
	maxInstances     int
	maxSnapshots     int
	explicitCAS      bool
	reason           string
	receipt          string
	wait             bool
	waitTimeout      time.Duration
	drain            *activeDrainRequest
	bare             bool
	json             bool
}

type activeDrainRequest struct {
	GraceSeconds int64 `json:"gracePeriodSeconds"`
	Count        int   `json:"maxUnavailable"`
	Percent      int   `json:"maxUnavailablePercent"`
	DryRun       bool  `json:"dryRun"`
}

func (d *activeDrainRequest) setGrace(value string) error {
	if _, err := strconv.ParseUint(value, 10, 64); err == nil {
		value += "s"
	}
	grace, err := time.ParseDuration(value)
	if err != nil || grace < 0 || grace%time.Second != 0 {
		return errInput
	}
	d.GraceSeconds = int64(grace / time.Second)
	return nil
}

func clusterEventsPath(args []string) (string, bool, error) {
	f := flags("cluster events")
	node := f.String("node", "", "")
	limit := f.Int("limit", 100, "")
	f.Uint64("after", 0, "")
	asJSON := f.Bool("json", false, "")
	if err := f.Parse(args); err != nil {
		return "", *asJSON, flagParseHint(err)
	}
	if f.NArg() != 0 || *limit < 1 || *limit > 1000 || *node != "" && !registryName(*node, 64) {
		return "", *asJSON, hintErr("usage: cellglen cluster events [--node ID] [--limit 1..1000] [--after SEQUENCE]")
	}
	q := url.Values{}
	f.Visit(func(v *flag.Flag) {
		if v.Name != "json" {
			q.Set(v.Name, v.Value.String())
		}
	})
	if q.Has("node") && *node == "" {
		return "", *asJSON, hintErr("--node requires a node ID")
	}
	path := "/v2/cluster/events"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return path, *asJSON, nil
}

type nodePolicySnapshot struct {
	ID           string `json:"id"`
	Incarnation  string `json:"incarnation"`
	Revision     uint64 `json:"revision"`
	State        string `json:"state"`
	MaxInstances int    `json:"maxInstances"`
	MaxSnapshots int    `json:"maxSnapshots"`
}

type nodePolicyActionBody struct {
	ActionID         string `json:"actionId"`
	Incarnation      string `json:"incarnation"`
	ExpectedRevision uint64 `json:"expectedRevision"`
	MaxInstances     int    `json:"maxInstances"`
	MaxSnapshots     int    `json:"maxSnapshots"`
}

func validReason(s string) bool {
	if len(s) > 256 || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsAny(s, "\x00\r\n")
}

func parseNodeStateArgs(verb string, args []string) (nodeStateOptions, helpKind, error) {
	var o nodeStateOptions
	o.verb = verb
	o.command = "node " + verb
	if verb == "drain" {
		o.targetState = "draining"
	} else {
		o.targetState = "ready"
	}
	if hk := checkSubHelp(args); hk != helpNone {
		return o, hk, nil
	}
	if len(args) == 0 || !identifier(args[0]) {
		return o, helpNone, hintErr("usage: cellglen node " + verb + " NODE_ID [--reason TEXT]")
	}
	o.nodeID = args[0]

	f := flags(o.command)
	actionID := f.String("action-id", "", "")
	incarnation := f.String("incarnation", "", "")
	expectedRev := f.Uint64("expected-revision", 0, "")
	maxInstances := f.Int("max-instances", 0, "")
	maxSnapshots := f.Int("max-snapshots", 0, "")
	reason := f.String("reason", "", "")
	receipt := f.String("receipt", "", "")
	wait := f.Bool("wait", false, "")
	waitTimeout := f.Duration("wait-timeout", 5*time.Minute, "")
	var drain activeDrainRequest
	if verb == "drain" {
		f.Func("grace-period", "", drain.setGrace)
		f.IntVar(&drain.Count, "max-unavailable", 0, "")
		f.IntVar(&drain.Percent, "max-unavailable-percent", 0, "")
		f.BoolVar(&drain.DryRun, "dry-run", false, "")
		f.BoolVar(&o.json, "json", false, "")
	}

	if err := f.Parse(args[1:]); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional arguments for node " + verb)
	}
	supplied := map[string]bool{}
	f.Visit(func(v *flag.Flag) { supplied[v.Name] = true })
	if verb == "drain" {
		var active, policy bool
		for name := range supplied {
			switch name {
			case "grace-period", "max-unavailable", "max-unavailable-percent", "dry-run":
				active = true
			case "json":
			default:
				policy = true
			}
		}
		if active && policy {
			return o, helpNone, hintErr("active eviction and policy-only drain flags cannot be combined")
		}
		if !policy {
			if !registryName(o.nodeID, 64) {
				return o, helpNone, hintErr("invalid node ID")
			}
			if !supplied["max-unavailable"] && !supplied["max-unavailable-percent"] {
				drain.Count = 1
			}
			if drain.Count < 0 || drain.Percent < 0 || drain.Percent > 100 {
				return o, helpNone, hintErr("--max-unavailable must be non-negative and --max-unavailable-percent must be 0..100")
			}
			o.drain, o.bare = &drain, !active
			return o, helpNone, nil
		}
	}

	if (supplied["wait"] || supplied["wait-timeout"]) && verb != "drain" {
		return o, helpNone, hintErr("--wait and --wait-timeout are only supported for 'node drain'")
	}
	if supplied["wait-timeout"] && !*wait {
		return o, helpNone, hintErr("--wait-timeout requires --wait")
	}
	if *wait && (*waitTimeout < 50*time.Millisecond || *waitTimeout > 24*time.Hour) {
		return o, helpNone, hintErr("--wait-timeout must be between 50ms and 24h")
	}

	if supplied["action-id"] && !store.ValidNodePolicyActionID(*actionID) {
		return o, helpNone, hintErr("invalid --action-id value")
	}
	if !validReason(*reason) {
		return o, helpNone, hintErr("invalid --reason value")
	}

	casCount := 0
	for _, k := range []string{"incarnation", "expected-revision", "max-instances", "max-snapshots"} {
		if supplied[k] {
			casCount++
		}
	}
	if casCount != 0 && casCount != 4 {
		return o, helpNone, hintErr("explicit CAS requires all four flags: --incarnation, --expected-revision, --max-instances, --max-snapshots")
	}
	if casCount == 4 {
		if *incarnation == "" || !utf8.ValidString(*incarnation) || strings.ContainsRune(*incarnation, 0) ||
			*expectedRev == 0 || *expectedRev > math.MaxInt64 ||
			*maxInstances <= 0 || *maxInstances > math.MaxInt32 ||
			*maxSnapshots <= 0 || *maxSnapshots > math.MaxInt32 {
			return o, helpNone, hintErr("invalid explicit CAS parameter value")
		}
		o.explicitCAS = true
		o.incarnation = *incarnation
		o.expectedRevision = *expectedRev
		o.maxInstances = *maxInstances
		o.maxSnapshots = *maxSnapshots
	}
	o.actionID = *actionID
	o.reason = *reason
	o.receipt = *receipt
	o.wait = *wait
	o.waitTimeout = *waitTimeout
	return o, helpNone, nil
}

func runNodeStateAction(ctx context.Context, opts nodeStateOptions, p profile, diag io.Writer) (envelope, string, int) {
	if ctx.Err() != nil {
		r, exit := failed(opts.command, "interrupted_before_dispatch", 130)
		return r, "", exit
	}
	client, _, e := newClient(p, "role")
	if e != nil {
		r, exit := failed(opts.command, "invalid_credentials_or_trust", 2)
		return r, errorHint(e), exit
	}
	defer closeClient(client)

	incarnation := opts.incarnation
	expectedRev := opts.expectedRevision
	maxInstances := opts.maxInstances
	maxSnapshots := opts.maxSnapshots

	if !opts.explicitCAS {
		policyPath := "/internal/nodes/" + url.PathEscape(opts.nodeID) + "/policy"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.ManagementOrigin, "/")+policyPath, nil)
		if err != nil {
			r, exit := failed(opts.command, "invalid_request", 2)
			return r, "", exit
		}
		resp, err := client.Do(req)
		if err != nil {
			r, exit := failed(opts.command, "observation_unavailable", 8)
			return r, "", exit
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
		resp.Body.Close()
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			r := envelope{SchemaVersion: 1, Command: opts.command, Status: "failed", HTTPStatus: resp.StatusCode, Error: &safeError{Code: "authorization_denied"}}
			return r, "", 3
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			r := envelope{SchemaVersion: 1, Command: opts.command, Status: "failed", HTTPStatus: resp.StatusCode, Error: &safeError{Code: "redirect_refused"}}
			return r, "", 5
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			r := envelope{SchemaVersion: 1, Command: opts.command, Status: "failed", HTTPStatus: resp.StatusCode, Error: &safeError{Code: "remote_refusal"}}
			return r, "", refusal(resp.StatusCode)
		}
		if readErr != nil || len(b) > maxResponse {
			r, exit := failed(opts.command, "invalid_response", 8)
			return r, "", exit
		}
		var snap nodePolicySnapshot
		if json.Unmarshal(b, &snap) != nil || snap.ID != opts.nodeID || snap.Incarnation == "" ||
			snap.Revision == 0 || snap.Revision > math.MaxInt64 ||
			snap.MaxInstances <= 0 || snap.MaxInstances > math.MaxInt32 ||
			snap.MaxSnapshots <= 0 || snap.MaxSnapshots > math.MaxInt32 {
			r, exit := failed(opts.command, "invalid_protocol_response", 8)
			return r, "", exit
		}
		incarnation = snap.Incarnation
		expectedRev = snap.Revision
		maxInstances = snap.MaxInstances
		maxSnapshots = snap.MaxSnapshots
	}

	cliOpID, err := randomID()
	if err != nil {
		r, exit := failed(opts.command, "local_identity_failed", 1)
		return r, "", exit
	}
	actionID := opts.actionID
	if actionID == "" {
		actionID = "act-" + cliOpID
	}

	payload := nodePolicyActionBody{
		ActionID:         actionID,
		Incarnation:      incarnation,
		ExpectedRevision: expectedRev,
		MaxInstances:     maxInstances,
		MaxSnapshots:     maxSnapshots,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		r, exit := failed(opts.command, "encode_failed", 1)
		return r, "", exit
	}
	path := "/internal/nodes/" + url.PathEscape(opts.nodeID) + "/" + opts.verb
	sum := sha256.Sum256(bodyBytes)

	result := envelope{
		SchemaVersion:       1,
		Command:             opts.command,
		CLIOperationID:      cliOpID,
		ProtocolOperationID: actionID,
		Status:              "succeeded",
	}

	op := operation{
		Version:             1,
		CLIOperationID:      cliOpID,
		Command:             opts.command,
		ClusterID:           p.ClusterID,
		ManagementOrigin:    p.ManagementOrigin,
		DataOrigin:          p.DataOrigin,
		Method:              http.MethodPost,
		Path:                path,
		Body:                bodyBytes,
		BodySHA256:          hex.EncodeToString(sum[:]),
		ProtocolOperationID: actionID,
		State:               "dispatch_recorded",
	}
	if opts.reason != "" {
		op.Result = map[string]any{"reason": opts.reason}
	}
	var receipt *os.File
	receipt, result.Receipt, err = newReceipt(op, opts.receipt)
	if err != nil {
		r, exit := failed(opts.command, "receipt_persistence_failed", 2)
		return r, errorHint(err), exit
	}
	defer receipt.Close()
	if _, err = fmt.Fprintf(diag, "CLI operation %s (action %s); receipt %s\n", cliOpID, actionID, result.Receipt); err != nil {
		r, exit := failed(opts.command, "output_failed_before_dispatch", 1)
		return r, "", exit
	}

	unknown := func(code string) (envelope, string, int) {
		result.Status = "unknown"
		result.Error = &safeError{Code: code}
		result.Data = map[string]any{
			"actionId": actionID,
			"nodeId":   opts.nodeID,
			"guidance": "Do not submit a new actionId. Inspect the original decision with: cellglen node action " + actionID,
		}
		_ = record(receipt, map[string]any{"state": "unknown", "httpStatus": result.HTTPStatus, "actionId": actionID})
		return result, "", 6
	}

	if ctx.Err() != nil {
		result.Status = "failed"
		result.Error = &safeError{Code: "interrupted_before_dispatch"}
		_ = record(receipt, result)
		return result, "", 130
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.ManagementOrigin, "/")+path, io.NopCloser(bytes.NewReader(bodyBytes)))
	if err != nil {
		r, exit := failed(opts.command, "invalid_request", 2)
		return r, "", exit
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return unknown("outcome_unknown")
	}
	defer resp.Body.Close()
	result.HTTPStatus = resp.StatusCode

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		result.Status = "failed"
		result.Error = &safeError{Code: "authorization_denied"}
		_ = record(receipt, result)
		return result, "", 3
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		result.Status = "failed"
		result.Error = &safeError{Code: "redirect_refused"}
		_ = record(receipt, result)
		return result, "", 5
	}
	b, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if readErr != nil || len(b) > maxResponse {
		return unknown("response_lost")
	}
	if resp.StatusCode >= 500 {
		return unknown("outcome_unknown")
	}
	if resp.StatusCode != http.StatusNoContent {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return unknown("invalid_protocol_response")
		}
		result.Status = "failed"
		result.Error = &safeError{Code: "remote_refusal"}
		_ = record(receipt, result)
		return result, "", refusal(resp.StatusCode)
	}
	if len(b) != 0 {
		return unknown("invalid_protocol_response")
	}

	outData := map[string]any{
		"actionId":         actionID,
		"nodeId":           opts.nodeID,
		"state":            opts.targetState,
		"incarnation":      incarnation,
		"expectedRevision": expectedRev,
		"maxInstances":     maxInstances,
		"maxSnapshots":     maxSnapshots,
	}
	if opts.reason != "" {
		outData["reason"] = opts.reason
	}
	result.Data = outData
	if record(receipt, result) != nil {
		result.Error = &safeError{Code: "local_evidence_failed"}
		return result, "", 1
	}
	if opts.wait {
		return waitNodeDrained(ctx, client, p.ManagementOrigin, opts, incarnation, result, outData)
	}
	return result, "", 0
}

type nodeWaitView struct {
	ID              string    `json:"id"`
	State           string    `json:"state"`
	Incarnation     string    `json:"incarnation"`
	LeaseFresh      *bool     `json:"leaseFresh"`
	LeaseUntil      time.Time `json:"leaseUntil"`
	ActiveInstances int       `json:"activeInstances"`
}

func waitNodeDrained(ctx context.Context, client *http.Client, origin string, opts nodeStateOptions, incarnation string, result envelope, outData map[string]any) (envelope, string, int) {
	deadline := time.Now().Add(opts.waitTimeout)
	nodesURL := strings.TrimRight(origin, "/") + "/internal/nodes"
	lastActive := -1
	for {
		pollCtx, pollCancel := context.WithDeadline(ctx, deadline)
		req, err := http.NewRequestWithContext(pollCtx, http.MethodGet, nodesURL, nil)
		if err != nil {
			pollCancel()
			result.Status = "failed"
			result.Error = &safeError{Code: "invalid_request"}
			return result, "", 2
		}
		resp, err := client.Do(req)
		if err == nil {
			b, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
			resp.Body.Close()
			pollCancel()
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				outData["drained"] = false
				result.Status = "failed"
				result.HTTPStatus = resp.StatusCode
				result.Error = &safeError{Code: "authorization_denied"}
				return result, "", 3
			}
			if readErr == nil && resp.StatusCode == http.StatusOK && len(b) <= maxResponse {
				var nodes []nodeWaitView
				if json.Unmarshal(b, &nodes) == nil {
					found := false
					for _, n := range nodes {
						if n.ID != opts.nodeID {
							continue
						}
						found = true
						lastActive = n.ActiveInstances
						fresh := !n.LeaseUntil.IsZero() && time.Now().Before(n.LeaseUntil)
						if n.LeaseFresh != nil {
							fresh = *n.LeaseFresh
						}
						outData["activeInstances"] = n.ActiveInstances
						outData["leaseFresh"] = fresh
						if n.State != "" {
							outData["state"] = n.State
						}
						if n.Incarnation != "" && incarnation != "" && n.Incarnation != incarnation {
							outData["drained"] = false
							outData["observedIncarnation"] = n.Incarnation
							result.Status = "failed"
							result.Error = &safeError{Code: "drain_superseded"}
							return result, fmt.Sprintf("node %s incarnation changed (%s -> %s) while waiting for drain", opts.nodeID, incarnation, n.Incarnation), 5
						}
						if n.State != "" && n.State != "draining" {
							outData["drained"] = false
							result.Status = "failed"
							result.Error = &safeError{Code: "drain_superseded"}
							return result, fmt.Sprintf("node %s is no longer draining (current state: %s)", opts.nodeID, n.State), 5
						}
						if !fresh {
							outData["drained"] = false
							result.Status = "failed"
							result.Error = &safeError{Code: "node_offline_while_draining"}
							return result, fmt.Sprintf("node %s is offline (lease expired); if permanently down, evict with 'cellglen cluster node-remove --cluster-dir <dir> --node-id %s --publish --force-offline'", opts.nodeID, opts.nodeID), 8
						}
						if n.State == "draining" && n.ActiveInstances == 0 {
							outData["drained"] = true
							result.Data = outData
							return result, "", 0
						}
						break
					}
					if !found {
						outData["drained"] = false
						result.Status = "failed"
						result.Error = &safeError{Code: "node_not_found_while_draining"}
						return result, fmt.Sprintf("node %s is no longer registered in /internal/nodes", opts.nodeID), 4
					}
				}
			}
		} else {
			pollCancel()
		}
		if ctx.Err() != nil {
			outData["drained"] = false
			result.Status = "failed"
			result.Error = &safeError{Code: "interrupted"}
			return result, "", 130
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			outData["drained"] = false
			result.Status = "failed"
			result.Error = &safeError{Code: "drain_wait_timeout"}
			hint := fmt.Sprintf("node %s is draining but did not reach 0 active sandboxes within %s; inspect with 'cellglen node sandboxes %s'", opts.nodeID, opts.waitTimeout, opts.nodeID)
			if lastActive >= 0 {
				hint = fmt.Sprintf("node %s is draining with %d active sandboxes remaining after %s; inspect with 'cellglen node sandboxes %s'", opts.nodeID, lastActive, opts.waitTimeout, opts.nodeID)
			}
			return result, hint, 8
		}
		sleep := drainWaitPollInterval
		if remaining < sleep {
			sleep = remaining
		}
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			outData["drained"] = false
			result.Status = "failed"
			result.Error = &safeError{Code: "interrupted"}
			return result, "", 130
		case <-timer.C:
		}
	}
}
