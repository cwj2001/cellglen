package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/controlstreams"
)

const (
	policyAdminPath    = "/internal/admin/policy"
	policyPublishUsage = "cellglen policy publish --file PATH|- [--scope cluster|node|canary [--node-id ID | --selector KEY=VALUE ...]]"
)

type streamAdminRequest struct {
	command, method, path string
	body                  []byte
	clusterID             string
}

func runPolicyAdmin(ctx context.Context, args []string, input io.Reader, gf globalFlags, out, diag io.Writer) int {
	cmd := "policy"
	fail := func(code, hint string, exit int) int {
		return renderProfileResult(out, diag, gf.mode, cmd, nil, 0, &safeError{Code: code}, hint, exit)
	}
	if len(args) == 0 {
		return fail("invalid_arguments", "usage: cellglen policy publish|rollback|revisions", 2)
	}
	switch args[0] {
	case "publish", "rollback", "revisions":
		cmd += " " + args[0]
	default:
		return fail("unsupported_command", "run 'cellglen policy --help'", 7)
	}
	if gf.mode != "table" && gf.mode != "json" {
		return fail("unsupported_output", "policy commands support -o table or -o json", 2)
	}
	req := streamAdminRequest{command: cmd, method: http.MethodPost, path: policyAdminPath}
	switch args[0] {
	case "publish":
		fs := flags(cmd)
		file := fs.String("file", "", "")
		var kinds, nodeIDs, selectors paths
		fs.Var(&kinds, "scope", "")
		fs.Var(&nodeIDs, "node-id", "")
		fs.Var(&selectors, "selector", "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *file == "" {
			return fail("invalid_arguments", "usage: "+policyPublishUsage, 2)
		}
		scope, err := policyScopeOverride(kinds, nodeIDs, selectors)
		if err != nil {
			return fail("invalid_arguments", errorHint(err), 2)
		}
		req.body, req.clusterID, err = readPolicyDeclaration(*file, input, scope)
		if err != nil {
			return fail("invalid_arguments", errorHint(err), 2)
		}
		defer clear(req.body)
	case "rollback":
		fs := flags(cmd)
		revision := fs.String("revision", "", "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return fail("invalid_arguments", "usage: cellglen policy rollback --revision N", 2)
		}
		n, err := strconv.ParseUint(*revision, 10, 64)
		if err != nil || n == 0 {
			return fail("invalid_arguments", "--revision must be a positive revision number", 2)
		}
		req.path += "/rollback"
		req.body = fmt.Appendf(nil, `{"targetRevision":%d}`, n)
	case "revisions":
		if len(args) != 1 {
			return fail("invalid_arguments", "usage: cellglen policy revisions", 2)
		}
		req.method = http.MethodGet
		req.path += "/revisions"
	}
	return req.run(ctx, func() (profile, error) { return loadProfile(gf.config, gf.profile) }, gf.mode, out, diag)
}

func policyScopeOverride(kinds, nodeIDs, selectors []string) (json.RawMessage, error) {
	if len(kinds) == 0 && len(nodeIDs) == 0 && len(selectors) == 0 {
		return nil, nil
	}
	invalidTarget := hintErr("set exactly one --scope: cluster alone, node with one --node-id, or canary with one or more --selector KEY=VALUE flags")
	if len(kinds) != 1 || len(nodeIDs) > 1 {
		return nil, invalidTarget
	}
	scope := controlstreams.PolicyScope{Kind: controlstreams.ScopeKind(kinds[0])}
	if len(nodeIDs) != 0 {
		scope.NodeID = nodeIDs[0]
	}
	if len(selectors) != 0 {
		scope.Selector = make(map[string]string, len(selectors))
		for _, item := range selectors {
			key, value, ok := strings.Cut(item, "=")
			if !ok || !utf8.ValidString(item) {
				return nil, hintErr("--selector must use KEY=VALUE")
			}
			if _, dup := scope.Selector[key]; dup {
				return nil, hintErr("duplicate --selector key")
			}
			scope.Selector[key] = value
		}
	}
	if !scope.Valid() {
		return nil, invalidTarget
	}
	raw, _ := json.Marshal(scope)
	// Selector keys are also subject to the policy wire grammar (including
	// case-folded duplicate keys and the host-only field deny list).
	if _, err := controlstreams.DecodePolicy(fmt.Appendf(nil, `{"scope":%s}`, raw), true); err != nil {
		return nil, hintErr("scope override contains an invalid selector key")
	}
	return raw, nil
}

func readPolicyDeclaration(file string, input io.Reader, override json.RawMessage) ([]byte, string, error) {
	var raw []byte
	var err error
	if file == "-" {
		if input == nil {
			return nil, "", hintErr("stdin is unavailable")
		}
		raw, err = io.ReadAll(io.LimitReader(input, controlstreams.MaxBytes+1))
	} else {
		path, pathErr := filepath.Abs(file)
		if pathErr != nil {
			return nil, "", hintErr("cannot resolve policy file path")
		}
		raw, err = checkedReadLimit(path, false, controlstreams.MaxBytes)
	}
	if err != nil || len(raw) > controlstreams.MaxBytes {
		clear(raw)
		return nil, "", hintErr("cannot read policy declaration within 2 MiB limit")
	}
	// DecodePolicy checks the wire grammar, including duplicates/host-only
	// fields. Also require exact spelling; encoding/json folds struct keys.
	p, err := controlstreams.DecodePolicy(raw, true)
	var fields map[string]json.RawMessage
	if err != nil || !utf8.Valid(raw) || json.Unmarshal(raw, &fields) != nil ||
		!exactObjectNames(fields, reflect.TypeFor[controlstreams.PolicyBundle](), true) {
		clear(raw)
		return nil, "", hintErr("--file must contain one valid policy bundle JSON object")
	}
	if p.SchemaVersion != 1 || p.ClusterID == "" || (override == nil && !p.Scope.Valid()) ||
		fields["revision"] != nil || fields["parentRevision"] != nil || fields["rollbackToRevision"] != nil || fields["issuedAt"] != nil {
		clear(raw)
		return nil, "", hintErr("declare schemaVersion 1, clusterId, and a valid scope (or use --scope); omit revision, parentRevision, rollbackToRevision, and issuedAt")
	}
	if override != nil {
		// Replace scope as a unit without re-encoding the other fields from
		// Go values, which could erase explicitly empty lists and nulls.
		fields["scope"] = override
		body, err := json.Marshal(fields)
		clear(raw)
		if err != nil || len(body) > controlstreams.MaxBytes {
			clear(body)
			return nil, "", hintErr("policy declaration with scope override exceeds the 2 MiB limit")
		}
		raw = body
	}
	return raw, p.ClusterID, nil
}

func (q streamAdminRequest) run(ctx context.Context, getProfile func() (profile, error), mode string, out, diag io.Writer) int {
	emit := func(data any, status int, failure *safeError, hint string, exit int) int {
		return renderProfileResult(out, diag, mode, q.command, data, status, failure, hint, exit)
	}
	p, err := getProfile()
	if err != nil {
		return emit(nil, 0, &safeError{Code: "invalid_profile"}, errorHint(err), 2)
	}
	if q.clusterID != "" && q.clusterID != p.ClusterID {
		return emit(nil, 0, &safeError{Code: "invalid_arguments"}, "policy clusterId must match the selected profile", 2)
	}
	// Select one credential before making the request. A refusal must not turn
	// a mutation into a second request made with a different authority.
	authority := "management"
	if p.ManagementKeyFile == "" {
		switch {
		case q.command == "secret rewrap":
			return emit(nil, 0, &safeError{Code: "invalid_credentials_or_trust"}, "secret rewrap requires managementKeyFile in the profile", 2)
		case p.OperatorTLS.CertFile == "":
			return emit(nil, 0, &safeError{Code: "invalid_credentials_or_trust"}, "policy requires managementKeyFile or operatorTLS in the profile", 2)
		default:
			authority = "role"
		}
	}
	data, _, status, failure, hint, exit := requestProfileJSON(ctx, p, authority, q.method, q.path, q.body, q.decodeReply, nil)
	return emit(data, status, failure, hint, exit)
}

type policyMutationResult struct {
	Revision        uint64 `json:"revision"`
	EffectiveDigest string `json:"effectiveDigest"`
}

type policyRevisionRow struct {
	Revision       uint64                     `json:"revision"`
	ParentRevision uint64                     `json:"parentRevision"`
	IssuedAt       time.Time                  `json:"issuedAt"`
	Scope          controlstreams.PolicyScope `json:"scope"`
	Digest         string                     `json:"digest"`
}

type policyRevisionsResult struct {
	Revisions []policyRevisionRow                 `json:"revisions"`
	Nodes     map[string]controlstreams.PolicyACK `json:"nodes"`
}

type secretRewrapResult struct {
	Rewrapped int `json:"rewrapped"`
}

func (q streamAdminRequest) decodeReply(status int, raw []byte) (any, error) {
	switch q.command {
	case "policy publish", "policy rollback":
		var result policyMutationResult
		if status == http.StatusCreated && json.Unmarshal(raw, &result) == nil && result.Revision > 0 && result.EffectiveDigest != "" {
			return result, nil
		}
	case "policy revisions":
		var result policyRevisionsResult
		if status == http.StatusOK && json.Unmarshal(raw, &result) == nil && result.Revisions != nil && result.Nodes != nil {
			return result, nil
		}
	case "secret rewrap":
		result := secretRewrapResult{Rewrapped: -1}
		if status == http.StatusOK && json.Unmarshal(raw, &result) == nil && result.Rewrapped >= 0 {
			return result, nil
		}
	}
	return nil, errInput
}

func renderStreamAdminTable(out io.Writer, data any) error {
	if result, ok := data.(secretRewrapResult); ok {
		_, err := fmt.Fprintf(out, "REWRAPPED\n%d\n", result.Rewrapped)
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	switch result := data.(type) {
	case policyMutationResult:
		fmt.Fprintln(tw, "REVISION\tEFFECTIVE DIGEST")
		fmt.Fprintf(tw, "%d\t%s\n", result.Revision, adminTableText(result.EffectiveDigest))
	case policyRevisionsResult:
		fmt.Fprintln(tw, "REVISION\tPARENT REVISION\tISSUED AT\tSCOPE\tTARGET\tDIGEST")
		for _, row := range result.Revisions {
			target := orDash(row.Scope.NodeID)
			if row.Scope.Kind == controlstreams.ScopeCanary {
				var labels []string
				for _, key := range slices.Sorted(maps.Keys(row.Scope.Selector)) {
					labels = append(labels, strconv.Quote(key)+"="+strconv.Quote(row.Scope.Selector[key]))
				}
				target = strings.Join(labels, ",")
			}
			fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%s\t%s\n", row.Revision, row.ParentRevision, row.IssuedAt.Format(time.RFC3339Nano),
				adminTableText(string(row.Scope.Kind)), adminTableText(target), adminTableText(row.Digest))
		}
		if _, err := fmt.Fprintln(tw, "\nNODE\tREVISION\tAPPLIED REVISION\tSTATUS\tREASON"); err != nil {
			return err
		}
		for _, id := range slices.Sorted(maps.Keys(result.Nodes)) {
			ack := result.Nodes[id]
			reason := "-"
			if ack.Reason != "" {
				reason = strconv.Quote(ack.Reason)
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\n", adminTableText(id), ack.Revision, ack.AppliedRevision, adminTableText(ack.Status), reason)
		}
	}
	return tw.Flush()
}

func adminTableText(value string) string {
	if strings.ContainsFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(value)
	}
	return value
}
