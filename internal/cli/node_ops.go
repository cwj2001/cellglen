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
	"strings"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/store"
)

const nodeHelp = `Usage: cellglen node SUBCOMMAND

Inspect cluster nodes, desired node policy, and perform audited node
maintenance actions using controller-role mTLS credentials.

Subcommands:
  node list
  node policy get ID
  node drain ID [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]
  node ready ID [--reason TEXT] [--action-id ID] [--incarnation STR --expected-revision N --max-instances N --max-snapshots N] [--receipt NEW_FILE]
  node action ACTION_ID

Notes:
  - When --incarnation/--expected-revision/--max-instances/--max-snapshots are
    omitted, drain/ready first reads GET /internal/nodes/ID/policy to obtain
    the current CAS tuple before submitting the 5-field policy action.
  - --reason is recorded locally in the private operation receipt and CLI
    output only; it is never sent in the strict 5-field wire action payload.
  - On UNKNOWN (exit 6), inspect the exact action ID with: cellglen node action ACTION_ID
`

const checkpointHelp = `Usage: cellglen checkpoint SUBCOMMAND

Publish local snapshots to the configured shared checkpoint backend, inspect
published checkpoint descriptors, and restore sandboxes from shared checkpoints.

Subcommands:
  checkpoint publish SNAPSHOT_ID [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]
  checkpoint get CHECKPOINT_ID --manifest-sha256 HEX [--node ID]
  checkpoint restore CHECKPOINT_ID [--manifest-sha256 HEX] [--template ID] [--node ID] [--timeout N] [--storage-mode none|binding] [--storage-binding ID] [--credential NAME] [--operation-id ID] [--request-file FILE] [--receipt NEW_FILE]
`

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

	if err := f.Parse(args[1:]); err != nil {
		return o, helpNone, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return o, helpNone, hintErr("unexpected positional arguments for node " + verb)
	}
	supplied := map[string]bool{}
	f.Visit(func(v *flag.Flag) { supplied[v.Name] = true })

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
			r := envelope{SchemaVersion: 1, Command: opts.command, Status: "failed", HTTPStatus: resp.StatusCode, Error: &safeError{"authorization_denied"}}
			return r, "", 3
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			r := envelope{SchemaVersion: 1, Command: opts.command, Status: "failed", HTTPStatus: resp.StatusCode, Error: &safeError{"redirect_refused"}}
			return r, "", 5
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			r := envelope{SchemaVersion: 1, Command: opts.command, Status: "failed", HTTPStatus: resp.StatusCode, Error: &safeError{"remote_refusal"}}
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
		result.Error = &safeError{code}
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
		result.Error = &safeError{"interrupted_before_dispatch"}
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
		result.Error = &safeError{"authorization_denied"}
		_ = record(receipt, result)
		return result, "", 3
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		result.Status = "failed"
		result.Error = &safeError{"redirect_refused"}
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
		result.Error = &safeError{"remote_refusal"}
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
		result.Error = &safeError{"local_evidence_failed"}
		return result, "", 1
	}
	return result, "", 0
}
