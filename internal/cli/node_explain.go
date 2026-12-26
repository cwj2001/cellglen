package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
)

const notReported = "not-reported"

// These optional fields describe effective node revisions, not the controller's
// desired policy CAS revision or a published bundle the node has not applied.
type nodeStreamReport struct {
	Revision       uint64 `json:"revision,omitempty"`
	RevisionStatus string `json:"revisionStatus"`
	LKGRevision    uint64 `json:"lkgRevision,omitempty"`
	LKGStatus      string `json:"lkgStatus"`
}

func (r nodeStreamReport) reported() bool {
	return r.Revision != 0 || r.LKGRevision != 0 || r.LKGStatus != notReported
}

func (r nodeStreamReport) summary() nodeStreamReport {
	r.RevisionStatus = notReported
	if r.Revision != 0 {
		r.RevisionStatus = "reported"
	}
	switch r.LKGStatus {
	case "applied", "rejected_lkg", "disconnected_lkg":
	default:
		r.LKGStatus = notReported
	}
	return r
}

type nodeStreamReports struct {
	Stream1 nodeStreamReport `json:"stream1"`
	Stream2 nodeStreamReport `json:"stream2"`
}

type nodeReportedCapacity struct {
	MaxInstances     *int    `json:"maxInstances"`
	CPUCapacityMilli *int64  `json:"cpuCapacityMilli"`
	MemoryPoolBytes  *uint64 `json:"memoryPoolBytes"`
}

type nodeObservedPolicy struct {
	Revision     uint64 `json:"revision"`
	MaxInstances int    `json:"maxInstances"`
	MaxSnapshots int    `json:"maxSnapshots"`
}

type nodeRuntimeView struct {
	nodeWaitView
	nodeStreamReports
	nodeReportedCapacity
	AppliedPolicy        *nodeObservedPolicy          `json:"appliedPolicy"`
	Conditions           []server.NodeConditionSignal `json:"conditions"`
	TieredDemotionSource string                       `json:"tieredDemotionSource"`
}

type nodeCustodyBlockers struct {
	Fenced          *bool `json:"fenced"`
	Draining        *bool `json:"draining"`
	HelperDegraded  *bool `json:"helperDegraded"`
	KVMUnavailable  *bool `json:"kvmUnavailable"`
	DiskLimitShrank *bool `json:"diskLimitShrank"`
}

type nodeRuntimeSummary struct {
	State                string                       `json:"state"`
	LeaseFresh           *bool                        `json:"leaseFresh"`
	ActiveInstances      *int                         `json:"activeInstances"`
	PolicyApplied        *bool                        `json:"policyApplied"`
	AppliedPolicy        *nodeObservedPolicy          `json:"appliedPolicy"`
	Conditions           []server.NodeConditionSignal `json:"conditions"`
	CustodyBlockers      nodeCustodyBlockers          `json:"custodyBlockers"`
	TieredDemotionSource string                       `json:"tieredDemotionSource"`
	nodeStreamReports
	nodeReportedCapacity
}

func explainNodeRuntime(n nodeRuntimeView) nodeRuntimeSummary {
	s := nodeRuntimeSummary{
		State: notReported, LeaseFresh: n.freshLease(), PolicyApplied: n.PolicyApplied, TieredDemotionSource: notReported,
		nodeStreamReports:    nodeStreamReports{n.Stream1.summary(), n.Stream2.summary()},
		nodeReportedCapacity: n.nodeReportedCapacity,
	}
	if n.AppliedPolicy != nil && n.AppliedPolicy.Revision != 0 {
		s.AppliedPolicy = n.AppliedPolicy
	}
	switch n.TieredDemotionSource {
	case nodeagent.TieredDemotionFile, nodeagent.TieredDemotionPersisted:
		s.TieredDemotionSource = n.TieredDemotionSource
	}
	if n.ActiveInstances != nil && *n.ActiveInstances >= 0 {
		s.ActiveInstances = n.ActiveInstances
	}
	s.CustodyBlockers.Fenced = n.Fenced
	switch n.State {
	case core.NodeReady, core.NodeDraining, core.NodeJoining:
		s.State = n.State
		s.CustodyBlockers.Draining = new(n.State == core.NodeDraining)
	}
	if n.Conditions != nil {
		s.Conditions = server.SummarizeNodeConditions(n.Conditions)
		// A supplied empty report clears prior conditions. A missing report
		// is different: it cannot establish that a blocker is clear.
		clear := new(false)
		s.CustodyBlockers.HelperDegraded = clear
		s.CustodyBlockers.KVMUnavailable = clear
		s.CustodyBlockers.DiskLimitShrank = clear
		for _, c := range s.Conditions {
			switch c.Type {
			case server.NodeConditionHelperDegraded:
				if c.Status == server.ConditionUnknown {
					s.CustodyBlockers.HelperDegraded = nil
				} else {
					s.CustodyBlockers.HelperDegraded = new(c.Status == server.ConditionTrue)
				}
			case server.NodeConditionKVMUnavailable:
				// Admission fails closed on Unknown KVM health, too.
				s.CustodyBlockers.KVMUnavailable = new(c.Status != server.ConditionFalse)
			case server.NodeConditionDiskPressure:
				switch {
				case c.Status == server.ConditionFalse, c.Status == server.ConditionTrue && c.Reason == "HighDiskUtilization":
					s.CustodyBlockers.DiskLimitShrank = clear
				case c.Status == server.ConditionTrue && c.Reason == "DiskLimitShrank":
					s.CustodyBlockers.DiskLimitShrank = new(true)
				default:
					s.CustodyBlockers.DiskLimitShrank = nil
				}
			}
		}
	}
	return s
}

type nodeExplainPolicy struct {
	State        string `json:"state"`
	Revision     uint64 `json:"revision"`
	MaxInstances int    `json:"maxInstances"`
	MaxSnapshots int    `json:"maxSnapshots"`
}

type nodeExplanation struct {
	NodeID        string             `json:"nodeId"`
	DesiredPolicy nodeExplainPolicy  `json:"desiredPolicy"`
	Observed      nodeRuntimeSummary `json:"observed"`
}

func parseNodeExplainArgs(args []string) (string, bool, error) {
	usage := "usage: cellglen node explain NODE_ID [--json]"
	if len(args) == 0 || !registryName(args[0], 64) {
		return "", false, hintErr(usage)
	}
	f := flags("node explain")
	asJSON := f.Bool("json", false, "")
	if err := f.Parse(args[1:]); err != nil {
		return "", *asJSON, flagParseHint(err)
	}
	if f.NArg() != 0 {
		return "", *asJSON, hintErr(usage)
	}
	return args[0], *asJSON, nil
}

func runNodeExplain(ctx context.Context, id string, p profile) (envelope, string, int) {
	const command = "node explain"
	result := envelope{SchemaVersion: 1, Command: command, Status: "succeeded"}
	fail := func(code, hint string, status, exit int) (envelope, string, int) {
		result.Status, result.Error, result.HTTPStatus = "failed", &safeError{Code: code}, status
		return result, hint, exit
	}
	client, _, err := newClient(p, "role")
	if err != nil {
		return fail("invalid_credentials_or_trust", errorHint(err), 0, 2)
	}
	defer closeClient(client)

	base := strings.TrimRight(p.ManagementOrigin, "/")
	var desired struct {
		nodePolicySnapshot
		nodeStreamReports
	}
	status, err := readNodeSummary(ctx, client, base+"/internal/nodes/"+url.PathEscape(id)+"/policy", maxResponse, &desired)
	if status != http.StatusOK || err != nil {
		code, exit := nodeSummaryError(status)
		return fail(code, "could not read desired node policy", status, exit)
	}
	if desired.ID != id || desired.Incarnation == "" || desired.Revision == 0 || desired.MaxInstances <= 0 || desired.MaxSnapshots <= 0 ||
		desired.State != core.NodeReady && desired.State != core.NodeDraining && desired.State != core.NodeJoining {
		return fail("invalid_protocol_response", "could not read desired node policy", status, 8)
	}

	var nodes []nodeRuntimeView
	status, err = readNodeSummary(ctx, client, base+"/internal/nodes", maxResponse, &nodes)
	if status != http.StatusOK || err != nil {
		code, exit := nodeSummaryError(status)
		return fail(code, "could not read node observations", status, exit)
	}
	for _, n := range nodes {
		if n.ID != id {
			continue
		}
		if n.Incarnation != desired.Incarnation {
			return fail("node_observation_changed", "node incarnation changed between policy and observation reads; retry", http.StatusConflict, 5)
		}
		observed := explainNodeRuntime(n)
		if desired.State == core.NodeDraining {
			observed.CustodyBlockers.Draining = new(true)
		}
		// Controllers may publish per-node Stream acknowledgements on either
		// the observation or the policy view. Prefer a report from the observation.
		if !observed.Stream1.reported() {
			observed.Stream1 = desired.Stream1.summary()
		}
		if !observed.Stream2.reported() {
			observed.Stream2 = desired.Stream2.summary()
		}
		result.HTTPStatus = status
		result.Data = nodeExplanation{id, nodeExplainPolicy{desired.State, desired.Revision, desired.MaxInstances, desired.MaxSnapshots}, observed}
		return result, "", 0
	}
	return fail("node_observation_changed", "node disappeared between policy and observation reads; retry", http.StatusConflict, 5)
}

func readNodeSummary(ctx context.Context, client *http.Client, target string, limit int64, dst any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return resp.StatusCode, err
	}
	if int64(len(b)) > limit {
		return resp.StatusCode, errInput
	}
	return resp.StatusCode, json.Unmarshal(b, dst)
}

func nodeSummaryError(status int) (string, int) {
	switch {
	case status == 0:
		return "observation_unavailable", 8
	case status == http.StatusOK:
		return "invalid_response", 8
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "authorization_denied", 3
	case status >= 300 && status < 400:
		return "redirect_refused", 5
	default:
		return "remote_refusal", refusal(status)
	}
}

func reportBool(value *bool) string {
	if value == nil {
		return notReported
	}
	return strconv.FormatBool(*value)
}

func reportCount[T int | int64 | uint64](value *T) string {
	if value == nil {
		return notReported
	}
	return fmt.Sprint(*value)
}

func reportRevision(revision uint64) string {
	if revision == 0 {
		return notReported
	}
	return strconv.FormatUint(revision, 10)
}

func renderNodeExplainTable(out io.Writer, data any) (bool, error) {
	s, ok := data.(nodeExplanation)
	if !ok {
		return false, nil
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	policy, observed := s.DesiredPolicy, s.Observed
	fmt.Fprintln(w, "FIELD\tVALUE")
	fmt.Fprintln(w, "Node\t"+s.NodeID)
	fmt.Fprintf(w, "Desired policy\t%s (rev %d; max instances %d, max snapshots %d)\n", policy.State, policy.Revision, policy.MaxInstances, policy.MaxSnapshots)
	fmt.Fprintf(w, "Observation\t%s (fresh lease: %s, desired policy applied: %s, active: %s)\n",
		observed.State, reportBool(observed.LeaseFresh), reportBool(observed.PolicyApplied), reportCount(observed.ActiveInstances))
	applied := notReported
	if p := observed.AppliedPolicy; p != nil {
		applied = fmt.Sprintf("rev %d (max instances %d, max snapshots %d)", p.Revision, p.MaxInstances, p.MaxSnapshots)
	}
	fmt.Fprintln(w, "Last applied policy\t"+applied)
	fmt.Fprintf(w, "Capacity\tCPU millicores: %s, memory pool bytes: %s\n", reportCount(observed.CPUCapacityMilli), reportCount(observed.MemoryPoolBytes))
	fmt.Fprintln(w, "Tiered demotion source\t"+observed.TieredDemotionSource)
	for i, stream := range []nodeStreamReport{observed.Stream1, observed.Stream2} {
		fmt.Fprintf(w, "Stream %d\trevision: %s, LKG revision: %s, LKG status: %s\n", i+1, reportRevision(stream.Revision), reportRevision(stream.LKGRevision), stream.LKGStatus)
	}
	conditions := make([]string, 0, len(observed.Conditions))
	for _, c := range observed.Conditions {
		text := string(c.Type) + "=" + string(c.Status)
		if c.Reason != "" {
			text += " (" + c.Reason + ")"
		}
		conditions = append(conditions, text)
	}
	conditionText := strings.Join(conditions, ", ")
	if observed.Conditions == nil {
		conditionText = notReported
	} else if len(conditions) == 0 {
		conditionText = "none"
	}
	fmt.Fprintln(w, "Conditions\t"+conditionText)
	b := observed.CustodyBlockers
	fmt.Fprintf(w, "Custody blockers\tfenced=%s, draining=%s, helperDegraded=%s, kvmUnavailable=%s, diskLimitShrank=%s\n",
		reportBool(b.Fenced), reportBool(b.Draining), reportBool(b.HelperDegraded), reportBool(b.KVMUnavailable), reportBool(b.DiskLimitShrank))
	return true, w.Flush()
}
