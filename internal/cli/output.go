package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
)

func writeDiagError(diag io.Writer, code, hint string) error {
	if hint != "" {
		_, err := fmt.Fprintf(diag, "%s: %s\n", code, hint)
		return err
	}
	_, err := fmt.Fprintln(diag, code)
	return err
}

func (e *safeError) diagnostic(hint string) string {
	if hint == "" {
		hint = e.Hint
	}
	detail := e.Message
	if e.ServerCode != nil {
		code := fmt.Sprint(e.ServerCode)
		if detail == "" {
			detail = code
		} else {
			detail = code + ": " + detail
		}
	}
	if detail == "" {
		return hint
	}
	if hint != "" {
		return detail + "; " + hint
	}
	return detail
}

func renderProfileResult(out, diag io.Writer, mode, command string, data any, status int, failure *safeError, hint string, exit int) int {
	r := envelope{SchemaVersion: 1, Command: command, Status: "succeeded", HTTPStatus: status, Data: data}
	if failure != nil {
		r.Status, r.Data, r.Error = "failed", nil, failure
	}
	return renderEnvelopeHint(out, diag, mode, r, hint, exit)
}

func renderEnvelope(out, diag io.Writer, mode string, r envelope, exit int) int {
	return renderEnvelopeHint(out, diag, mode, r, "", exit)
}

func renderEnvelopeHint(out, diag io.Writer, mode string, r envelope, hint string, exit int) int {
	var e error
	if mode == "json" || mode == "jsonl" {
		e = json.NewEncoder(out).Encode(r)
	} else {
		handled := false
		if r.Status == "succeeded" && r.Error == nil {
			handled, e = renderTableData(out, r.Command, r.Data)
		}
		if !handled && e == nil {
			b, _ := json.Marshal(r.Data)
			_, e = fmt.Fprintf(out, "STATUS\tCLI OPERATION\tOBSERVATION\n%s\t%s\t%s\n", r.Status, r.CLIOperationID, b)
		}
		if e == nil && r.Handle != "" {
			_, e = fmt.Fprintln(out, "Handle:", r.Handle)
		}
		if e == nil && r.Receipt != "" {
			_, e = fmt.Fprintln(out, "Receipt:", r.Receipt)
		}
		if e == nil && r.Error != nil {
			e = writeDiagError(diag, r.Error.Code, r.Error.diagnostic(hint))
		}
	}
	if e != nil {
		if r.Status == "unknown" {
			_, _ = fmt.Fprintln(diag, "Outcome UNKNOWN; original CLI operation:", r.CLIOperationID)
			return 6
		}
		return 1
	}
	return exit
}

// renderTableData renders clean aligned human-readable tables (text/tabwriter)
// for day-to-day operational read commands in default -o table mode.
// Returns (true, err) if handled; (false, nil) to fall back to generic output.
func renderTableData(out io.Writer, command string, data any) (bool, error) {
	switch command {
	case "sandbox list", "node sandboxes":
		return renderSandboxListTable(out, data)
	case "sandbox batch", "sandbox fork-step":
		return true, renderRolloutTable(out, command, data)
	case "snapshot list":
		return renderSnapshotListTable(out, data)
	case "volumes create", "volumes list", "volumes get":
		return renderVolumesTable(out, data)
	case "checkpoint list":
		return renderCheckpointListTable(out, data)
	case "checkpoint gc":
		report, ok := data.(checkpointstore.GCReport)
		if !ok {
			return false, nil
		}
		return true, renderCheckpointGCTable(out, report)
	case "sandbox get":
		return renderSandboxGetTable(out, data)
	case "sandbox inspect":
		return true, renderSandboxInspect(out, data)
	case "template list":
		return renderTemplateListTable(out, data)
	case "template inspect":
		return true, renderTemplateInspect(out, data.(templateInspectResult))
	case "node list":
		return renderNodeListTable(out, data)
	case "node explain":
		return renderNodeExplainTable(out, data)
	case "node registry", "node register", "node label", "node taints", "node fence":
		return renderRegistryTable(out, data)
	case "node remove":
		row, _ := data.(map[string]any)
		_, err := fmt.Fprintln(out, "Removed node", mapStr(row, "nodeId"))
		return true, err
	case "egress audit":
		return renderEgressAuditTable(out, data)
	case "policy publish", "policy rollback", "policy revisions", "secret rewrap":
		return true, renderStreamAdminTable(out, data)
	default:
		return false, nil
	}
}

func mapStr(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

func mapInt(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case float64:
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case uint64:
		return int64(x), true
	default:
		return 0, false
	}
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func renderCheckpointListTable(out io.Writer, data any) (bool, error) {
	page, ok := data.(map[string]any)
	if !ok {
		return false, nil
	}
	items, ok := page["items"].([]any)
	if !ok {
		return false, nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tVERSION\tARCHIVE BYTES\tTOTAL BYTES\tCREATED\tPARENT\tPINNED COUNT")
	for _, item := range items {
		row, ok := item.(map[string]any)
		if !ok {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			mapStr(row, "id"), mapStr(row, "version"), mapStr(row, "archiveBytes"),
			mapStr(row, "totalBytes"), mapStr(row, "createdAt"), orDash(mapStr(row, "parentCheckpointID")),
			mapStr(row, "pinnedCount"))
	}
	if err := tw.Flush(); err != nil {
		return true, err
	}
	if cursor := mapStr(page, "nextCursor"); cursor != "" {
		_, err := fmt.Fprintf(out, "\nNext cursor: %s\n", cursor)
		return true, err
	}
	return true, nil
}

func renderCheckpointGCTable(out io.Writer, r checkpointstore.GCReport) error {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "METRIC\tVALUE")
	fmt.Fprintf(tw, "Dry run\t%t\nGrace period\t%s\n", r.DryRun, r.GracePeriod)
	fmt.Fprintf(tw, "Live manifests\t%d\nPinned manifests\t%d\nExpired manifests\t%d\nDeleted manifests\t%d\nDeleted tombstones\t%d\n",
		r.LiveManifests, r.PinnedManifests, r.ExpiredManifests, r.DeletedManifests, r.DeletedTombstones)
	fmt.Fprintf(tw, "Reclaimable archives\t%d\nDeleted archives\t%d\nReclaimable specs\t%d\nDeleted specs\t%d\nProtected young blobs\t%d\n",
		r.ReclaimableArchives, r.DeletedArchives, r.ReclaimableSpecs, r.DeletedSpecs, r.ProtectedYoungBlobs)
	fmt.Fprintf(tw, "Stale multipart uploads\t%d\nAborted multipart uploads\t%d\nReclaimable bytes\t%d\nReclaimed bytes\t%d\n",
		r.StaleMultipartUploads, r.AbortedMultipartUploads, r.ReclaimableBytes, r.ReclaimedBytes)
	return tw.Flush()
}

func renderSandboxListTable(out io.Writer, data any) (bool, error) {
	m, ok := data.(map[string]any)
	if !ok {
		return false, nil
	}
	items, ok := m["items"].([]any)
	if !ok {
		return false, nil
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTEMPLATE\tSTATE\tSTARTED\tEND")
	for _, raw := range items {
		row, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id := orDash(mapStr(row, "sandboxID"))
		tpl := orDash(mapStr(row, "templateID"))
		state := orDash(mapStr(row, "state"))
		started := orDash(mapStr(row, "startedAt"))
		end := orDash(mapStr(row, "endAt"))
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", id, tpl, state, started, end)
	}
	_ = tw.Flush()
	if next := mapStr(m, "nextToken"); next != "" {
		fmt.Fprintf(&b, "\nNext token: %s\n", next)
	}
	_, err := io.WriteString(out, b.String())
	return true, err
}

func renderSnapshotListTable(out io.Writer, data any) (bool, error) {
	m, ok := data.(map[string]any)
	if !ok {
		return false, nil
	}
	items, ok := m["items"].([]any)
	if !ok {
		return false, nil
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SNAPSHOT_ID\tNAMES")
	for _, raw := range items {
		row, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id := orDash(mapStr(row, "snapshotID"))
		names := "-"
		if rawNames, ok := row["names"].([]any); ok && len(rawNames) > 0 {
			parts := make([]string, 0, len(rawNames))
			for _, n := range rawNames {
				if s, ok := n.(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				names = strings.Join(parts, ",")
			}
		}
		fmt.Fprintf(tw, "%s\t%s\n", id, names)
	}
	_ = tw.Flush()
	if next := mapStr(m, "nextToken"); next != "" {
		fmt.Fprintf(&b, "\nNext token: %s\n", next)
	}
	_, err := io.WriteString(out, b.String())
	return true, err
}

func renderSandboxInspect(out io.Writer, data any) error {
	logs, ok := data.(map[string]any)
	if !ok {
		return errInput
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "ID:\t%s\nState:\t%s\n", mapStr(logs, "sandboxID"), mapStr(logs, "state"))
	if exit, ok := logs["exit"].(map[string]any); ok {
		fmt.Fprintf(tw, "Last exit:\t%s (%s)\nExit code:\t%s\nSignal:\t%s\nOOM killed:\t%s\n",
			mapStr(exit, "timestamp"), mapStr(exit, "reason"), orDash(mapStr(exit, "exitCode")),
			orDash(mapStr(exit, "signal")), mapStr(exit, "oomKilled"))
	} else {
		fmt.Fprintln(tw, "Last exit:\tnot observed")
	}
	if tail, ok := logs["serialTail"].([]any); ok && len(tail) != 0 {
		fmt.Fprintf(tw, "Serial tail:\t%s\n", mapStr(logs, "serialAt"))
		for _, line := range tail {
			fmt.Fprintf(tw, "\t%q\n", line)
		}
	}
	return tw.Flush()
}

func renderSandboxGetTable(out io.Writer, data any) (bool, error) {
	m, ok := data.(map[string]any)
	if !ok {
		return false, nil
	}
	if mapStr(m, "sandboxID") == "" {
		return false, nil
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "ID:\t%s\n", mapStr(m, "sandboxID"))
	if tpl := mapStr(m, "templateID"); tpl != "" {
		fmt.Fprintf(tw, "Template:\t%s\n", tpl)
	}
	if state := mapStr(m, "state"); state != "" {
		fmt.Fprintf(tw, "State:\t%s\n", state)
	}
	if code := mapStr(m, "errorCode"); code != "" {
		fmt.Fprintf(tw, "Error code:\t%s\n", code)
	}
	if reason := mapStr(m, "failureReason"); reason != "" {
		fmt.Fprintf(tw, "Failure reason:\t%s\n", reason)
	}
	if exit, ok := m["exit"].(map[string]any); ok {
		if raw, err := json.Marshal(exit); err == nil {
			fmt.Fprintf(tw, "Exit:\t%s\n", raw)
		}
	}
	if clientID := mapStr(m, "clientID"); clientID != "" {
		fmt.Fprintf(tw, "Client:\t%s\n", clientID)
	}
	cpus, hasCPU := mapInt(m, "cpuCount")
	mem, hasMem := mapInt(m, "memoryMB")
	disk, hasDisk := mapInt(m, "diskSizeMB")
	if hasCPU || hasMem || hasDisk {
		var parts []string
		if hasCPU {
			parts = append(parts, fmt.Sprintf("%d vCPU", cpus))
		}
		if hasMem {
			parts = append(parts, fmt.Sprintf("%d MiB RAM", mem))
		}
		if hasDisk {
			parts = append(parts, fmt.Sprintf("%d MiB disk", disk))
		}
		fmt.Fprintf(tw, "Resources:\t%s\n", strings.Join(parts, ", "))
	}
	if started := mapStr(m, "startedAt"); started != "" {
		fmt.Fprintf(tw, "Started:\t%s\n", started)
	}
	if end := mapStr(m, "endAt"); end != "" {
		fmt.Fprintf(tw, "End:\t%s\n", end)
	}
	if envdVer := mapStr(m, "envdVersion"); envdVer != "" {
		fmt.Fprintf(tw, "Envd:\t%s\n", envdVer)
	}
	if eg, ok := m["egress"]; ok && eg != nil {
		if raw, err := json.Marshal(eg); err == nil {
			fmt.Fprintf(tw, "Egress:\t%s\n", string(raw))
		}
	}
	_ = tw.Flush()
	_, err := io.WriteString(out, b.String())
	return true, err
}

func renderTemplateListTable(out io.Writer, data any) (bool, error) {
	m, ok := data.(map[string]any)
	if !ok {
		return false, nil
	}
	templates, ok := m["templates"].([]any)
	if !ok {
		return false, nil
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tVCPUS\tMEMORY_MB\tDISK_MB\tSTATE")
	for _, raw := range templates {
		row, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id := orDash(mapStr(row, "templateID"))
		vcpus := orDash(mapStr(row, "cpuCount"))
		mem := orDash(mapStr(row, "memoryMB"))
		disk := orDash(mapStr(row, "diskSizeMB"))
		state := mapStr(row, "state")
		if state == "" {
			if ready, hasReady := mapInt(row, "readyNodes"); hasReady {
				if ready > 0 {
					state = fmt.Sprintf("ready (%d)", ready)
				} else {
					state = "unavailable"
				}
			} else {
				state = "-"
			}
		}
		if def, ok := row["default"].(bool); ok && def {
			state += " [default]"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", id, vcpus, mem, disk, state)
	}
	_ = tw.Flush()
	_, err := io.WriteString(out, b.String())
	return true, err
}

func renderNodeListTable(out io.Writer, data any) (bool, error) {
	items, ok := data.([]any)
	if !ok {
		return false, nil
	}
	rows := make([]map[string]any, 0, len(items))
	for _, raw := range items {
		if row, ok := raw.(map[string]any); ok {
			rows = append(rows, row)
		}
	}
	slices.SortFunc(rows, func(a, b map[string]any) int {
		return strings.Compare(mapStr(a, "id"), mapStr(b, "id"))
	})
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tADDRESS\tSTATE\tHEALTH\tINSTANCES\tTEMPLATES\tDEMOTION SOURCE\tINCARNATION")
	for _, row := range rows {
		id := orDash(mapStr(row, "id"))
		addr := mapStr(row, "address")
		if addr == "" {
			addr = "local"
		}
		state := orDash(mapStr(row, "state"))
		health := "-"
		if leaseFresh, ok := row["leaseFresh"].(bool); ok {
			if !leaseFresh {
				health = "offline"
			} else if accepting, hasAcc := row["accepting"].(bool); hasAcc && !accepting && state != "draining" {
				health = "full"
			} else {
				health = "online"
			}
		}
		active, hasActive := mapInt(row, "activeInstances")
		maxInst, hasMax := mapInt(row, "maxInstances")
		instances := "-"
		switch {
		case hasActive && hasMax:
			instances = fmt.Sprintf("%d/%d", active, maxInst)
		case hasMax:
			instances = fmt.Sprintf("0/%d", maxInst)
		}
		templates := "-"
		if rawTpls, ok := row["readyTemplates"].([]any); ok && len(rawTpls) > 0 {
			names := make([]string, 0, len(rawTpls))
			for _, t := range rawTpls {
				if s, ok := t.(string); ok && s != "" {
					names = append(names, s)
				}
			}
			if len(names) > 0 {
				templates = strings.Join(names, ",")
			}
		} else if tpl := mapStr(row, "templateId"); tpl != "" {
			templates = tpl
		}
		inc := orDash(mapStr(row, "incarnation"))
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", id, addr, state, health, instances, templates, orDash(mapStr(row, "tieredDemotionSource")), inc)
	}
	_ = tw.Flush()
	_, err := io.WriteString(out, b.String())
	return true, err
}

func renderEgressAuditTable(out io.Writer, data any) (bool, error) {
	m, ok := data.(map[string]any)
	if !ok {
		return false, nil
	}
	page, ok := m["page"].(map[string]any)
	if !ok {
		return false, nil
	}
	records, _ := page["records"].([]any)
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tVERDICT\tDEST\tPORT\tRULE\tCOUNT")
	for _, raw := range records {
		rec, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ts := mapStr(rec, "lastObservedAt")
		if ts == "" {
			ts = mapStr(rec, "firstObservedAt")
		}
		verdict := orDash(mapStr(rec, "verdict"))
		dest := "-"
		port := "-"
		if pkt, ok := rec["packet"].(map[string]any); ok {
			if ip := mapStr(pkt, "destinationIP"); ip != "" {
				dest = ip
			} else if unavail := mapStr(pkt, "tupleUnavailable"); unavail != "" {
				dest = unavail
			}
			proto := mapStr(pkt, "protocol")
			if ports, ok := pkt["ports"].(map[string]any); ok {
				if dstPort := mapStr(ports, "destination"); dstPort != "" && dstPort != "0" {
					if proto != "" {
						port = dstPort + "/" + proto
					} else {
						port = dstPort
					}
				}
			} else if proto != "" {
				port = proto
			}
		}
		rule := mapStr(rec, "ruleID")
		if rule == "" {
			rule = mapStr(rec, "class")
		}
		count := orDash(mapStr(rec, "observedCount"))
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", orDash(ts), verdict, dest, port, orDash(rule), count)
	}
	_ = tw.Flush()
	if gap, ok := page["gap"].(bool); ok && gap {
		fmt.Fprintln(&b, "\nNote: audit gap detected (some events may have been dropped)")
	}
	if next := mapStr(page, "nextCursor"); next != "" {
		fmt.Fprintf(&b, "\nNext cursor: %s\n", next)
	}
	_, err := io.WriteString(out, b.String())
	return true, err
}
