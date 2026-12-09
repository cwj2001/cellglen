package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
)

// Source-family order, then each family's original primary key, is the stable
// backlog order. Distinct facts about the same subject remain distinct facts.
var diagnosticBacklogSources = [...]string{"bindings", "cancellations", "operations"}

func diagnosticBacklogSource(source string) int {
	for index, candidate := range diagnosticBacklogSources {
		if candidate == source {
			return index
		}
	}
	return -1
}

func diagnosticBacklogSQL(source string) string {
	switch source {
	case "bindings":
		// Retain the published journal index definition; stable suspension is
		// intentional custody, not cleanup work within its unsettled superset.
		return `SELECT substr(id,1,257),length(CAST(id AS BLOB)),substr(id,1,102),length(CAST(id AS BLOB)),substr(kind,1,32),substr(phase,1,64),NULL,
 CASE WHEN length(payload)<=1048576 AND json_valid(payload) THEN json_object('nodeId',substr(json_extract(payload,'$.owner.nodeId'),1,102),'incarnation',substr(json_extract(payload,'$.owner.incarnation'),1,102),'generation',CASE WHEN json_type(payload,'$.owner.generation')='integer' THEN json_extract(payload,'$.owner.generation') END) END
 FROM bindings INDEXED BY diagnostic_unsettled_bindings WHERE ` + diagnosticUnsettledBindings + ` AND phase NOT IN ('paused','hibernated','remote-hibernated','runtime-backing') AND id>? ORDER BY id LIMIT ?`
	case "cancellations":
		return `SELECT substr(id,1,257),length(CAST(id AS BLOB)),substr(id,1,102),length(CAST(id AS BLOB)),substr(kind,1,32),'queued',NULL,NULL FROM cancellations WHERE id>? ORDER BY id LIMIT ?`
	case "operations":
		return `SELECT substr(key,1,257),length(CAST(key AS BLOB)),substr(sid,1,102),length(CAST(sid AS BLOB)),'',substr(phase,1,64),` + diagnosticResultSQL + `,NULL FROM operations INDEXED BY diagnostic_unsettled_operations WHERE ` + diagnosticUnsettledOperations + ` AND key>? ORDER BY key LIMIT ?`
	}
	return ""
}

func (a *Agent) diagnosticBacklog(ctx context.Context, conn *sql.Conn, q diagnostics.Query, n diagnostics.Node) response {
	n.Backlog = []diagnostics.BacklogItem{}
	cursor, ok := a.decodeDiagnosticCursor(q, n.Owner)
	first := 0
	if q.Cursor != "" {
		first = diagnosticBacklogSource(cursor.Source)
	}
	if !ok || first < 0 {
		return refused("invalid_request")
	}
	limit := q.Limit
	if limit == 0 {
		limit = diagnostics.DefaultLimit
	}
	remaining := diagnostics.MaxResponseBytes - 8192
	lastSource, lastKey := "", ""
	for index := first; index < len(diagnosticBacklogSources); index++ {
		source := diagnosticBacklogSources[index]
		after := ""
		if index == first {
			after = string(cursor.Last)
		}
		// Each source has its own indexed keyset and bounded lookahead. No
		// completed history scan, UNION materialization or per-subject fanout.
		rows, err := conn.QueryContext(ctx, diagnosticBacklogSQL(source), after, limit-len(n.Backlog)+1)
		if err != nil {
			diagnosticPartial(&n, "diagnostics_unavailable")
			n.Truncated = true
			break
		}
		stop := false
		for rows.Next() {
			var key, subject, kind, phase string
			var keyBytes, subjectBytes int
			var result, owner sql.NullString
			if rows.Scan(&key, &keyBytes, &subject, &subjectBytes, &kind, &phase, &result, &owner) != nil {
				diagnosticPartial(&n, "diagnostics_unavailable")
				n.Truncated, stop = true, true
				break
			}
			if !validDiagnosticKey(key) || keyBytes != len(key) || (source != "operations" && !identifier.MatchString(key)) {
				diagnosticPartial(&n, "diagnostics_corrupt")
				n.Truncated, stop = true, true
				break
			}
			if len(n.Backlog) == limit {
				n.Truncated, stop = true, true
				break
			}
			item, valid := diagnosticBacklogItem(source, key, subject, subjectBytes, kind, phase, result, owner, n.Owner)
			if !valid {
				diagnosticPartial(&n, "diagnostics_corrupt")
			}
			encoded, _ := json.Marshal(item)
			if len(encoded)+1 > remaining {
				n.Truncated, stop = true, true
				break
			}
			remaining -= len(encoded) + 1
			n.Backlog = append(n.Backlog, item)
			lastSource, lastKey = source, key
		}
		if rows.Err() != nil {
			diagnosticPartial(&n, "diagnostics_unavailable")
			n.Truncated, stop = true, true
		}
		rows.Close()
		if stop {
			break
		}
	}
	if n.Truncated && lastKey != "" {
		n.NextCursor = a.diagnosticCursorFor(q, n.Owner, lastSource, lastKey)
	}
	return response{Diagnostic: &n}
}

func diagnosticBacklogItem(source, key, subject string, subjectBytes int, kind, phase string, result, owner sql.NullString, nodeOwner core.ExecutionOwner) (diagnostics.BacklogItem, bool) {
	item := diagnostics.BacklogItem{Source: source, Key: key, Kind: "unknown", State: "unknown", Phase: "unknown"}
	valid := true
	if subjectBytes == len(subject) && identifier.MatchString(subject) {
		item.SubjectID = subject
	} else if subject != "" || subjectBytes != 0 {
		valid = false
	}
	switch source {
	case "operations":
		op, readable := diagnosticOperation(key, subject, subjectBytes, phase, result)
		item.Kind, item.State, item.Phase, item.ReasonCode = op.Kind, op.State, op.Phase, op.ReasonCode
		valid = valid && readable && phase != "done"
	case "bindings":
		item.Phase, item.State = diagnosticBindingPhase(phase)
		if kind == "instance" || kind == "snapshot" {
			item.Kind = kind
		} else {
			item.State = "unknown"
			valid = false
		}
		valid = valid && item.Phase == phase
		var recorded core.ExecutionOwner
		if owner.Valid && json.Unmarshal([]byte(owner.String), &recorded) == nil && diagnosticOwner(recorded) && recorded.NodeID == nodeOwner.NodeID && recorded.Incarnation == nodeOwner.Incarnation {
			item.Owner = &recorded
		} else {
			valid = false
		}
	case "cancellations":
		item.Phase = "queued"
		if kind == "instance" || kind == "snapshot" {
			item.Kind, item.State = kind, "queued"
		} else {
			valid = false
		}
	}
	if !valid && item.ReasonCode == "" {
		item.ReasonCode = "diagnostics_corrupt"
	}
	return item, valid
}
