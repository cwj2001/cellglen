package nodeagent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
)

var _ DiagnosticService = (*Agent)(nil)
var _ DiagnosticService = (*Client)(nil)

func (s *serviceMethods) Diagnostics(ctx context.Context, q diagnostics.Query) (diagnostics.Node, error) {
	if !validDiagnosticQuery(q) {
		return diagnostics.Node{}, &Error{Code: "invalid_request", Cleaned: true}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := s.invoke(ctx, command{Operation: "diagnostics", Diagnostic: &q})
	if err != nil {
		return diagnostics.Node{}, err
	}
	if r.Diagnostic == nil || !ValidateDiagnosticResult(q, *r.Diagnostic) {
		return diagnostics.Node{}, &Error{Code: "diagnostics_unavailable"}
	}
	return *r.Diagnostic, nil
}

func validDiagnosticKey(key string) bool {
	return len(key) > 0 && len(key) <= diagnostics.MaxKeyBytes && utf8.ValidString(key) && !strings.ContainsAny(key, "\r\n\x00")
}

func validDiagnosticQuery(q diagnostics.Query) bool {
	if q.Kind != "logs" && !q.Since.IsZero() {
		return false
	}
	if len(q.Cursor) > diagnostics.MaxCursorBytes || q.Limit < 0 || q.Limit > diagnostics.MaxLimit || (q.SandboxID != "" && !identifier.MatchString(q.SandboxID)) {
		return false
	}
	switch q.Kind {
	case "summary":
		return q.Key == "" && q.SandboxID == "" && q.Cursor == "" && q.Limit == 0
	case "operations":
		return q.Key == ""
	case "backlog":
		return q.Key == "" && q.SandboxID == ""
	case "operation":
		return validDiagnosticKey(q.Key) && q.SandboxID == "" && q.Cursor == "" && q.Limit == 0
	case "sandbox":
		return q.Key == "" && q.SandboxID != ""
	case "logs":
		return q.Key == "" && q.SandboxID != "" && q.Cursor == ""
	}
	return false
}

type diagnosticCursor struct {
	Version int                 `json:"v"`
	Kind    string              `json:"kind"`
	Sandbox string              `json:"sandbox"`
	Owner   core.ExecutionOwner `json:"owner"`
	Last    []byte              `json:"last"`
	Source  string              `json:"source,omitempty"`
}

func (a *Agent) diagnosticCursor(q diagnostics.Query, owner core.ExecutionOwner, last string) string {
	return a.diagnosticCursorFor(q, owner, "", last)
}

func (a *Agent) diagnosticCursorFor(q diagnostics.Query, owner core.ExecutionOwner, source, last string) string {
	b, _ := json.Marshal(diagnosticCursor{Version: diagnostics.Version, Kind: q.Kind, Sandbox: q.SandboxID, Owner: owner, Last: []byte(last), Source: source})
	mac := hmac.New(sha256.New, []byte(a.diagnosticCursorKey))
	mac.Write(b)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *Agent) diagnosticAfter(q diagnostics.Query, owner core.ExecutionOwner) (string, bool) {
	c, ok := a.decodeDiagnosticCursor(q, owner)
	return string(c.Last), ok && c.Source == ""
}

func (a *Agent) decodeDiagnosticCursor(q diagnostics.Query, owner core.ExecutionOwner) (diagnosticCursor, bool) {
	var c diagnosticCursor
	if q.Cursor == "" {
		return c, true
	}
	body, signature, ok := strings.Cut(q.Cursor, ".")
	if !ok {
		return c, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil {
		return c, false
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	if err != nil {
		return c, false
	}
	mac := hmac.New(sha256.New, []byte(a.diagnosticCursorKey))
	mac.Write(b)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return c, false
	}
	if json.Unmarshal(b, &c) != nil || c.Version != diagnostics.Version || c.Kind != q.Kind || c.Sandbox != q.SandboxID || c.Owner != owner || !validDiagnosticKey(string(c.Last)) {
		return c, false
	}
	return c, true
}

func diagnosticPartial(n *diagnostics.Node, reason string) {
	n.Availability, n.ReasonCode = "partial", reason
}

func (a *Agent) diagnosticCommand(parent context.Context, command command, fence *core.ExecutionOwner) response {
	if !validCommand(command) {
		return refused("invalid_request")
	}
	q := *command.Diagnostic
	owner := a.owner(1)
	if !identifier.MatchString(owner.NodeID) || !identifier.MatchString(owner.Incarnation) {
		return refused("diagnostics_unavailable")
	}
	if fence != nil && (fence.NodeID != owner.NodeID || fence.Incarnation != owner.Incarnation || fence.Generation == 0 || (q.Kind != "sandbox" && q.Kind != "logs" && *fence != owner)) {
		return refused("owner_mismatch")
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return refused("request_cancelled")
	}
	select {
	case a.diagnosticSlots <- struct{}{}:
		defer func() { <-a.diagnosticSlots }()
	default:
		return refused("diagnostics_busy")
	}
	n := diagnostics.Node{Version: diagnostics.Version, ObservedAt: time.Now().UTC(), Owner: owner, Availability: "available", Operations: []diagnostics.Operation{}}
	if q.Kind == "summary" {
		n.VolumeRenewal = a.volumeRenewals.snapshot("")
		a.syncREDMetrics()
		if snapshot := a.infoEnvelope.current.Load(); snapshot != nil {
			n.AdmissionReasonCode = snapshot.admissionReason
		}
		capacity := a.resources.DiagnosticSnapshot(ctx)
		if capacity.Availability == "available" || ((capacity.ReasonCode == "resource_stale" || capacity.ReasonCode == "memory_limit_shrank" || capacity.ReasonCode == "disk_limit_shrank") && !capacity.ObservedAt.IsZero()) {
			n.Capacity = &capacity
		}
		if capacity.Availability != "available" {
			diagnosticPartial(&n, capacity.ReasonCode)
		}
		return response{Diagnostic: &n}
	}
	out := a.diagnosticSnapshot(ctx, q, n, fence)
	if q.Kind == "logs" && out.Diagnostic != nil {
		// The snapshot and connection are both gone before any native read.
		a.inspectSandboxLogs(ctx, q, out.Diagnostic)
	}
	return out
}

func (a *Agent) inspectSandboxLogs(ctx context.Context, q diagnostics.Query, n *diagnostics.Node) {
	id := n.Sandbox.ID
	logs := diagnostics.SandboxLogs{SandboxID: id}
	if bindingTerminal(n.Sandbox.Phase) {
		if source, ok := a.engine.(interface {
			TerminalSandboxLogs(string) diagnostics.SandboxLogs
		}); ok {
			logs = source.TerminalSandboxLogs(id)
		}
		if logs.Exit == nil && n.Logs != nil {
			if len(logs.SerialTail) == 0 {
				logs = *n.Logs
			} else {
				logs.Exit = n.Logs.Exit
			}
		}
	} else if source, ok := a.engine.(interface {
		SandboxLogs(context.Context, string) diagnostics.SandboxLogs
	}); ok && n.Sandbox.Phase != "rewind-pending" {
		logs = source.SandboxLogs(ctx, id)
	}
	logs.State = n.Sandbox.State
	logs.Filter(q.Since, q.Limit)
	n.Logs = &logs
}

func (a *Agent) diagnosticSnapshot(ctx context.Context, q diagnostics.Query, n diagnostics.Node, fence *core.ExecutionOwner) response {
	owner := n.Owner
	db := a.journal.db
	if q.Kind == "logs" {
		db = a.journal.reader()
	}
	// The journal DSN uses immediate transactions for writers. Explicit DEFERRED
	// is essential here: diagnostics must never acquire a write reservation.
	conn, err := db.Conn(ctx)
	if err != nil {
		return refused("diagnostics_unavailable")
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "BEGIN DEFERRED"); err != nil {
		return refused("diagnostics_unavailable")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if _, rollbackErr := conn.ExecContext(cleanup, "ROLLBACK"); rollbackErr != nil {
			// A connection with an unclosed read transaction must not return to
			// the authority's pool. ErrBadConn makes database/sql discard it.
			conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	if q.Kind == "backlog" {
		return a.diagnosticBacklog(ctx, conn, q, n)
	}
	if q.Kind == "sandbox" || q.Kind == "logs" {
		sandbox, phase, readErr := a.diagnosticSandbox(ctx, conn, q.SandboxID)
		if errors.Is(readErr, sql.ErrNoRows) {
			return refused("not_found")
		}
		if readErr != nil {
			return refused("diagnostics_unavailable")
		}
		if sandbox.Owner.NodeID != owner.NodeID || sandbox.Owner.Incarnation != owner.Incarnation || sandbox.Owner.Generation == 0 || (fence != nil && sandbox.Owner != *fence) {
			return refused("owner_mismatch")
		}
		n.Owner = sandbox.Owner
		sandbox.Phase, sandbox.State = diagnosticBindingPhase(phase)
		if sandbox.Phase != phase {
			diagnosticPartial(&n, "diagnostics_corrupt")
		}
		expired := !n.ObservedAt.Before(sandbox.ExpiresAt)
		if phase == "ready" && (sandbox.CreatedAt.IsZero() || sandbox.ExpiresAt.IsZero() || expired) {
			diagnosticPartial(&n, "sandbox_stale")
		}
		n.Sandbox = &sandbox
		if q.Kind == "logs" {
			if bindingTerminal(phase) {
				var raw []byte
				err := conn.QueryRowContext(ctx, `SELECT `+boundedExitSummary+` FROM authority WHERE key=?`, exitSummaryBytes, exitSummaryKey+sandbox.ID).Scan(&raw)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return refused("diagnostics_unavailable")
				}
				if s, ok := decodeExitSummary(raw); ok {
					n.Logs = &diagnostics.SandboxLogs{SandboxID: sandbox.ID, Exit: s.Exit, SerialAt: s.SerialAt, SerialTail: s.SerialTail}
				}
				if n.Logs == nil || n.Logs.Exit == nil {
					rec, err := readTerminalFailure(ctx, conn, sandbox.ID, nil)
					if err != nil {
						return refused("diagnostics_unavailable")
					}
					if rec != nil {
						if n.Logs == nil {
							n.Logs = &diagnostics.SandboxLogs{SandboxID: sandbox.ID}
						}
						n.Logs.Exit = rec.Exit
					}
				}
			}
			return response{Diagnostic: &n}
		}
		n.VolumeRenewal = a.volumeRenewals.snapshot(sandbox.ID)
	}
	after, ok := a.diagnosticAfter(q, n.Owner)
	if !ok {
		return refused("invalid_request")
	}
	limit := q.Limit
	if limit == 0 {
		limit = diagnostics.DefaultLimit
	}
	where, args := "key>?", []any{after}
	if q.SandboxID != "" {
		where, args = "sid=? AND key>?", []any{q.SandboxID, after}
	}
	if q.Kind == "operation" {
		where, args, limit = "key=?", []any{q.Key}, 1
	}
	args = append(args, limit+1)
	rows, err := conn.QueryContext(ctx, `SELECT substr(key,1,257),length(CAST(key AS BLOB)),substr(sid,1,102),length(CAST(sid AS BLOB)),substr(phase,1,64),`+diagnosticResultSQL+` FROM operations WHERE `+where+` ORDER BY key LIMIT ?`, args...)
	if err != nil {
		return refused("diagnostics_unavailable")
	}
	defer rows.Close()
	// Reserve space for identity, sandbox, wrapper, timestamps and the maximum
	// cursor. Each row is encoded once, including worst-case JSON escaping.
	remaining := diagnostics.MaxResponseBytes - 8192
	last := ""
	for rows.Next() {
		var key, sid, phase string
		var keyBytes, sidBytes int
		var result sql.NullString
		if err = rows.Scan(&key, &keyBytes, &sid, &sidBytes, &phase, &result); err != nil {
			diagnosticPartial(&n, "diagnostics_unavailable")
			break
		}
		if !validDiagnosticKey(key) || keyBytes != len(key) {
			diagnosticPartial(&n, "diagnostics_corrupt")
			n.Truncated = true
			break
		}
		if len(n.Operations) == limit {
			n.Truncated = true
			break
		}
		op, valid := diagnosticOperation(key, sid, sidBytes, phase, result)
		if !valid {
			diagnosticPartial(&n, "diagnostics_corrupt")
		}
		encoded, _ := json.Marshal(op)
		if len(encoded)+1 > remaining {
			n.Truncated = true
			break
		}
		remaining -= len(encoded) + 1
		n.Operations = append(n.Operations, op)
		last = key
	}
	if rows.Err() != nil {
		diagnosticPartial(&n, "diagnostics_unavailable")
		n.Truncated = true
	}
	if n.Truncated && last != "" {
		n.NextCursor = a.diagnosticCursor(q, n.Owner, last)
	}
	if q.Kind == "operation" && len(n.Operations) == 0 && n.Availability == "available" {
		return refused("not_found")
	}
	return response{Diagnostic: &n}
}

// SQLite extracts only bounded public candidates; arbitrary result fields, guest
// output, environment and credentials never enter the diagnostic Go projection.
const diagnosticResultSQL = `CASE WHEN length(result)<=1048576 AND json_valid(result) THEN CASE WHEN json_type(result)='object' THEN json_object(
 'code',substr(COALESCE(json_extract(result,'$.code'),''),1,97),
 'codeType',json_type(result,'$.code'),
 'stage',substr(COALESCE(json_extract(result,'$.startupStage'),''),1,97),
 'pending',CASE WHEN json_type(result,'$.pending') IN ('true','false') THEN json_extract(result,'$.pending') END,'pendingType',json_type(result,'$.pending'),
 'started',CASE WHEN json_type(result,'$.nativeStarted') IN ('true','false') THEN json_extract(result,'$.nativeStarted') END,'startedType',json_type(result,'$.nativeStarted'),
 'cleaned',CASE WHEN json_type(result,'$.cleanupComplete') IN ('true','false') THEN json_extract(result,'$.cleanupComplete') END,'cleanedType',json_type(result,'$.cleanupComplete')) END END`

type diagnosticResult struct {
	Code, CodeType, Stage                 string
	Pending, Started, Cleaned             *int
	PendingType, StartedType, CleanedType string
}

func diagnosticBool(value *int, kind string) (*bool, bool) {
	if kind == "" && value == nil {
		return nil, true
	}
	if value == nil || (kind != "true" && kind != "false") || (*value != 0 && *value != 1) {
		return nil, false
	}
	b := *value == 1
	return &b, true
}

func diagnosticOperation(key, sid string, sidBytes int, phase string, result sql.NullString) (diagnostics.Operation, bool) {
	kind, _, _ := strings.Cut(key, ":")
	op := diagnostics.Operation{Key: key, Kind: "unknown", State: "unknown", Phase: "unknown"}
	valid := true
	if diagnosticOperationKind(kind) {
		op.Kind = kind
	} else {
		valid = false
	}
	if sidBytes == len(sid) && identifier.MatchString(sid) {
		op.SandboxID = sid
	} else if sid != "" || sidBytes != 0 {
		valid = false
	}
	if phase == "queued" || phase == "pending" || phase == "done" {
		op.Phase = phase
	} else {
		valid = false
	}
	var r diagnosticResult
	if !result.Valid || json.Unmarshal([]byte(result.String), &r) != nil {
		return op, false
	}
	pending, pendingOK := diagnosticBool(r.Pending, r.PendingType)
	started, startedOK := diagnosticBool(r.Started, r.StartedType)
	cleaned, cleanedOK := diagnosticBool(r.Cleaned, r.CleanedType)
	if !pendingOK || !startedOK || !cleanedOK || (r.CodeType != "" && r.CodeType != "text") {
		return op, false
	}
	op.NativeStarted, op.CleanupComplete = started, cleaned
	op.Stage = safeStartupStage(r.Stage)
	if r.Stage != "" && op.Stage == "" {
		return op, false
	}
	if !diagnosticOperationCode(r.Code) {
		return op, false
	}
	op.ReasonCode = r.Code
	if valid && phase == "done" && (pending == nil || !*pending) {
		if r.Code == "" {
			op.State = "succeeded"
		} else if r.Code != "operation_pending" {
			op.State = "failed"
		}
	}
	return op, valid
}

func (a *Agent) diagnosticSandbox(ctx context.Context, conn *sql.Conn, id string) (diagnostics.Sandbox, string, error) {
	var raw sql.NullString
	var phase string
	err := conn.QueryRowContext(ctx, `SELECT substr(phase,1,64), CASE WHEN length(payload)<=1048576 AND json_valid(payload) THEN json_object(
 'id',substr(json_extract(payload,'$.id'),1,102), 'templateID',substr(json_extract(payload,'$.templateId'),1,102),
 'owner',json_object('nodeId',substr(json_extract(payload,'$.owner.nodeId'),1,102),'incarnation',substr(json_extract(payload,'$.owner.incarnation'),1,102),'generation',CASE WHEN json_type(payload,'$.owner.generation')='integer' THEN json_extract(payload,'$.owner.generation') END),
 'createdAt',substr(json_extract(payload,'$.createdAt'),1,64),'expiresAt',substr(json_extract(payload,'$.expiresAt'),1,64)) END
 FROM bindings WHERE id=? AND kind='instance'`, id).Scan(&phase, &raw)
	var s diagnostics.Sandbox
	if err == nil && (!raw.Valid || json.Unmarshal([]byte(raw.String), &s) != nil || s.ID != id || !identifier.MatchString(s.Owner.NodeID) || !identifier.MatchString(s.Owner.Incarnation) || (s.TemplateID != "" && !core.ValidStaticTemplateID(s.TemplateID))) {
		err = errors.New("diagnostic binding unavailable")
	}
	return s, phase, err
}

func diagnosticBindingPhase(phase string) (string, string) {
	switch phase {
	case "ready":
		return phase, "running"
	case "queued", "starting":
		return phase, phase
	case "removed", "cancelled", "paused", "hibernated", "remote-hibernated":
		return phase, phase
	case "removing", "cancelling":
		return phase, "removing"
	case "unknown", "proof-unknown", "capture-unknown", "refresh-unknown", "completion-unknown", "suspension-pending", "suspension-unknown", "rewind-pending":
		return phase, "unknown"
	}
	return "unknown", "unknown"
}
