package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/store"
)

// Day2DrainState is a consistent view of the target and its cluster.
// UnavailableNodes includes the target if it is draining or otherwise unavailable.
type Day2DrainState struct {
	TotalNodes       int
	UnavailableNodes int
	Draining         bool
	NodeUnavailable  bool
}

type Day2OpsConfig struct {
	Events  observability.ClusterEventStore
	Evictor *NodeDrainEvictor

	// LookupNode is the read-only snapshot used by dry runs. Node callbacks can
	// return nodeagent.ErrNotFound (or ErrRegisteredNodeNotFound) for a missing node.
	LookupNode func(ctx context.Context, nodeID string) (Day2DrainState, error)
	// BeginDrain must check the authoritative state and commit any cordon
	// under the same cluster lock or transaction. If admit rejects, it must
	// not cordon. If already draining, it must call admit but leave the node
	// unchanged and return cordoned=false. Both paths return the exact revision.
	BeginDrain    func(ctx context.Context, nodeID string, admit func(Day2DrainState) error) (cordoned bool, version uint64, err error)
	ReadyNode     func(ctx context.Context, nodeID string, expectedRevision uint64) (uint64, error)
	ListSandboxes func(ctx context.Context, nodeID string) ([]DrainSandbox, error)
}

type Day2OpsHandler struct {
	otlp   *observability.OTLPExporter
	trace  func(string, http.HandlerFunc) http.HandlerFunc
	cfg    Day2OpsConfig
	mu     sync.Mutex
	active map[string]struct{}
}

func NewDay2OpsHandler(cfg Day2OpsConfig) (*Day2OpsHandler, error) {
	if cfg.Events == nil || cfg.Evictor == nil || cfg.LookupNode == nil || cfg.BeginDrain == nil || cfg.ListSandboxes == nil {
		return nil, ErrInvalidDrainConfig
	}
	return &Day2OpsHandler{cfg: cfg}, nil
}

// RegisterRoutes requires authenticated wrappers. The write wrapper must also
// install the management input allowance, as sandboxGateway.writeAPI does.
func (h *Day2OpsHandler) RegisterRoutes(mux *http.ServeMux, readAPI, writeAPI func(http.HandlerFunc) http.HandlerFunc) {
	trace := h.trace
	if trace == nil {
		trace = h.otlp.TraceHandler
	}
	mux.HandleFunc("POST /v2/nodes/{id}/drain", writeAPI(trace("node.drain", h.drain)))
	if h.cfg.ReadyNode != nil {
		mux.HandleFunc("POST /v2/nodes/{id}/ready", writeAPI(h.ready))
	}
	mux.HandleFunc("GET /v2/cluster/events", readAPI(h.events))
}

// WrapTraceparent creates a server span and propagates valid inbound ancestry.
func WrapTraceparent(next http.Handler) http.Handler {
	return observability.TraceparentMiddleware(next, false)
}

type NodeDrainOptions struct {
	GracePeriod time.Duration // Zero uses the configured per-sandbox timeout.
	DryRun      bool
}

// Drain runs the existing eviction plan, or projects its result without
// calling the backend, checking the node's live state, or publishing progress.
func (e *NodeDrainEvictor) Drain(ctx context.Context, nodeID string, sandboxes []DrainSandbox, opts NodeDrainOptions, onProgress func(DrainProgressEvent)) (DrainEvictionReport, error) {
	if opts.GracePeriod < 0 {
		return DrainEvictionReport{}, ErrInvalidDrainConfig
	}
	if !opts.DryRun {
		if opts.GracePeriod == 0 {
			return e.EvictWithProgress(ctx, nodeID, sandboxes, onProgress)
		}
		override := *e
		override.cfg.GracePeriod = opts.GracePeriod
		return override.EvictWithProgress(ctx, nodeID, sandboxes, onProgress)
	}
	if strings.TrimSpace(nodeID) == "" {
		return DrainEvictionReport{}, ErrInvalidDrainConfig
	}
	if err := ctx.Err(); err != nil {
		return DrainEvictionReport{}, err
	}
	pending, live := e.plan(sandboxes)
	report := DrainEvictionReport{Remaining: live}
	for _, action := range pending {
		switch action {
		case DrainActionHibernateRemote:
			report.Hibernated++
			report.Remaining--
		case DrainActionTerminate:
			report.Terminated++
			report.Remaining--
		case DrainActionSkip:
			report.Skipped++
		}
	}
	if len(pending) != len(sandboxes) {
		for _, sandbox := range sandboxes {
			if strings.TrimSpace(sandbox.SandboxID) == "" {
				report.Failed++
			}
		}
	}
	return report, nil
}

type day2DrainRequest struct {
	graceSeconds          int64
	maxUnavailable        int
	maxUnavailablePercent int
	dryRun                bool
}

func decodeDay2Drain(w http.ResponseWriter, r *http.Request) (day2DrainRequest, bool) {
	const maxGraceSeconds = int64((1<<63 - 1) / time.Second)
	var req day2DrainRequest
	var raw json.RawMessage
	if managementjson.Decode(w, r, &raw, 4<<10) != nil {
		return req, false
	}
	fields, err := createIntentObject(raw, "gracePeriodSeconds", "maxUnavailable", "maxUnavailablePercent", "dryRun")
	if err != nil {
		return req, false
	}
	for field, target := range map[string]any{
		"gracePeriodSeconds":    &req.graceSeconds,
		"maxUnavailable":        &req.maxUnavailable,
		"maxUnavailablePercent": &req.maxUnavailablePercent,
		"dryRun":                &req.dryRun,
	} {
		if _, exists := fields[field]; exists && !createIntentRequired(fields, field, target) {
			return req, false
		}
	}
	return req, req.graceSeconds >= 0 && req.graceSeconds <= maxGraceSeconds && req.maxUnavailable >= 0 &&
		req.maxUnavailablePercent >= 0 && req.maxUnavailablePercent <= 100
}

func (req day2DrainRequest) checkBudget(state Day2DrainState) error {
	newly := 1
	if state.Draining || state.NodeUnavailable {
		if state.UnavailableNodes == 0 {
			return ErrInvalidDrainConfig
		}
		newly = 0
	}
	return CheckMaxUnavailable(state.TotalNodes, state.UnavailableNodes, newly, req.maxUnavailablePercent, req.maxUnavailable)
}

type day2DrainProgress struct {
	Processed int `json:"processed"`
	Evicted   int `json:"evicted"`
}

type day2DrainResult struct {
	NodeID     string            `json:"nodeId"`
	DryRun     bool              `json:"dryRun"`
	Status     string            `json:"status"`
	Hibernated int               `json:"hibernated"`
	Terminated int               `json:"terminated"`
	Failed     int               `json:"failed"`
	Skipped    int               `json:"skipped"`
	Remaining  int               `json:"remaining"`
	Progress   day2DrainProgress `json:"progress"`
	Message    string            `json:"message,omitempty"`
}

func (h *Day2OpsHandler) claim(nodeID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.active[nodeID]; ok {
		return false
	}
	if h.active == nil {
		h.active = make(map[string]struct{})
	}
	h.active[nodeID] = struct{}{}
	return true
}

func (h *Day2OpsHandler) unclaim(nodeID string) {
	h.mu.Lock()
	delete(h.active, nodeID)
	h.mu.Unlock()
}

func (h *Day2OpsHandler) ready(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var expected uint64
	raw := json.RawMessage(`{}`)
	if !validNodeRegistryID(id) || r.URL.RawQuery != "" || r.Body != http.NoBody && managementjson.Decode(w, r, &raw, 4<<10) != nil {
		reject(w, http.StatusBadRequest, "invalid node ready request")
		return
	}
	fields, err := createIntentObject(raw, "expectedRevision")
	if err != nil || len(fields) != 0 && (!createIntentRequired(fields, "expectedRevision", &expected) || expected == 0 || expected > 1<<63-1) {
		reject(w, http.StatusBadRequest, "invalid node ready request")
		return
	}
	version, err := h.cfg.ReadyNode(r.Context(), id, expected)
	if err != nil {
		rejectNodeReady(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodeId": id, "status": "ready", "revision": version})
}

func rejectNodeReady(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, nodeagent.ErrNotFound), errors.Is(err, ErrRegisteredNodeNotFound):
		reject(w, http.StatusNotFound, "node not found")
	case errors.Is(err, ErrNodeRegistryConflict), errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrOwnerMismatch):
		reject(w, http.StatusConflict, "node policy conflict")
	default:
		reject(w, http.StatusServiceUnavailable, "node policy unavailable")
	}
}

func (h *Day2OpsHandler) recordUncordon(id string) {
	h.cfg.Events.Append(observability.ClusterOpEvent{Kind: observability.EventNodeUncordoned, NodeID: id, Reason: "ready"})
}

func (h *Day2OpsHandler) drain(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if !validNodeRegistryID(nodeID) {
		reject(w, http.StatusBadRequest, "invalid node ID")
		return
	}
	req, ok := decodeDay2Drain(w, r)
	if !ok || r.URL.RawQuery != "" {
		reject(w, http.StatusBadRequest, "invalid node drain request")
		return
	}

	ctx := r.Context()
	if req.dryRun {
		state, err := h.cfg.LookupNode(ctx, nodeID)
		if err == nil {
			err = req.checkBudget(state)
		}
		if err != nil {
			rejectDay2Drain(w, err)
			return
		}
	} else {
		if !h.claim(nodeID) {
			reject(w, http.StatusConflict, "node drain already in progress")
			return
		}
		defer h.unclaim(nodeID)
		cordoned, version, err := h.cfg.BeginDrain(ctx, nodeID, req.checkBudget)
		if err != nil {
			rejectDay2Drain(w, err)
			return
		}
		ctx = nodeagent.WithDrainPolicyVersion(ctx, version)
		reason := "resumed"
		if cordoned {
			reason = "cordoned"
			h.cfg.Events.Append(observability.ClusterOpEvent{Kind: observability.EventNodeCordoned, NodeID: nodeID, Reason: "drain"})
		}
		h.cfg.Events.Append(observability.ClusterOpEvent{Kind: observability.EventNodeDrainStarted, NodeID: nodeID, Reason: reason})
	}

	result := day2DrainResult{NodeID: nodeID, DryRun: req.dryRun}
	code := http.StatusOK
	sandboxes, err := h.cfg.ListSandboxes(ctx, nodeID)
	if err != nil {
		code, result.Status, result.Message = http.StatusServiceUnavailable, "failed", "node sandboxes unavailable"
	} else {
		opts := NodeDrainOptions{GracePeriod: time.Duration(req.graceSeconds) * time.Second, DryRun: req.dryRun}
		var onProgress func(DrainProgressEvent)
		if !req.dryRun {
			onProgress = h.recordDrainProgress
		}
		report, err := h.cfg.Evictor.Drain(ctx, nodeID, sandboxes, opts, onProgress)
		result.Hibernated, result.Terminated, result.Failed = report.Hibernated, report.Terminated, report.Failed
		result.Skipped, result.Remaining = report.Skipped, report.Remaining
		result.Progress.Evicted = report.Hibernated + report.Terminated
		result.Progress.Processed = result.Progress.Evicted + report.Failed + report.Skipped
		if !req.dryRun {
			// The plan cannot prove that previously admitted work is gone.
			after, listErr := h.cfg.ListSandboxes(ctx, nodeID)
			if listErr == nil {
				_, result.Remaining = h.cfg.Evictor.plan(after)
			} else if err == nil {
				err = listErr
			}
		}
		switch {
		case err != nil && result.Progress.Processed == 0:
			code, result.Status, result.Message = http.StatusServiceUnavailable, "failed", "node drain unavailable"
		case err != nil:
			result.Status, result.Message = "partial", "node drain did not complete"
		case req.dryRun:
			result.Status = "planned"
		case result.Remaining > 0:
			result.Status = "partial"
		default:
			result.Status = "completed"
		}
	}

	if !req.dryRun {
		message := result.Message
		if code == http.StatusOK {
			message = fmt.Sprintf("hibernated=%d terminated=%d failed=%d skipped=%d remaining=%d",
				result.Hibernated, result.Terminated, result.Failed, result.Skipped, result.Remaining)
		}
		h.cfg.Events.Append(observability.ClusterOpEvent{
			Kind: observability.EventNodeDrainCompleted, NodeID: nodeID, Reason: result.Status, Message: message,
		})
	}
	writeJSON(w, code, result)
}

func rejectDay2Drain(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, nodeagent.ErrNotFound), errors.Is(err, ErrRegisteredNodeNotFound):
		reject(w, http.StatusNotFound, "node not found")
	case errors.Is(err, ErrClusterDisruptionBudgetExceeded):
		reject(w, http.StatusConflict, "cluster disruption budget exceeded")
	default:
		reject(w, http.StatusServiceUnavailable, "node drain unavailable")
	}
}

func (h *Day2OpsHandler) recordDrainProgress(progress DrainProgressEvent) {
	ev := observability.ClusterOpEvent{NodeID: progress.NodeID, SandboxID: progress.SandboxID, Reason: string(progress.Action)}
	switch {
	case progress.Err != nil:
		ev.Kind, ev.Message = "sandbox.drain.failed", "sandbox eviction failed"
	case progress.Action == DrainActionHibernateRemote:
		ev.Kind = observability.EventSandboxRemoteHibernated
	case progress.Action == DrainActionTerminate:
		ev.Kind = string(observability.EventSandboxTerminated)
	case progress.Action == DrainActionSkip:
		ev.Kind = "sandbox.drain.skipped"
	}
	h.cfg.Events.Append(ev)
}

func (h *Day2OpsHandler) events(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		reject(w, http.StatusBadRequest, "invalid cluster events query")
		return
	}
	nodeID, limit, after := "", 100, uint64(0)
	for key, values := range query {
		if len(values) != 1 {
			reject(w, http.StatusBadRequest, "invalid cluster events query")
			return
		}
		value := values[0]
		var valid bool
		switch key {
		case "node":
			nodeID, valid = value, validNodeRegistryID(value)
		case "limit":
			n, err := strconv.ParseUint(value, 10, 16)
			limit, valid = int(n), err == nil && n >= 1 && n <= 1000
		case "after":
			after, err = strconv.ParseUint(value, 10, 64)
			valid = err == nil
		}
		if !valid {
			reject(w, http.StatusBadRequest, "invalid cluster events query")
			return
		}
	}
	var page observability.ClusterEventPage
	if pg, ok := h.cfg.Events.(*PostgresClusterEventStore); ok {
		page, err = pg.ListPageContext(r.Context(), limit, after, nodeID)
		if err != nil {
			logPGClusterEventError("list_page", err)
			reject(w, http.StatusServiceUnavailable, "cluster events unavailable")
			return
		}
	} else {
		page = h.cfg.Events.ListPage(limit, after, nodeID)
	}
	if page.Events == nil {
		page.Events = []observability.ClusterOpEvent{}
	}
	writeJSON(w, http.StatusOK, page)
}
