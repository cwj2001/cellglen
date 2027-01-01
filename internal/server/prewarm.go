package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

// maxConcurrentPrewarms bounds the distinct sandboxes this controller wakes
// ahead of traffic at once, so a prewarm burst cannot monopolize a node.
const maxConcurrentPrewarms = 32

// prewarmTracker admits at most one background wake per sandbox and lets
// Close drain them. The zero value is ready to use.
type prewarmTracker struct {
	mu       sync.Mutex
	closed   bool
	inflight map[string]struct{}
	wg       sync.WaitGroup
}

type prewarmAdmission int

const (
	prewarmStarted prewarmAdmission = iota
	prewarmJoined
	prewarmSaturated
	prewarmClosed
)

func (p *prewarmTracker) admit(id string) prewarmAdmission {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.closed:
		return prewarmClosed
	case p.inflight == nil:
		p.inflight = make(map[string]struct{}, maxConcurrentPrewarms)
	}
	if _, ok := p.inflight[id]; ok {
		return prewarmJoined
	}
	if len(p.inflight) >= maxConcurrentPrewarms {
		return prewarmSaturated
	}
	p.inflight[id] = struct{}{}
	p.wg.Add(1)
	return prewarmStarted
}

func (p *prewarmTracker) done(id string) {
	p.mu.Lock()
	delete(p.inflight, id)
	p.mu.Unlock()
	p.wg.Done()
}

// close refuses new prewarms and waits for admitted ones. Callers cancel the
// wake base context first so the waits are short.
func (p *prewarmTracker) close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.wg.Wait()
}

// isPrewarmRequest keeps a prewarm authenticated by X-Access-Token on the
// control plane. A request that names a guest by sandbox header or host is
// still data traffic, whatever its path.
func (s *sandboxGateway) isPrewarmRequest(r *http.Request) bool {
	if r.Method != http.MethodPost || guestproxy.HasHostSelection(r, s.liveConfig().SandboxDomain) {
		return false
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/v2/sandboxes/")
	if !ok {
		return false
	}
	id, ok := strings.CutSuffix(rest, "/prewarm")
	if !ok || id == "" || strings.Contains(id, "/") {
		return false
	}
	for key := range r.Header {
		if strings.EqualFold(key, "E2b-Sandbox-Id") || strings.EqualFold(key, "E2b-Sandbox-Port") {
			return false
		}
	}
	return true
}

func prewarmReply(w http.ResponseWriter, status int, id, state string) {
	writeJSON(w, status, map[string]string{"sandboxID": id, "status": state})
}

// prewarm starts an autoPause wake without waiting for the restore. It joins
// the same singleflight as data-plane traffic, so concurrent prewarms and
// requests resume the sandbox once. Credentials are checked against the live
// instance before any wake is admitted.
func (s *sandboxGateway) prewarm(w http.ResponseWriter, r *http.Request) {
	apiKey := s.validAPIKey(r.Header.Values("X-API-KEY"))
	if apiKey {
		observability.MarkTraceAuthorized(r.Context())
	}
	tokens := r.Header.Values("X-Access-Token")
	if !apiKey && (len(tokens) != 1 || tokens[0] == "") {
		reject(w, http.StatusUnauthorized, "invalid API key or sandbox credentials")
		return
	}
	if err := emptyBody(w, r); err != nil {
		reject(w, http.StatusBadRequest, "prewarm takes no options")
		return
	}
	id := r.PathValue("id")
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	lookupCtx := r.Context()
	if !apiKey {
		// A token cannot be trusted before the live binding is checked.
		lookupCtx = observability.WithUnsampledTrace(lookupCtx)
	}
	i, err := node.service.Instance(lookupCtx, id)
	if apiKey {
		if s.rejectIfFailed(w, i, err) {
			return
		}
	} else if sandboxFailureCode(i, err) != "" {
		// A terminal lookup cannot authenticate a traffic token. Do not
		// disclose the failure cause even to callers with a former token.
		reject(w, http.StatusUnauthorized, "invalid API key or sandbox credentials")
		return
	}
	if err != nil {
		// An autoPause lease past its deadline, or a settling suspension,
		// is reported with an authenticated observation. Anything else is
		// gone or busy.
		if !pendingWakeObservation(err) || i.ID == "" {
			s.instanceError(w, err)
			return
		}
		i.State = "unknown"
	}
	selected := guestproxy.Request{ID: id, GuestPort: core.EnvdPort}
	if apiKey {
		if i.AccessToken == "" || i.Owner != node.info.Owner {
			s.instanceError(w, nodeagent.ErrConflict)
			return
		}
		// The shared wake re-authenticates every waiter with traffic
		// credentials; an operator acts with the sandbox's current token.
		selected.Token = i.AccessToken
	} else {
		selected.Token = tokens[0]
		if i.Owner != node.info.Owner {
			reject(w, http.StatusUnauthorized, "invalid sandbox credentials")
			return
		}
	}
	if problem := selected.CheckAccess(&i, s.liveConfig().PublicAppPorts); problem != nil {
		reject(w, problem.Status, problem.Message)
		return
	}
	if !apiKey {
		observability.MarkTraceAuthorized(r.Context())
	}
	switch {
	case i.State == "running":
		prewarmReply(w, http.StatusOK, id, "running")
		return
	case !isSuspendedState(i.State) && i.State != "unknown" && i.State != "suspension-pending":
		s.instanceError(w, nodeagent.ErrConflict)
		return
	case !i.TrafficAutoResume():
		reject(w, http.StatusConflict, "sandbox does not have traffic auto-resume; resume it explicitly")
		return
	}
	_, local := node.service.(trafficWakeService)
	_, remote := node.service.(nodeagent.SuspensionService)
	if !local && !remote {
		reject(w, http.StatusNotImplemented, "remote suspension is not supported")
		return
	}
	base := s.wakeBaseCtx
	if base == nil {
		base = context.Background()
	}
	if base.Err() != nil {
		reject(w, http.StatusServiceUnavailable, "controller is shutting down")
		return
	}
	switch s.prewarms.admit(id) {
	case prewarmClosed:
		reject(w, http.StatusServiceUnavailable, "controller is shutting down")
		return
	case prewarmSaturated:
		w.Header().Set("Retry-After", "1")
		reject(w, http.StatusServiceUnavailable, "too many concurrent prewarms")
		return
	case prewarmStarted:
		target := wakeDataTarget{s: s, node: node}
		go func() {
			defer s.prewarms.done(id)
			ctx, cancel := context.WithTimeout(base, target.wakeTimeout())
			defer cancel()
			if _, err := target.maybeWake(ctx, selected, true); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("sandbox prewarm failed", "sandboxID", id, "error", err)
			}
		}()
	}
	prewarmReply(w, http.StatusAccepted, id, "waking")
}
