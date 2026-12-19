package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"

	"github.com/cwj2001/cellglen/internal/codeinterp"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/managementjson"
)

const maxCodeBodyBytes = codeinterp.MaxCodeBytes + 64<<10

type codeInterpreterState struct {
	mu      sync.Mutex
	manager *codeinterp.Manager
	closed  bool
}

func (s *sandboxGateway) codeInterpreter() *codeinterp.Manager {
	state := &s.interpreter
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.manager == nil && !state.closed {
		backend := codeinterp.EnvdBackend{Resolve: func(ctx context.Context, id, token string) (url.URL, http.RoundTripper, error) {
			target, err := s.resolveDataTarget(id)
			if err != nil {
				return url.URL{}, nil, err
			}
			return target.DataTarget(ctx, id, token, core.EnvdPort)
		}}
		state.manager = codeinterp.NewManager(codeinterp.ManagerConfig{Backend: backend})
	}
	return state.manager
}

func (s *sandboxGateway) cleanupCodeInterpreter(id string) {
	s.interpreter.mu.Lock()
	m := s.interpreter.manager
	s.interpreter.mu.Unlock()
	if m != nil {
		m.CleanupSandbox(id)
	}
}

func (s *sandboxGateway) closeCodeInterpreter() {
	s.interpreter.mu.Lock()
	s.interpreter.closed = true
	m := s.interpreter.manager
	s.interpreter.mu.Unlock()
	if m != nil {
		_ = m.Close()
	}
}

func (s *sandboxGateway) registerCodeInterpreterRoutes(mux *http.ServeMux) func(*http.Request) bool {
	const base = "/v1/sandboxes/{id}/code/"
	routes := map[string]func(http.ResponseWriter, *http.Request, *codeinterp.Manager, codeinterp.SandboxSession){
		"POST " + base + "contexts":               createCodeContext,
		"GET " + base + "contexts":                listCodeContexts,
		"DELETE " + base + "contexts/{contextID}": deleteCodeContext,
		"POST " + base + "execute":                executeCode,
	}
	for pattern, handle := range routes {
		mux.HandleFunc(pattern, s.managementInput(func(w http.ResponseWriter, r *http.Request) {
			session, ok := s.authenticateCodeInterpreter(w, r)
			if !ok {
				return
			}
			m := s.codeInterpreter()
			if m == nil {
				codeInterpreterError(w, codeinterp.ErrKernelUnavailable)
				return
			}
			handle(w, r, m, session)
		}))
	}
	// Only these exact patterns accept a lone guest token on the management
	// plane. Explicit sandbox selectors and getHost always select the guest.
	return func(r *http.Request) bool {
		if r.Header["E2b-Sandbox-Id"] != nil || r.Header["E2b-Sandbox-Port"] != nil ||
			r.Header["X-Access-Token"] == nil || guestproxy.HasHostSelection(r, s.cfg.SandboxDomain) {
			return false
		}
		_, pattern := mux.Handler(r)
		return routes[pattern] != nil
	}
}

func (s *sandboxGateway) authenticateCodeInterpreter(w http.ResponseWriter, r *http.Request) (codeinterp.SandboxSession, bool) {
	var session codeinterp.SandboxSession
	keys := r.Header.Values("X-API-KEY")
	if len(keys) != 0 && !s.validAPIKey(keys) {
		reject(w, 401, "invalid API key")
		return session, false
	}
	tokens := r.Header.Values("X-Access-Token")
	if len(tokens) > 1 || len(tokens) == 1 && tokens[0] == "" {
		reject(w, 401, "invalid sandbox credentials")
		return session, false
	}
	if len(keys) == 0 && len(tokens) == 0 {
		reject(w, 401, "invalid credentials")
		return session, false
	}
	id := r.PathValue("id")
	ctx := r.Context()
	node, err := s.router.resolve(id)
	target := wakeDataTarget{s: s, node: node}
	var instance core.Instance
	if err == nil {
		instance, err = target.trafficInstance(ctx, id)
	}
	if err != nil && instance.AutoPause && pendingWakeObservation(err) {
		// A pending observation can authenticate a waiter, never a running session.
		instance.State, err = "unknown", nil
	}
	if err != nil {
		if len(keys) == 0 {
			reject(w, 401, "invalid sandbox credentials")
		} else {
			s.instanceError(w, err)
		}
		return session, false
	}
	if instance.ID != id || instance.Owner != node.info.Owner || len(tokens) == 1 && !guestproxy.MatchToken(instance.AccessToken, tokens[0]) {
		reject(w, 401, "invalid sandbox credentials")
		return session, false
	}
	// Context lookups and existing kernels may never call DataTarget. Join the
	// traffic wake only after checking every supplied credential, then reload
	// the active lease and recheck the same binding before exposing a session.
	if instance.AutoPause && instance.State != "running" {
		selected := guestproxy.Request{ID: id, Token: instance.AccessToken, GuestPort: core.EnvdPort}
		woke, wakeErr := target.maybeWake(ctx, selected)
		if wakeErr == nil && woke {
			instance, wakeErr = target.wakeInstance(ctx, selected)
		}
		if wakeErr != nil {
			s.instanceError(w, wakeErr)
			return session, false
		}
	}
	if instance.State != "running" {
		s.cleanupCodeInterpreter(id)
		reject(w, 409, "sandbox is not running")
		return session, false
	}
	return codeinterp.SandboxSession{ID: instance.ID, AccessToken: instance.AccessToken, Owner: instance.Owner, ExpiresAt: instance.ExpiresAt}, true
}

func codeInterpreterError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, codeinterp.ErrInvalidRequest), errors.Is(err, codeinterp.ErrUnsupportedLanguage):
		reject(w, 400, err.Error())
	case errors.Is(err, codeinterp.ErrContextNotFound):
		reject(w, 404, codeinterp.ErrContextNotFound.Error())
	case errors.Is(err, codeinterp.ErrTooManyContexts):
		reject(w, 429, codeinterp.ErrTooManyContexts.Error())
	default:
		reject(w, 502, codeinterp.ErrKernelUnavailable.Error())
	}
}

func createCodeContext(w http.ResponseWriter, r *http.Request, m *codeinterp.Manager, session codeinterp.SandboxSession) {
	var req codeinterp.CreateContextRequest
	if r.ContentLength != 0 {
		if decode(w, r, &req) != nil {
			reject(w, 400, "invalid code context request")
			return
		}
	}
	info, err := m.CreateContext(r.Context(), session, req)
	if err != nil {
		codeInterpreterError(w, err)
		return
	}
	writeJSON(w, 201, info)
}

func listCodeContexts(w http.ResponseWriter, _ *http.Request, m *codeinterp.Manager, session codeinterp.SandboxSession) {
	m.RefreshSandbox(session)
	writeJSON(w, 200, m.ListContexts(session.ID))
}

func deleteCodeContext(w http.ResponseWriter, r *http.Request, m *codeinterp.Manager, session codeinterp.SandboxSession) {
	m.RefreshSandbox(session)
	if err := m.DeleteContext(r.Context(), session.ID, r.PathValue("contextID")); err != nil {
		codeInterpreterError(w, err)
		return
	}
	w.WriteHeader(204)
}

func executeCode(w http.ResponseWriter, r *http.Request, m *codeinterp.Manager, session codeinterp.SandboxSession) {
	var req codeinterp.ExecuteRequest
	if managementjson.Decode(w, r, &req, maxCodeBodyBytes) != nil {
		reject(w, 400, "invalid code execution request")
		return
	}
	res, err := m.Execute(r.Context(), session, req)
	if err != nil {
		codeInterpreterError(w, err)
		return
	}
	writeJSON(w, 200, res)
}
