package nodeagent

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func NotAccepted(err error) bool {
	var e *Error
	return errors.As(err, &e) && !e.Pending && !e.Started && e.Cleaned
}

var ErrConflict = errors.New("execution conflict")

func (a *Agent) invoke(ctx context.Context, q command) (response, error) {
	if q.Operation == "info" && validCommand(q) {
		// No journal/native access: immutable observation is safe across Close.
		r := a.routineInfo(ctx)
		r.Owner = a.owner(1)
		if err := remoteError(r); err != nil {
			return r, err
		}
		return boundLocalInfo(r)
	}
	if q.Operation == "diagnostics" || q.Operation == "egressAudit" {
		if !a.mu.TryLock() {
			r := refused("diagnostics_busy")
			return r, remoteError(r)
		}
	} else {
		a.mu.Lock()
	}
	if a.closed {
		a.mu.Unlock()
		r := refused("closed")
		return r, remoteError(r)
	}
	a.wg.Add(1)
	a.mu.Unlock()
	defer a.wg.Done()
	r := a.dispatch(ctx, q, nil)
	if q.Operation != "lifetimeSet" || r.Owner.NodeID == "" {
		r.Owner = a.owner(1)
	}
	return r, remoteError(r)
}

const EnvdNotFoundMessage = "sandbox was not found"

const asyncReadyWaitTimeout = 30 * time.Second

var (
	errEnvdNotFound       = &guestproxy.Error{Status: http.StatusBadGateway, Message: EnvdNotFoundMessage}
	errTrafficCancelled   = &guestproxy.Error{Status: http.StatusServiceUnavailable, Message: "sandbox request cancelled"}
	errStartupWaitTimeout = &guestproxy.Error{Status: http.StatusServiceUnavailable, Message: "sandbox readiness wait timed out"}
	// The private relay uses Conflict for a suspended execution.
	errEnvdSuspended = &guestproxy.Error{Status: http.StatusConflict, Message: EnvdNotFoundMessage}
)

// Upgrade setup must be able to leave a contended admission queue without
// stranding a goroutine waiting for the mutex. Ordinary HTTP keeps Lock.
func (a *Agent) lockTraffic(ctx context.Context, upgrade bool) bool {
	if !upgrade {
		a.mu.Lock()
	} else if !a.mu.TryLock() {
		retry := time.NewTicker(2 * time.Millisecond)
		defer retry.Stop()
		for {
			select {
			case <-ctx.Done():
				return false
			case <-retry.C:
			}
			if a.mu.TryLock() {
				break
			}
		}
	}
	if ctx.Err() != nil {
		a.mu.Unlock()
		return false
	}
	return true
}

// On success the caller owns a.mu. Refill outside admission, then use only
// the current cache entry under the lock: a concurrent write can invalidate it.
func (a *Agent) lockTrafficInstance(ctx context.Context, selected guestproxy.Request, owner core.ExecutionOwner) (core.Instance, string, *guestproxy.Error) {
	j := a.journal
	var entry cachedInstanceEntry
	for {
		if !a.lockTraffic(ctx, selected.IsTCPTunnel() || selected.WebSocket) {
			return core.Instance{}, "", errTrafficCancelled
		}
		if a.closed || a.selfFenced.Load() {
			a.mu.Unlock()
			return core.Instance{}, "", &guestproxy.Error{Status: 503, Message: "execution node unavailable"}
		}
		j.cacheMu.RLock()
		var ok bool
		entry, ok = j.byID[selected.ID]
		j.cacheMu.RUnlock()
		if ok {
			break
		}
		a.mu.Unlock()
		if _, _, err := j.cachedInstance(ctx, selected.ID); err != nil {
			if ctx.Err() != nil {
				return core.Instance{}, "", errTrafficCancelled
			}
			if errors.Is(err, sql.ErrNoRows) && selected.GuestPort == core.EnvdPort && a.acceptsID(selected.ID, false) {
				return core.Instance{}, "", errEnvdNotFound
			}
			return core.Instance{}, "", &guestproxy.Error{Status: 401, Message: "invalid sandbox credentials"}
		}
	}
	i := entry.inst
	if i.Owner.NodeID != owner.NodeID || i.Owner.Incarnation != owner.Incarnation || i.Owner.Generation == 0 || (owner.Generation != 0 && i.Owner.Generation != owner.Generation) {
		a.mu.Unlock()
		return core.Instance{}, "", &guestproxy.Error{Status: 401, Message: "invalid sandbox credentials"}
	}
	var problem *guestproxy.Error
	if a.directPeer != nil && selected.GuestPort != core.EnvdPort {
		problem = selected.CheckDirectAccess(&i, a.publicAppPorts(), a.allowsAppPortLocked(selected.GuestPort))
	} else {
		problem = selected.CheckAccess(&i, a.publicAppPorts())
	}
	if problem != nil {
		a.mu.Unlock()
		return core.Instance{}, "", problem
	}
	return i, entry.phase, nil
}

// The phase check and any subsequent registration share the admission lock.
func (a *Agent) gateLocked(ctx context.Context, i *core.Instance, phase string, guestPort int, envdHealth, nativeEnvd bool) *guestproxy.Error {
	id := i.ID
	terminal := bindingTerminal(phase) || i.State == "queued" && (phase == "cancelling" || phase == "removing")
	if terminal || !i.ExpiresAt.IsZero() && a.instanceExpired(*i) {
		if terminal && (guestPort != core.EnvdPort || nativeEnvd) {
			code, failed, err := a.terminalFailureRefusalCode(ctx, a.journal.reader(), id, phase, *i, nil)
			if err != nil {
				return errTrafficCancelled
			}
			if failed {
				message := "sandbox failed"
				if code == "sandbox_oom_killed" {
					message = "sandbox was killed after running out of memory"
				}
				return &guestproxy.Error{Status: http.StatusGone, ErrorCode: code, Message: message}
			}
		}
		if guestPort == core.EnvdPort {
			return errEnvdNotFound
		}
		return errDataStreamExpired
	}
	if phase != "ready" || a.active[id] || i.ExpiresAt.IsZero() || a.custodyUnknown[id] || a.egressIntegrityFencedLocked(id) {
		if envdHealth {
			return errEnvdNotFound
		}
		if phase != "ready" && stableSuspensionPhase(phase) {
			if guestPort != core.EnvdPort {
				return &guestproxy.Error{Status: http.StatusGone, Message: "sandbox suspended"}
			}
			return errEnvdSuspended
		}
		return &guestproxy.Error{Status: 409, Message: "execution operation pending"}
	}
	return nil
}

func (a *Agent) guestTargetHostLocked(i core.Instance, guestPort int) (string, *guestproxy.Error) {
	if a.directPeer != nil {
		peer, err := a.directPeer.DirectPeerAddr(i.ID)
		if err != nil || !peer.IsValid() || !peer.Is4() {
			return "", &guestproxy.Error{Status: http.StatusBadGateway, Message: "sandbox endpoint unavailable"}
		}
		return netip.AddrPortFrom(peer, uint16(guestPort)).String(), nil
	}
	if port, ok := i.HostPort(guestPort); ok {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
	}
	return "", &guestproxy.Error{Status: http.StatusForbidden, Message: "sandbox port is not exposed"}
}

type relayConnKey struct{}
type uploadConnKey struct{}

func relayConnContext(ctx context.Context, conn net.Conn) context.Context {
	if tc, ok := conn.(*tls.Conn); ok {
		conn = tc.NetConn()
	}
	return context.WithValue(ctx, relayConnKey{}, conn)
}

// net/http starts its HTTP/1 disconnect read only after body EOF. While a
// streaming upload is parked, observe FIN/reset without reading any bytes,
// including when there is already unread data in the socket receive queue.
func uploadDisconnected(conn syscall.RawConn) bool {
	var closed bool
	err := conn.Control(func(fd uintptr) {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
		n, _ := unix.Poll(poll, 0) // HUP and ERR are reported implicitly.
		closed = n > 0
	})
	return err != nil || closed
}

// A failed start may still own its startup reservation while removal runs.
// Only these phases can publish a ready descriptor.
func startupWaitPhase(phase string) bool {
	return phase == "queued" || phase == "starting" || phase == "ready"
}

// A timer can win the select after the journal commits but before the
// broadcast. Cancelled or overloaded callers must not re-enter admission.
func recheckStartup(problem *guestproxy.Error) bool {
	return problem == nil || problem == errDataStreamExpired || problem == errStartupWaitTimeout
}

// Consumes a.mu. A broadcast is a reason to repeat the gate, never a grant.
// A cancelled setup must not wait for admission again to release its slot.
func (a *Agent) waitStartup(ctx context.Context, start *sandboxStartup) *guestproxy.Error {
	s := &a.starts
	if a.closed || int(s.waiters.Load()) >= s.maxWaiters {
		a.mu.Unlock()
		return &guestproxy.Error{Status: http.StatusServiceUnavailable, Message: "sandbox readiness wait capacity exhausted"}
	}
	remaining := start.expiresAt.Sub(a.wallTime())
	if remaining <= 0 {
		a.mu.Unlock()
		return errDataStreamExpired
	}
	if start.failedCh == nil {
		start.failedCh = make(chan struct{})
	}
	s.waiters.Add(1)
	timeout := s.waitTimeout
	timer := time.NewTimer(min(timeout, remaining))
	a.mu.Unlock()
	var probe <-chan time.Time
	var socket syscall.RawConn
	if conn, ok := ctx.Value(uploadConnKey{}).(syscall.Conn); ok {
		if raw, err := conn.SyscallConn(); err == nil {
			socket = raw
			tick := time.NewTicker(25 * time.Millisecond)
			defer tick.Stop()
			probe = tick.C
		}
	}
	var problem *guestproxy.Error
	for {
		select {
		case <-start.readyCh:
		case <-start.failedCh:
		case <-a.lifeCtx.Done():
		case <-ctx.Done():
			problem = &guestproxy.Error{Status: http.StatusServiceUnavailable, Message: "sandbox readiness wait cancelled"}
		case <-probe:
			if !uploadDisconnected(socket) {
				continue
			}
			problem = &guestproxy.Error{Status: http.StatusServiceUnavailable, Message: "sandbox readiness wait cancelled"}
		case <-timer.C:
			if remaining <= timeout {
				problem = errDataStreamExpired
			} else {
				problem = errStartupWaitTimeout
			}
		}
		break
	}
	timer.Stop()
	s.waiters.Add(-1)
	return problem
}

func (a *Agent) guestTarget(ctx context.Context, selected guestproxy.Request, owner core.ExecutionOwner, envdHealth bool) (*localDataTransport, *guestproxy.Error) {
	i, phase, problem := a.lockTrafficInstance(ctx, selected, owner)
	if problem != nil {
		return nil, problem
	}
	if start := a.starts.byID[selected.ID]; start != nil && !selected.BootstrapPortCookie && !envdHealth && startupWaitPhase(phase) {
		wait := a.waitStartup(ctx, start)
		if !recheckStartup(wait) {
			return nil, wait
		}
		// Re-authenticate against the current binding before reporting a
		// failure, including when the startup deadline expired.
		i, phase, problem = a.lockTrafficInstance(ctx, selected, owner)
		if problem != nil {
			return nil, problem
		}
		if wait != nil && startupWaitPhase(phase) {
			a.mu.Unlock()
			if wait == errDataStreamExpired && selected.GuestPort == core.EnvdPort {
				return nil, errEnvdNotFound
			}
			return nil, wait
		}
	}
	defer a.mu.Unlock()
	if problem := a.gateLocked(ctx, &i, phase, selected.GuestPort, envdHealth, guestproxy.IsNativeEnvdRoute(ctx)); problem != nil {
		return nil, problem
	}
	t := &localDataTransport{
		agent: a, id: selected.ID, token: selected.Token, trafficToken: selected.TrafficToken, guestPort: selected.GuestPort, signedFile: selected.SignedFile,
		owner: i.Owner, target: url.URL{Scheme: "http"}, portTokenAuth: portTokenAuthMode(selected),
	}
	if selected.BootstrapPortCookie {
		return t, nil
	}
	t.target.Host, problem = a.guestTargetHostLocked(i, selected.GuestPort)
	if problem != nil {
		return nil, problem
	}
	// Both relay and DataTarget reach this point only after authorization.
	if a.balloon != nil {
		a.balloon.MarkSandboxActive(i.ID, a.wallTime())
	}
	if selected.GuestPort == core.EnvdPort && i.Metadata["cellglen.io/rollout-seed"] != "" {
		t.rollout = map[string]string{
			"CELLGLEN_ROLLOUT_SEED":     i.EnvVars["CELLGLEN_ROLLOUT_SEED"],
			"CELLGLEN_FIXED_CLOCK_UNIX": i.EnvVars["CELLGLEN_FIXED_CLOCK_UNIX"],
		}
		if v, ok := i.EnvVars["CELLGLEN_ROLLOUT_BRANCH"]; ok {
			t.rollout["CELLGLEN_ROLLOUT_BRANCH"] = v
		}
	}
	return t, nil
}

func (a *Agent) DataTarget(ctx context.Context, id, token string, guestPort int) (url.URL, http.RoundTripper, error) {
	selected := guestproxy.TargetSelection(ctx, id, token, guestPort)
	t, e := a.guestTarget(ctx, selected, a.owner(0), guestPort == core.EnvdPort && guestproxy.IsEnvdHealthProbe(ctx))
	if e == errEnvdSuspended {
		return url.URL{}, nil, errEnvdNotFound
	}
	if e != nil {
		return url.URL{}, nil, e
	}
	if !selected.BootstrapPortCookie {
		a.recordActivity(id, 0)
	}
	if auth, signed := guestproxy.TCPSNIAuthFromContext(ctx); signed {
		return t.target, &localSNITunnel{local: t, auth: auth}, nil
	}
	return t.target, t, nil
}

// A colocated gateway has no HTTP server connection to hijack. Perform the
// same last-moment lease/owner/port check and hand off a lease-bound socket.
type localSNITunnel struct {
	local *localDataTransport
	auth  guestproxy.TCPSNIAuth
}

func (s *localSNITunnel) RoundTrip(r *http.Request) (*http.Response, error) {
	t := s.local
	if !validSNIUpgrade(r, t.target, s.auth) {
		return nil, &Error{Code: "access_denied", Cleaned: true}
	}
	selected := guestproxy.TargetSelection(r.Context(), t.id, "", t.guestPort)
	ctx, _, finish, err := t.registerStream(r.Context(), selected, false)
	if err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	conn, err := firecracker.SlotPeerDialContext(nil)(dialCtx, "tcp", t.target.Host)
	cancel()
	if err != nil {
		finish()
		return nil, err
	}
	t.agent.recordActivity(t.id, 1)
	body := newForwardingBody(ctx, conn, func() {
		t.agent.recordActivity(t.id, -1)
		finish()
	})
	h := http.Header{"Connection": {"Upgrade"}, "Upgrade": {guestproxy.TCPTunnelUpgradeProtocol}}
	h.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	// Unlike a remote upgrade there is no relay socket for the gateway to
	// watch. Carry the final lease through the in-process upgrade handoff.
	return &http.Response{StatusCode: http.StatusSwitchingProtocols, Header: h, Body: body, Request: r.WithContext(ctx)}, nil
}

type localDataTransport struct {
	agent         *Agent
	id, token     string
	trafficToken  string
	guestPort     int
	signedFile    *guestproxy.SignedFileAuth
	portTokenAuth string
	owner         core.ExecutionOwner
	target        url.URL
	rollout       map[string]string
	relay         bool
}

func (t *localDataTransport) validateTargetLocked(ctx context.Context, selected guestproxy.Request, i *core.Instance, phase string, envdHealth bool) error {
	if i.Owner != t.owner {
		return &guestproxy.Error{Status: 401, Message: "invalid sandbox credentials"}
	}
	if selected.ID != t.id || selected.GuestPort != t.guestPort || t.target.Scheme != "http" {
		return errors.New("execution target changed")
	}
	if e := t.agent.gateLocked(ctx, i, phase, selected.GuestPort, envdHealth, guestproxy.IsNativeEnvdPath(selected.Path)); e != nil {
		return e
	}
	if selected.BootstrapPortCookie {
		return nil
	}
	host, e := t.agent.guestTargetHostLocked(*i, selected.GuestPort)
	if e != nil {
		return e
	}
	if t.target.Host != host {
		return errors.New("execution target changed")
	}
	return nil
}

func (t *localDataTransport) registerStream(ctx context.Context, selected guestproxy.Request, envdHealth bool) (context.Context, string, func(), error) {
	a := t.agent
	// Bound the final SQLite recheck, never the registered stream itself.
	lookupCtx := guestproxy.TCPTunnelSetupContext(ctx)
	var preparedTimer *os.File
	var preparedDeadline dataStreamDeadline
	for attempts := 0; ; attempts++ {
		// A prepared timer conveys no authority. Repeat every check after
		// opening it, and attach under the same lock as the final gate.
		i, phase, problem := a.lockTrafficInstance(lookupCtx, selected, t.owner)
		if problem != nil {
			if preparedTimer != nil {
				_ = preparedTimer.Close()
			}
			return nil, "", nil, problem
		}
		err := t.validateTargetLocked(lookupCtx, selected, &i, phase, envdHealth)
		var grant dataStreamGrant
		if err == nil {
			grant, err = a.dataStreamGrantLocked(lookupCtx, i)
		}
		if err != nil {
			a.mu.Unlock()
			if preparedTimer != nil {
				_ = preparedTimer.Close()
			}
			return nil, "", nil, err
		}

		group, stale := a.dataStreamGroupLocked(i.ID, grant)
		if group == nil && preparedTimer != nil && preparedDeadline == grant.deadline {
			group = a.installDataStreamGroupLocked(i.ID, grant, preparedTimer)
			preparedTimer = nil
		}
		var streamCtx context.Context
		var finish func()
		if group != nil {
			streamCtx, finish = a.attachDataStreamLocked(ctx, i.ID, group, t.guestPort, selected.PublicApp)
		} else if attempts == 2 {
			// Two successive extensions raced preparation. Make progress
			// under the lock using the same path as broker admission.
			streamCtx, finish, err = a.registerPortStreamLocked(ctx, i, t.guestPort, selected.PublicApp)
		}
		a.mu.Unlock()

		if stale != nil {
			stale.close(errDataStreamRevoked)
		}
		if preparedTimer != nil {
			_ = preparedTimer.Close()
		}
		if finish != nil || err != nil {
			return streamCtx, i.AccessToken, finish, err
		}
		preparedDeadline = grant.deadline
		preparedTimer, err = openDataStreamTimer(preparedDeadline)
		if err != nil {
			return nil, "", nil, err
		}
	}
}

var strippedLocalDataHeaders = [...]string{
	textproto.CanonicalMIMEHeaderKey(HeaderNodeID),
	textproto.CanonicalMIMEHeaderKey(HeaderIncarnation),
	textproto.CanonicalMIMEHeaderKey(HeaderGeneration),
	textproto.CanonicalMIMEHeaderKey(HeaderClusterID),
	textproto.CanonicalMIMEHeaderKey(HeaderPublicApp),
	textproto.CanonicalMIMEHeaderKey(HeaderPortTokenAuth),
	HeaderPublicHost,
	textproto.CanonicalMIMEHeaderKey("X-API-KEY"),
	textproto.CanonicalMIMEHeaderKey("E2b-Sandbox-Id"),
	textproto.CanonicalMIMEHeaderKey("E2b-Sandbox-Port"),
	guestproxy.HeaderTrafficAccessToken,
}

func (t *localDataTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != t.target.Scheme || r.URL.Host != t.target.Host {
		return nil, errors.New("invalid execution target")
	}
	selected, validated := guestproxy.MatchValidatedOutbound(r, t.id, t.token, t.guestPort)
	if !validated {
		var e *guestproxy.Error
		selected, e = guestproxy.InspectWithTargetOptions(r, t.id, t.token, t.guestPort, r.URL.EscapedPath(), guestproxy.InspectOptions{PublicAppPorts: t.agent.publicAppPorts()})
		if e != nil {
			return nil, e
		}
		if t.signedFile != nil && (selected.SignedFile == nil || *selected.SignedFile != *t.signedFile) {
			return nil, &guestproxy.Error{Status: 401, Message: "invalid sandbox credentials"}
		}
	}
	if portTokenAuthMode(selected) != t.portTokenAuth || selected.TrafficToken != t.trafficToken {
		return nil, &guestproxy.Error{Status: 401, Message: "invalid sandbox credentials"}
	}
	if selected.BootstrapPortCookie {
		i, phase, problem := t.agent.lockTrafficInstance(r.Context(), selected, t.owner)
		if problem != nil {
			return nil, problem
		}
		err := t.validateTargetLocked(r.Context(), selected, &i, phase, false)
		t.agent.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
	}
	envdHealth := r.Method == http.MethodGet && selected.GuestPort == core.EnvdPort && selected.Path == "/health"
	ctx, accessToken, finishStream, err := t.registerStream(r.Context(), selected, envdHealth)
	if err != nil {
		if err == errEnvdSuspended || err == errDataStreamExpired && selected.GuestPort == core.EnvdPort {
			return nil, errEnvdNotFound
		}
		return nil, err
	}
	t.agent.recordActivity(t.id, 1)
	// Authorization revocation, unlike normal body/caller cleanup, must also
	// interrupt the original HTTP handler's input/output. AfterFunc runs this
	// outside Agent.mu; the bound handler joins native-control lifetime.
	revokeIO := func() {
		cause := context.Cause(ctx)
		if errors.Is(cause, errDataStreamExpired) || errors.Is(cause, errDataStreamClock) || errors.Is(cause, errDataStreamRevoked) {
			guestproxy.RevokeStreamIO(r.Context())
		}
	}
	stopIO := context.AfterFunc(ctx, revokeIO)
	complete := func() {
		// Done can close before its AfterFunc starts. If cleanup wins the
		// callback's stop race, deliver any already-observable revocation
		// synchronously before releasing registration. If it loses, leave
		// the callback running: joining it can deadlock reentrant body Close.
		if stopIO() {
			revokeIO()
		}
		t.agent.recordActivity(t.id, -1)
		finishStream()
	}
	// The original HTTP scope, when present, owns registration through final
	// output, not merely upstream EOF. Register outside Agent.mu: an already
	// finished scope may complete synchronously. Without a scope, retain the
	// existing body/error handoff and explicit-Close duplex lifetime.
	scopeOwned := guestproxy.AfterStreamIO(r.Context(), complete)
	handedOff := scopeOwned
	defer func() {
		if !handedOff {
			complete()
		}
	}()
	if scopeOwned && selected.IsTCPTunnel() {
		// The local handoff uses the lease-bound context; setup cancellation
		// is independent of this registration and the original HTTP scope.
		if err := guestproxy.ServeBoundTCPTunnel(ctx); err != nil {
			return nil, err
		}
	}
	var out *http.Request
	if validated {
		out = r.WithContext(ctx)
	} else {
		out = r.Clone(ctx)
	}
	out.URL.Path = selected.Path
	out.URL.RawPath = selected.RawPath
	guestproxy.StripPrivateHeaders(out.Header, strippedLocalDataHeaders[:])
	guestproxy.StripPrivateHeaders(out.Trailer, strippedLocalDataHeaders[:])
	delete(out.Trailer, "X-Access-Token")
	guestproxy.StripScopedPortCookies(out.Header)
	guestproxy.StripScopedPortCookies(out.Trailer)
	if selected.GuestPort == core.EnvdPort {
		out.Host = t.target.Host
		if out.Header == nil {
			out.Header = make(http.Header, 1)
		}
		if cur := out.Header["X-Access-Token"]; len(cur) != 1 || cur[0] != accessToken {
			out.Header["X-Access-Token"] = []string{accessToken}
		}
	} else {
		delete(out.Header, "X-Access-Token")
		if !t.relay && !validated && !guestproxy.HasValidatedAppForwarding(r, t.id, t.guestPort) {
			guestproxy.RewriteAppForwarding(out, r, "")
		}
	}
	reserve := selected.GuestPort == core.EnvdPort && shortEnvdUnary(out)
	response, err := t.agent.guestTransport.roundTripFor(t.id, out, t.rollout, reserve)
	if err != nil {
		return nil, err
	}
	if !scopeOwned {
		// Preserve duplex writes and keep execution lifetime until explicit
		// Close after read-half EOF, using the permit's cancellation handoff.
		response.Body = newForwardingBody(ctx, response.Body, complete)
		handedOff = true
	}
	return response, nil
}
