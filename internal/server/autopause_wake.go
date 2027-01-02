package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type wakeDataTarget struct {
	s    *sandboxGateway
	node *executionNode
}

type trafficWakeService interface {
	MaybeWakeForTraffic(context.Context, guestproxy.Request, core.ExecutionOwner) (bool, *guestproxy.Error)
}

func (s *sandboxGateway) wakeableDataTarget(node *executionNode) datagateway.DataTarget {
	return wakeDataTarget{s: s, node: node}
}

func (w wakeDataTarget) TCPRouteContext() context.Context { return w.node.routeCtx }

func (w wakeDataTarget) DataTarget(ctx context.Context, id, token string, guestPort int) (url.URL, http.RoundTripper, error) {
	target, transport, err := w.node.service.DataTarget(ctx, id, token, guestPort)
	if err == nil && target.Path == "" {
		return target, transport, nil
	}
	selected := guestproxy.TargetSelection(ctx, id, token, guestPort)
	if selected.BootstrapPortCookie {
		return target, transport, err
	}
	if err != nil {
		var problem *guestproxy.Error
		if errors.As(err, &problem) && problem.Status == http.StatusServiceUnavailable {
			if writer, ok := ctx.Value(targetResponseKey{}).(http.ResponseWriter); ok {
				retryAfterUnavailable(writer, problem.Status)
			}
			return target, transport, err
		}
		if problem == nil || problem.IsTerminalFailure() || !(problem.Status == http.StatusConflict || problem.Status == http.StatusGone ||
			problem.Status == http.StatusBadGateway && guestPort == core.EnvdPort) {
			return target, transport, err
		}
		woke, wakeErr := w.maybeWake(ctx, selected, false)
		if wakeErr != nil {
			return url.URL{}, nil, wakeErr
		}
		if !woke {
			return target, transport, err
		}
		target, transport, err = w.node.service.DataTarget(ctx, id, token, guestPort)
	}
	// A relay can refuse the upgrade only at RoundTrip. No tunnel bytes
	// cross the relay until 101, so only the empty handshake is replayable.
	if err == nil && target.Path != "" && selected.IsTCPTunnel() {
		transport = &tcpWakeTransport{transport: transport, wake: w, selected: selected}
	}
	return target, transport, err
}

type tcpWakeTransport struct {
	transport http.RoundTripper
	wake      wakeDataTarget
	selected  guestproxy.Request
}

func (t *tcpWakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.transport.RoundTrip(req)
	if err != nil || resp == nil || !guestproxy.IsTCPTunnelUpgrade(req) || req.Body != nil && req.Body != http.NoBody ||
		resp.StatusCode != http.StatusConflict && resp.StatusCode != http.StatusGone {
		return resp, err
	}

	// Release the relay connection before waiting, retaining the bounded
	// refusal for callers whose sandbox has traffic auto-resume disabled.
	var body bytes.Buffer
	if resp.Body != nil {
		io.Copy(&body, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}
	// Nothing can reach the guest before 101, so this body is the pinned
	// relay's refusal. An ordinary suspension 410 remains wakeable.
	if guestproxy.ParseTerminalRefusal(resp.StatusCode, body.Bytes()) == nil {
		woke, err := t.wake.maybeWake(req.Context(), t.selected, false)
		if err != nil {
			return nil, err
		}
		if woke {
			return t.transport.RoundTrip(req.Clone(req.Context()))
		}
	}
	refusal := *resp
	refusal.Body = io.NopCloser(&body)
	if refusal.ContentLength > int64(body.Len()) {
		refusal.ContentLength = int64(body.Len())
		refusal.Header.Del("Content-Length")
	}
	return &refusal, nil
}

func isSuspendedState(state string) bool {
	return state == "paused" || state == "hibernated" || state == "remote-hibernated"
}

func (w wakeDataTarget) wakeTimeout() time.Duration {
	if seconds := w.s.cfg.Worker.OperationTimeoutSeconds; seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	return time.Minute
}

func pendingWakeObservation(err error) bool {
	var pending *nodeagent.Error
	return errors.Is(err, nodeagent.ErrConflict) || errors.As(err, &pending) && (pending.Pending || pending.Code == "expired")
}

// Older suspension services may omit the binding between expiry and reaper
// admission. Wait for credentials independently; never join a wake without them.
func (w wakeDataTarget) trafficInstance(ctx context.Context, id string) (core.Instance, error) {
	i, err := w.node.service.Instance(ctx, id)
	var execution *nodeagent.Error
	if i.ID != "" || !errors.As(err, &execution) || execution.Code != "expired" {
		return i, err
	}
	if _, local := w.node.service.(trafficWakeService); local {
		return i, err
	}
	if _, ok := w.node.service.(nodeagent.SuspensionService); !ok {
		return i, err
	}
	ctx, cancel := context.WithTimeout(ctx, w.wakeTimeout())
	defer cancel()
	for i.ID == "" && pendingWakeObservation(err) {
		select {
		case <-ctx.Done():
			return i, err
		case <-time.After(20 * time.Millisecond):
			i, err = w.node.service.Instance(ctx, id)
		}
	}
	return i, err
}

// Instance can carry an authenticated unknown observation alongside a pending
// error during suspension. It is enough to wait, never enough to issue Resume.
func (w wakeDataTarget) wakeInstance(ctx context.Context, selected guestproxy.Request) (core.Instance, error) {
	i, err := w.trafficInstance(ctx, selected.ID)
	if err != nil {
		if !pendingWakeObservation(err) {
			return core.Instance{}, err
		}
		if i.ID == "" {
			return core.Instance{}, nodeagent.ErrConflict
		}
		i.State = "unknown"
	}
	if i.Owner != w.node.info.Owner {
		return core.Instance{}, &guestproxy.Error{Status: http.StatusUnauthorized, Message: "invalid sandbox credentials"}
	}
	// Use the same credential checks as node admission, including both
	// credentials when supplied. No caller may join a wake on just routing.
	publicAppPorts := w.s.liveConfig().PublicAppPorts
	var problem *guestproxy.Error
	if core.IsDirectPortMappings(i.Ports) && selected.GuestPort != core.EnvdPort {
		w.s.router.mu.RLock()
		allowed := w.node.info.AllowsHTTPPort(selected.GuestPort)
		w.s.router.mu.RUnlock()
		problem = selected.CheckDirectAccess(&i, publicAppPorts, allowed)
	} else {
		problem = selected.CheckAccess(&i, publicAppPorts)
	}
	if problem != nil {
		return core.Instance{}, problem
	}
	return i, nil
}

func (w wakeDataTarget) maybeWake(ctx context.Context, selected guestproxy.Request, prewarm bool) (bool, error) {
	// Bound authentication by ctx, but keep a prewarm admitted until the
	// shared wake (which has its own timeout) finishes, even during shutdown.
	waitCtx := ctx
	if prewarm {
		waitCtx = context.WithoutCancel(ctx)
	}
	if local, ok := w.node.service.(trafficWakeService); ok {
		woke, problem := local.MaybeWakeForTraffic(waitCtx, selected, w.node.info.Owner)
		if problem != nil {
			return false, problem
		}
		return woke, waitCtx.Err()
	}
	svc, ok := w.node.service.(nodeagent.SuspensionService)
	if !ok {
		return false, nil
	}
	// Every waiter must authenticate independently, even when a valid request
	// has already started the shared resume.
	i, err := w.wakeInstance(ctx, selected)
	if err != nil {
		if problem, ok := err.(*guestproxy.Error); ok {
			return false, problem
		}
		return false, nil
	}
	if !i.TrafficAutoResume() || (!isSuspendedState(i.State) && i.State != "unknown" && i.State != "suspension-pending" && i.State != "running") {
		return false, nil
	}
	ch := w.s.wakeGroup.DoChan(selected.ID, func() (any, error) {
		base := w.s.wakeBaseCtx
		if base == nil {
			base = context.Background()
		}
		wakeCtx, cancel := context.WithTimeout(base, w.wakeTimeout())
		defer cancel()
		return nil, w.resumeForTraffic(wakeCtx, selected, svc)
	})
	select {
	case <-waitCtx.Done():
		return false, waitCtx.Err()
	case res := <-ch:
		return res.Err == nil, res.Err
	}
}

func (w wakeDataTarget) resumeForTraffic(ctx context.Context, selected guestproxy.Request, svc nodeagent.SuspensionService) error {
	id := selected.ID
	for {
		current, err := w.wakeInstance(ctx, selected)
		if errors.Is(err, nodeagent.ErrConflict) || err == nil && (current.State == "unknown" || current.State == "suspension-pending") {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(20 * time.Millisecond):
				continue
			}
		}
		if err != nil {
			return err
		}
		if current.State == "running" {
			return nil
		}
		if !current.TrafficAutoResume() || !isSuspendedState(current.State) {
			return nodeagent.ErrConflict
		}
		break
	}
	op, err := core.NewExecutionID(w.node.info.RouteTag, false)
	if err != nil {
		return err
	}
	resumed, err := svc.Resume(ctx, id, op)
	if err != nil {
		return err
	}
	if !completedSuspension(resumed, id, "running", w.node.info.Owner) {
		return nodeagent.ErrConflict
	}
	if resumed.AutoPauseTimeoutSeconds == 0 && !resumed.ExpiresAt.After(time.Now().Add(time.Second)) {
		_, err = w.node.service.SetTimeout(ctx, nodeagent.TimeoutRequest{ID: id, OperationID: op + ":t", TimeoutSeconds: w.s.liveConfig().DefaultTimeoutSeconds, ExtendOnly: true})
	}
	return err
}
