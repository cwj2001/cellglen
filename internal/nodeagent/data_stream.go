package nodeagent

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"os"
	"slices"
	"sync"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

var (
	errDataStreamClock   = &guestproxy.Error{Status: http.StatusServiceUnavailable, Message: "execution lease clock unavailable"}
	errDataStreamExpired = &guestproxy.Error{Status: http.StatusGone, Message: "sandbox expired"}
	// These causes stay private. Successful body/caller cleanup must never be
	// mistaken for authorization revocation by handler-local I/O control.
	errDataStreamComplete = errors.New("execution data streams complete")
	errDataStreamRevoked  = errors.New("execution data grant revoked")
)

// A group exists only while streams hold one READY grant. Execution generation
// identifies the execution, not a lifetime revision; expiry is bound separately.
type dataStreamGrant struct {
	owner    core.ExecutionOwner
	token    string
	deadline dataStreamDeadline
}

type dataStreamDeadline struct {
	deadlineNS uint64
}

type dataStreamGroup struct {
	grant   dataStreamGrant
	ctx     context.Context
	cancel  context.CancelCauseFunc
	timer   *os.File
	streams map[*dataStreamRegistration]struct{}
	stop    sync.Once
}

type dataStreamRegistration struct {
	agent     *Agent
	guestPort int // zero for non-proxy streams, e.g. the credential broker
	publicApp bool
	id        string
	group     *dataStreamGroup
	cancel    context.CancelCauseFunc
	stop      func() bool
	once      sync.Once
}

func (a *Agent) dataStreamGrantLocked(ctx context.Context, i core.Instance) (dataStreamGrant, error) {
	if a.selfFenced.Load() {
		return dataStreamGrant{}, errDataStreamRevoked
	}
	if err := ctx.Err(); err != nil {
		return dataStreamGrant{}, err
	}
	if err := a.lifeCtx.Err(); err != nil {
		return dataStreamGrant{}, err
	}
	deadline, err := a.dataStreamDeadlineLocked(i)
	if err != nil {
		return dataStreamGrant{}, err
	}
	return dataStreamGrant{owner: i.Owner, token: i.AccessToken, deadline: deadline}, nil
}

// The caller owns closing any unlinked stale group.
func (a *Agent) dataStreamGroupLocked(id string, grant dataStreamGrant) (live, stale *dataStreamGroup) {
	group := a.dataStreams[id]
	if group != nil && (group.grant != grant || group.ctx.Err() != nil) {
		a.unlinkDataStreamGroupLocked(id, group)
		return nil, group
	}
	return group, nil
}

func (a *Agent) installDataStreamGroupLocked(id string, grant dataStreamGrant, timer *os.File) *dataStreamGroup {
	ctx, cancel := context.WithCancelCause(a.lifeCtx)
	group := &dataStreamGroup{grant: grant, ctx: ctx, cancel: cancel, timer: timer, streams: make(map[*dataStreamRegistration]struct{})}
	if a.dataStreams == nil {
		a.dataStreams = make(map[string]*dataStreamGroup)
	}
	a.dataStreams[id] = group
	a.wg.Add(1)
	go a.waitDataStreamDeadline(id, group)
	return group
}

func (a *Agent) revokeDisallowedPortsLocked() {
	for _, group := range a.dataStreams {
		for stream := range group.streams {
			if port := stream.guestPort; port != 0 && port != core.EnvdPort && !a.allowsAppPortLocked(port) {
				stream.cancel(errDataStreamRevoked)
			}
		}
	}
}

func (a *Agent) revokeDisallowedPublicAppsLocked(ports []int) {
	for _, group := range a.dataStreams {
		for stream := range group.streams {
			if stream.publicApp {
				if _, allowed := slices.BinarySearch(ports, stream.guestPort); !allowed {
					stream.cancel(errDataStreamRevoked)
				}
			}
		}
	}
}

func (a *Agent) attachDataStreamLocked(ctx context.Context, id string, group *dataStreamGroup, port int, publicApp bool) (context.Context, func()) {
	streamCtx, cancel := context.WithCancelCause(ctx)
	registration := &dataStreamRegistration{agent: a, id: id, group: group, cancel: cancel, guestPort: port, publicApp: publicApp}
	registration.stop = context.AfterFunc(group.ctx, func() { cancel(context.Cause(group.ctx)) })
	group.streams[registration] = struct{}{}
	a.wg.Add(1)
	return streamCtx, registration.finish
}

// registerDataStreamLocked follows the final gate and target validation in the
// same critical section. No transition can slip between admission and custody.
func (a *Agent) registerDataStreamLocked(ctx context.Context, i core.Instance) (context.Context, func(), error) {
	return a.registerPortStreamLocked(ctx, i, 0, false)
}

func (a *Agent) registerPortStreamLocked(ctx context.Context, i core.Instance, port int, publicApp bool) (context.Context, func(), error) {
	grant, err := a.dataStreamGrantLocked(ctx, i)
	if err != nil {
		return nil, nil, err
	}
	group, stale := a.dataStreamGroupLocked(i.ID, grant)
	if stale != nil {
		stale.close(errDataStreamRevoked)
	}
	if group == nil {
		timer, err := openDataStreamTimer(grant.deadline)
		if err != nil {
			return nil, nil, err
		}
		group = a.installDataStreamGroupLocked(i.ID, grant, timer)
	}
	streamCtx, finish := a.attachDataStreamLocked(ctx, i.ID, group, port, publicApp)
	return streamCtx, finish, nil
}

func (registration *dataStreamRegistration) finish() {
	registration.once.Do(func() {
		registration.stop()
		registration.cancel(errDataStreamComplete)
		a := registration.agent
		var detached *dataStreamGroup
		a.mu.Lock()
		delete(registration.group.streams, registration)
		if len(registration.group.streams) == 0 {
			detached = registration.group
			a.unlinkDataStreamGroupLocked(registration.id, detached)
		}
		a.mu.Unlock()
		if detached != nil {
			detached.close(errDataStreamComplete)
		}
		a.wg.Done()
	})
}

func (a *Agent) waitDataStreamDeadline(id string, group *dataStreamGroup) {
	defer a.wg.Done()
	// timerfd returns one eight-byte expiry counter. Any read completion is
	// terminal: expiry, short read, or clock/read failure all revoke the grant.
	// Cancellation cannot wait for gate SQL or lifecycle work holding Agent.mu.
	var counter [8]byte
	n, err := group.timer.Read(counter[:])
	if err != nil || n != len(counter) || binary.NativeEndian.Uint64(counter[:]) == 0 {
		group.close(errDataStreamClock)
	} else {
		group.close(errDataStreamExpired)
	}
	cause := context.Cause(group.ctx)
	if cause == errDataStreamComplete {
		return // The last registration unlinked the group before closing it.
	}
	a.mu.Lock()
	a.detachDataStreamGroupLocked(id, group, cause)
	a.mu.Unlock()
	a.guestTransport.Evict(id)
	a.retireEgressBrokerPool(id)
}

func (group *dataStreamGroup) close(cause error) {
	group.stop.Do(func() {
		// Mark cancellation before closing the descriptor. An expected Close
		// wakes the waiter without turning it into a separate clock failure.
		group.cancel(cause)
		_ = group.timer.Close()
	})
}

// Unlink by pointer, never SID alone: an old waiter or final body Close must
// not remove a replacement READY grant.
func (a *Agent) unlinkDataStreamGroupLocked(id string, group *dataStreamGroup) {
	if a.dataStreams[id] == group {
		delete(a.dataStreams, id)
		if len(a.dataStreams) == 0 {
			a.dataStreams = nil
		}
	}
}

// Context callbacks close bodies asynchronously; no guest socket or body
// is closed while Agent.mu is held.
func (a *Agent) detachDataStreamGroupLocked(id string, group *dataStreamGroup, cause error) {
	if group == nil {
		return
	}
	a.unlinkDataStreamGroupLocked(id, group)
	group.close(cause)
}

// extendDataStreamsLocked updates an active stream group's timer after a
// confirmed extend-only journal lease commit. Any clock, timer, or elapsed-
// deadline error fails closed by revoking the group.
func (a *Agent) extendDataStreamsLocked(id string, i core.Instance) {
	group := a.dataStreams[id]
	if group == nil {
		return
	}
	if group.ctx.Err() != nil {
		a.detachDataStreamGroupLocked(id, group, context.Cause(group.ctx))
		return
	}
	deadline, err := a.dataStreamDeadlineLocked(i)
	if err != nil {
		a.detachDataStreamGroupLocked(id, group, errDataStreamClock)
		return
	}
	if group.grant.owner != i.Owner || group.grant.token != i.AccessToken || deadline.deadlineNS < group.grant.deadline.deadlineNS {
		a.detachDataStreamGroupLocked(id, group, errDataStreamRevoked)
		return
	}
	if deadline == group.grant.deadline {
		return
	}
	if err := rearmDataStreamTimer(group.timer, deadline); err != nil {
		cause := errDataStreamClock
		if errors.Is(err, errDataStreamExpired) {
			cause = errDataStreamExpired
		}
		a.detachDataStreamGroupLocked(id, group, cause)
		return
	}
	if group.ctx.Err() != nil {
		a.detachDataStreamGroupLocked(id, group, context.Cause(group.ctx))
		return
	}
	group.grant.deadline = deadline
}

func (a *Agent) invalidateDataStreamsLocked(id string) {
	a.detachDataStreamGroupLocked(id, a.dataStreams[id], errDataStreamRevoked)
	a.guestTransport.Evict(id)
	a.retireEgressBrokerPool(id)
}

func (a *Agent) closeDataStreamsLocked() {
	for id, group := range a.dataStreams {
		a.detachDataStreamGroupLocked(id, group, errDataStreamRevoked)
	}
}
