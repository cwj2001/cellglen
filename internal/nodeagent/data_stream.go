package nodeagent

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"os"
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
	agent  *Agent
	id     string
	group  *dataStreamGroup
	cancel context.CancelCauseFunc
	stop   func() bool
	once   sync.Once
}

// registerDataStreamLocked follows the final gate and target validation in the
// same critical section. No transition can slip between admission and custody.
func (a *Agent) registerDataStreamLocked(ctx context.Context, i core.Instance) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := a.lifeCtx.Err(); err != nil {
		return nil, nil, err
	}
	deadline, err := a.dataStreamDeadlineLocked(i)
	if err != nil {
		return nil, nil, err
	}
	grant := dataStreamGrant{owner: i.Owner, token: i.AccessToken, deadline: deadline}
	group := a.dataStreams[i.ID]
	if group != nil && (group.grant != grant || group.ctx.Err() != nil) {
		a.detachDataStreamGroupLocked(i.ID, group, errDataStreamRevoked)
		group = nil
	}
	if group == nil {
		timer, err := openDataStreamTimer(deadline)
		if err != nil {
			return nil, nil, err
		}
		groupCtx, cancel := context.WithCancelCause(a.lifeCtx)
		group = &dataStreamGroup{grant: grant, ctx: groupCtx, cancel: cancel, timer: timer, streams: make(map[*dataStreamRegistration]struct{})}
		if a.dataStreams == nil {
			a.dataStreams = make(map[string]*dataStreamGroup)
		}
		a.dataStreams[i.ID] = group
		a.wg.Add(1)
		go a.waitDataStreamDeadline(i.ID, group)
	}
	streamCtx, cancel := context.WithCancelCause(ctx)
	registration := &dataStreamRegistration{agent: a, id: i.ID, group: group, cancel: cancel}
	registration.stop = context.AfterFunc(group.ctx, func() { cancel(context.Cause(group.ctx)) })
	group.streams[registration] = struct{}{}
	a.wg.Add(1)
	return streamCtx, registration.finish, nil
}

func (registration *dataStreamRegistration) finish() {
	registration.once.Do(func() {
		registration.stop()
		registration.cancel(errDataStreamComplete)
		a := registration.agent
		a.mu.Lock()
		delete(registration.group.streams, registration)
		if len(registration.group.streams) == 0 {
			a.detachDataStreamGroupLocked(registration.id, registration.group, errDataStreamComplete)
		}
		a.mu.Unlock()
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
	a.mu.Lock()
	a.detachDataStreamGroupLocked(id, group, cause)
	a.mu.Unlock()
	if cause != errDataStreamComplete {
		a.guestTransport.Evict(id)
	}
}

func (group *dataStreamGroup) close(cause error) {
	group.stop.Do(func() {
		// Mark cancellation before closing the descriptor. An expected Close
		// wakes the waiter without turning it into a separate clock failure.
		group.cancel(cause)
		_ = group.timer.Close()
	})
}

// Detach by pointer, never SID alone: an old waiter or final body Close must not
// cancel a replacement READY grant. Context callbacks close bodies asynchronously;
// no guest socket or body is closed while Agent.mu is held.
func (a *Agent) detachDataStreamGroupLocked(id string, group *dataStreamGroup, cause error) {
	if group == nil {
		return
	}
	if a.dataStreams[id] == group {
		delete(a.dataStreams, id)
		if len(a.dataStreams) == 0 {
			a.dataStreams = nil
		}
	}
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
}

func (a *Agent) closeDataStreamsLocked() {
	for id, group := range a.dataStreams {
		a.detachDataStreamGroupLocked(id, group, errDataStreamRevoked)
	}
}
