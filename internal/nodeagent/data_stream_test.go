package nodeagent

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func TestLocalDataStreamTerminatesAtReadyLeaseExpiry(t *testing.T) {
	const prefix = "guest stream prefix\n"
	guestCanceled := make(chan struct{})
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, prefix)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(guestCanceled)
	}))
	// The real guest server is independent of the modeled VM: engine Remove
	// cannot terminate this response and accidentally satisfy the assertion.
	defer guest.Close()
	h, initial, _ := newBudgetAgent(t, guest.URL, 1, false)
	mustOK(t, h.agent.Remove(context.Background(), initial.ID))
	request := h.request()
	request.TimeoutSeconds = 1
	instance, err := h.agent.Create(context.Background(), request)
	mustOK(t, err)

	// This is only a test watchdog, not an expiry-latency SLA. Explicit caller
	// cancellation and body cleanup also unblock old code before fixture Close.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	response, err := budgetDataRequest(t, ctx, h.agent, instance, "/files")
	mustOK(t, err)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("stream admission status = %d, want 200", response.StatusCode)
	}
	gotPrefix := make([]byte, len(prefix))
	_, err = io.ReadFull(response.Body, gotPrefix)
	mustOK(t, err)
	if string(gotPrefix) != prefix {
		t.Fatalf("stream prefix = %q, want %q", gotPrefix, prefix)
	}
	if !time.Now().Before(instance.ExpiresAt) {
		t.Fatal("fixture did not admit and read the stream before lease expiry")
	}
	if h.agent.guestTransport.active.Load() != 1 {
		t.Fatal("open response did not retain its forwarding permit")
	}

	type bodyResult struct {
		data []byte
		err  error
	}
	terminated := make(chan bodyResult, 1)
	go func() {
		data, err := io.ReadAll(response.Body)
		terminated <- bodyResult{data: data, err: err}
	}()
	select {
	case result := <-terminated:
		if ctx.Err() != nil {
			t.Fatal("response terminated only after the test watchdog canceled it")
		}
		if time.Now().Before(instance.ExpiresAt) {
			t.Fatalf("response terminated before its authoritative lease: %v", result.err)
		}
		// Either EOF or a transport cancellation error may terminate an already
		// admitted response; neither may append a synthetic terminal frame.
		if len(result.data) != 0 {
			t.Fatalf("stream appended bytes after exact guest prefix: %q (error %v)", result.data, result.err)
		}
	case <-ctx.Done():
		t.Fatal("admitted response survived READY lease expiry until the test watchdog")
	}
	select {
	case <-guestCanceled:
		if ctx.Err() != nil {
			t.Fatal("guest canceled only after the test watchdog")
		}
	case <-ctx.Done():
		t.Fatal("guest request survived lease expiry until the test watchdog")
	}
	// Observe release before closing the consumer body, so caller cleanup
	// cannot mask a leaked permit after lifetime termination.
	budgetIdle(t, h.agent)
	if ctx.Err() != nil {
		t.Fatal("forwarding permit settled only after the test watchdog")
	}
}

// The modeled engine supplies READY authority; the stream deadline uses the
// real Linux CLOCK_REALTIME timerfd. This is not Firecracker VM qualification.
func TestLocalDataStreamExpiresWhileAgentMutexIsHeld(t *testing.T) {
	guestCanceled := make(chan struct{})
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "prefix\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(guestCanceled)
	}))
	defer guest.Close()
	h, initial, _ := newBudgetAgent(t, guest.URL, 1, false)
	mustOK(t, h.agent.Remove(context.Background(), initial.ID))
	request := h.request()
	request.TimeoutSeconds = 1
	instance, err := h.agent.Create(context.Background(), request)
	mustOK(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := budgetDataRequest(t, ctx, h.agent, instance, "/files")
	mustOK(t, err)
	defer response.Body.Close()
	prefix := make([]byte, len("prefix\n"))
	_, err = io.ReadFull(response.Body, prefix)
	mustOK(t, err)
	if !time.Now().Before(instance.ExpiresAt) {
		t.Fatal("fixture lease was not live")
	}
	// Gate SQL and lifecycle work may hold mu at expiry. The group's timerfd
	// waiter must cancel its stream without first acquiring that mutex.
	func() {
		h.agent.mu.Lock()
		defer h.agent.mu.Unlock()
		select {
		case <-guestCanceled:
			if ctx.Err() != nil {
				t.Fatal("lease expiry cancellation waited for the test watchdog")
			}
			if time.Now().Before(instance.ExpiresAt) {
				t.Fatal("stream ended before its authoritative lease deadline")
			}
		case <-ctx.Done():
			t.Fatal("lease deadline could not cancel while Agent.mu was held")
		}
	}()
	_, _ = io.Copy(io.Discard, response.Body)
	if cause := context.Cause(response.Request.Context()); cause != errDataStreamExpired {
		t.Fatalf("lease termination cause = %v, want lease expiry", cause)
	}
	budgetIdle(t, h.agent)
}

func TestLocalDataStreamFailsClosedOnDeadlineReadFailure(t *testing.T) {
	guestCanceled := make(chan struct{})
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "prefix\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(guestCanceled)
	}))
	defer guest.Close()
	h, instance, _ := newBudgetAgent(t, guest.URL, 1, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	response, err := budgetDataRequest(t, ctx, h.agent, instance, "/files")
	mustOK(t, err)
	defer response.Body.Close()
	prefix := make([]byte, len("prefix\n"))
	_, err = io.ReadFull(response.Body, prefix)
	mustOK(t, err)
	// Fault injection removes the actual clock descriptor, not guest I/O. The
	// production consumer must fail closed even with registry cleanup blocked.
	func() {
		h.agent.mu.Lock()
		defer h.agent.mu.Unlock()
		timer := h.agent.dataStreams[instance.ID].timer
		mustOK(t, timer.Close())
		select {
		case <-guestCanceled:
			if ctx.Err() != nil {
				t.Fatal("clock failure settled only after the test watchdog")
			}
		case <-ctx.Done():
			t.Fatal("failed deadline read left the guest stream live")
		}
	}()
	if !time.Now().Before(instance.ExpiresAt) {
		t.Fatal("fixture expired instead of exercising a deadline read failure")
	}
	_, _ = io.Copy(io.Discard, response.Body)
	if cause := context.Cause(response.Request.Context()); cause != errDataStreamClock {
		t.Fatalf("failed deadline read cause = %v, want clock failure", cause)
	}
	budgetIdle(t, h.agent)
}

func TestLocalDataStreamRejectsInvalidLeaseDeadlineBeforeGuestAdmission(t *testing.T) {
	var calls atomic.Int32
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer guest.Close()
	h, instance, _ := newBudgetAgent(t, guest.URL, 1, false)
	for _, test := range []struct {
		name       string
		expiresAt  time.Time
		wantStatus int
	}{
		{name: "zero", expiresAt: time.Time{}, wantStatus: 503},
		{name: "epoch-zero", expiresAt: time.Unix(0, 0).UTC(), wantStatus: 503},
		{name: "negative", expiresAt: time.Unix(-1, 0).UTC(), wantStatus: 503},
		{name: "absolute-overflow", expiresAt: time.Unix(math.MaxInt64/int64(time.Second)+1, 0).UTC(), wantStatus: 503},
		{name: "already-expired", expiresAt: time.Now().Add(-time.Second).UTC(), wantStatus: 410},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := instance
			candidate.ExpiresAt = test.expiresAt
			h.agent.mu.Lock()
			_, finish, err := h.agent.registerDataStreamLocked(context.Background(), candidate)
			h.agent.mu.Unlock()
			if finish != nil {
				finish()
			}
			var policy *guestproxy.Error
			if !errors.As(err, &policy) || policy.Status != test.wantStatus {
				t.Fatalf("registration error = %v, want status %d", err, test.wantStatus)
			}
			if calls.Load() != 0 || h.agent.guestTransport.active.Load() != 0 {
				t.Fatal("invalid lease deadline contacted the guest or acquired a permit")
			}
		})
	}
}

func TestLocalDataStreamOldGroupCleanupCannotCancelReplacement(t *testing.T) {
	firstCanceled := make(chan struct{})
	releaseSecond := make(chan struct{})
	var calls atomic.Int32
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		io.WriteString(w, "prefix\n")
		w.(http.Flusher).Flush()
		if call == 1 {
			<-r.Context().Done()
			close(firstCanceled)
			return
		}
		select {
		case <-r.Context().Done():
		case <-releaseSecond:
			io.WriteString(w, "suffix\n")
		}
	}))
	defer guest.Close()
	h, instance, _ := newBudgetAgent(t, guest.URL, 2, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, err := budgetDataRequest(t, ctx, h.agent, instance, "/files")
	mustOK(t, err)
	defer first.Body.Close()
	prefix := make([]byte, len("prefix\n"))
	_, err = io.ReadFull(first.Body, prefix)
	mustOK(t, err)

	// Invalidate the active grant, then open a replacement stream through the
	// real consumer seam. Registration starts a new group while old waiter/body
	// cleanup must not cancel or release the replacement group.
	h.agent.mu.Lock()
	h.agent.invalidateDataStreamsLocked(instance.ID)
	h.agent.mu.Unlock()
	second, err := budgetDataRequest(t, ctx, h.agent, instance, "/files")
	mustOK(t, err)
	defer second.Body.Close()
	select {
	case <-firstCanceled:
		if ctx.Err() != nil {
			t.Fatal("superseded stream survived until the test watchdog")
		}
	case <-ctx.Done():
		t.Fatal("superseded stream did not terminate")
	}
	_, _ = io.Copy(io.Discard, first.Body)
	mustOK(t, first.Body.Close())
	mustOK(t, first.Body.Close())
	if cause := context.Cause(first.Request.Context()); cause != errDataStreamRevoked {
		t.Fatalf("superseded stream cause = %v, want authorization revocation", cause)
	}
	if h.agent.guestTransport.active.Load() != 1 {
		t.Fatal("old completion released or canceled the replacement's permit")
	}
	close(releaseSecond)
	body, err := io.ReadAll(second.Body)
	mustOK(t, err)
	if string(body) != "prefix\nsuffix\n" {
		t.Fatalf("old group cleanup damaged the replacement stream: %q", body)
	}
	if cause := context.Cause(second.Request.Context()); cause != errDataStreamComplete {
		t.Fatalf("normal response cleanup cause = %v, want non-revoking completion", cause)
	}
	budgetIdle(t, h.agent)
}

// This writer exposes the same ResponseController write-deadline seam as a
// native writer, but gives the test an exact blocked-Write admission barrier.
// Its separate cleanup channel is never released before outcome assertions.
type dataStreamRaceWriter struct {
	*httptest.ResponseRecorder
	writing     chan struct{}
	interrupted chan struct{}
	cleanup     chan struct{}
	once        sync.Once
}

func (w *dataStreamRaceWriter) Write([]byte) (int, error) {
	close(w.writing)
	select {
	case <-w.interrupted:
		return 0, context.DeadlineExceeded
	case <-w.cleanup:
		return 0, io.ErrClosedPipe
	}
}

func (*dataStreamRaceWriter) SetReadDeadline(time.Time) error { return nil }

func (w *dataStreamRaceWriter) SetWriteDeadline(time.Time) error {
	w.once.Do(func() { close(w.interrupted) })
	return nil
}

func TestLocalDataStreamRevocationBodyCloseRaceInterruptsOriginalWrite(t *testing.T) {
	// There is no consumer seam for pausing context.cancelCtx between closing
	// Done and scheduling one particular AfterFunc. Exercise that real race
	// instead, without replacing cancellation or installing global test hooks.
	// Two runnable Ps let cleanup overtake callback scheduling; do not silently
	// qualify this race on a single-P runner or alter its global scheduler.
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("revocation/body-close scheduling race requires GOMAXPROCS >= 2")
	}
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "guest-prefix\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer guest.Close()
	const streamCount = 64
	h, instance, _ := newBudgetAgent(t, guest.URL, 2*streamCount, false)
	// Keep the revocation race at 64 streams on a single grant.
	h.agent.guestTransport.perSandbox = streamCount
	watchdog, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type cleanupResult struct {
		cause error
		err   error
	}
	type heldStream struct {
		response *http.Response
		writer   *dataStreamRaceWriter
		cleaned  chan cleanupResult
		done     chan struct{}
		cancels  []context.CancelFunc
	}
	streams := make([]heldStream, 0, streamCount)
	defer func() {
		// A failed assertion must not strand a blocked writer, guest response,
		// or handler finish. This path does not invoke RevokeStreamIO or the
		// deadline control whose delivery the assertions are measuring.
		for _, stream := range streams {
			close(stream.writer.cleanup)
			_ = stream.response.Body.Close()
			for _, stop := range stream.cancels {
				stop()
			}
			<-stream.done
		}
	}()
	for range streamCount {
		writer := &dataStreamRaceWriter{
			ResponseRecorder: httptest.NewRecorder(),
			writing:          make(chan struct{}),
			interrupted:      make(chan struct{}),
			cleanup:          make(chan struct{}),
		}
		// The watchdog is observation-only: it must not cancel this caller
		// and supply a missing authorization-driven write interruption.
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		bound, finish := guestproxy.BindStreamIO(writer, request)
		response, err := budgetDataRequest(t, bound.Context(), h.agent, instance, "/files")
		if err != nil {
			finish()
			mustOK(t, err)
		}
		stream := heldStream{
			response: response, writer: writer,
			cleaned: make(chan cleanupResult, 1), done: make(chan struct{}),
			cancels: make([]context.CancelFunc, 1024),
		}
		streamCtx := response.Request.Context()
		// Bounded ordinary context consumers widen the Done-closed/callback-
		// scheduling interval without fake grant/SQL state or callback hooks.
		for i := range stream.cancels {
			_, stream.cancels[i] = context.WithCancel(streamCtx)
		}
		streams = append(streams, stream)
		go func() {
			defer close(stream.done)
			defer func() {
				if value := recover(); value != nil && value != http.ErrAbortHandler {
					t.Errorf("bound handler finish panic = %v", value)
				}
			}()
			defer finish()
			_, _ = writer.Write([]byte("pending downstream output"))
		}()
		go func() {
			<-streamCtx.Done()
			cause := context.Cause(streamCtx)
			// Real admitted-body cleanup may race authorization AfterFunc
			// scheduling, but it never precedes observable grant cancellation.
			err := response.Body.Close()
			stream.cleaned <- cleanupResult{cause: cause, err: err}
		}()
		prefixRead := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(response.Body, make([]byte, len("guest-prefix\n")))
			prefixRead <- err
		}()
		select {
		case err := <-prefixRead:
			mustOK(t, err)
		case <-watchdog.Done():
			t.Fatal("fixture did not read the real admitted guest prefix")
		}
		select {
		case <-writer.writing:
		case <-watchdog.Done():
			t.Fatal("fixture did not enter the original blocked Write")
		}
		select {
		case <-stream.done:
			t.Fatal("fixture did not retain the original blocked Write")
		default:
		}
	}
	if h.agent.guestTransport.active.Load() != streamCount {
		t.Fatal("fixture did not hold all 64 real guest forwarding permits")
	}
	// One public accepted removal revokes the one actual grant shared by all
	// 64 admitted streams. No direct RevokeStreamIO call supplies interruption.
	mustOK(t, h.agent.Remove(watchdog, instance.ID))
	for _, stream := range streams {
		select {
		case result := <-stream.cleaned:
			if !errors.Is(result.cause, errDataStreamRevoked) {
				t.Fatalf("body cleanup preceded authorization revocation: cause=%v", result.cause)
			}
			mustOK(t, result.err)
		case <-watchdog.Done():
			t.Fatal("revoked admitted body cleanup did not settle")
		}
	}
	allDone := make(chan struct{})
	go func() {
		for _, stream := range streams {
			<-stream.done
		}
		close(allDone)
	}()
	select {
	case <-allDone:
		if watchdog.Err() != nil {
			t.Fatal("blocked original Writes settled only at the test watchdog")
		}
	case <-watchdog.Done():
		interrupted := 0
		for _, stream := range streams {
			select {
			case <-stream.writer.interrupted:
				interrupted++
			default:
			}
		}
		t.Fatalf("authorization was revoked and all bodies closed, but only %d/%d original blocked writers received interruption", interrupted, streamCount)
	}
	budgetIdle(t, h.agent)
}

func TestLocalDataStreamLeaseExpiresWhileFinalGuestChunkWriteIsBlocked(t *testing.T) {
	const payload = "finite guest body\n"
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "18")
		io.WriteString(w, payload)
	}))
	defer guest.Close()
	h, initial, _ := newBudgetAgent(t, guest.URL, 1, false)
	mustOK(t, h.agent.Remove(context.Background(), initial.ID))
	request := h.request()
	request.TimeoutSeconds = 1
	instance, err := h.agent.Create(context.Background(), request)
	mustOK(t, err)

	writer := &dataStreamRaceWriter{
		ResponseRecorder: httptest.NewRecorder(),
		writing:          make(chan struct{}),
		interrupted:      make(chan struct{}),
		cleanup:          make(chan struct{}),
	}
	// The original HTTP scope has no caller deadline. Only node grant expiry
	// may interrupt its writer before the observation-only test watchdog.
	original := httptest.NewRequest(http.MethodGet, "/", nil)
	bound, finish := guestproxy.BindStreamIO(writer, original)
	response, err := budgetDataRequest(t, bound.Context(), h.agent, instance, "/files")
	if err != nil {
		finish()
		mustOK(t, err)
	}
	defer response.Body.Close()
	if response.ContentLength != 18 {
		finish()
		t.Fatalf("fixture Content-Length = %d, want 18", response.ContentLength)
	}
	// Leave exactly one real guest byte unread. HTTP's fixed-length body then
	// returns that last positive byte together with EOF, before its consumer
	// attempts the final original-output Write.
	prefix := make([]byte, 17)
	_, err = io.ReadFull(response.Body, prefix)
	if err != nil {
		finish()
		mustOK(t, err)
	}
	if string(prefix) != "finite guest body" {
		finish()
		t.Fatalf("fixture guest prefix = %q", prefix)
	}
	type lastReadResult struct {
		data string
		n    int
		err  error
	}
	lastRead := make(chan lastReadResult, 1)
	handlerDone := make(chan struct{})
	defer func() {
		// Assertion failure must release the controlled writer without
		// supplying the deadline-control delivery being measured.
		close(writer.cleanup)
		_ = response.Body.Close()
		<-handlerDone
	}()
	go func() {
		defer close(handlerDone)
		defer func() {
			if value := recover(); value != nil && value != http.ErrAbortHandler {
				t.Errorf("bound final-chunk handler finish panic = %v", value)
			}
		}()
		defer finish()
		defer response.Body.Close()
		var chunk [16]byte
		n, err := response.Body.Read(chunk[:])
		lastRead <- lastReadResult{data: string(chunk[:n]), n: n, err: err}
		if n > 0 {
			_, _ = writer.Write(chunk[:n])
		}
	}()
	watchdog, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	select {
	case result := <-lastRead:
		if result.n != 1 || result.data != "\n" || result.err != io.EOF {
			t.Fatalf("fixture final guest Read = (%d, %q, %v), want (1, newline, EOF)", result.n, result.data, result.err)
		}
	case <-watchdog.Done():
		t.Fatal("fixture did not finish the real finite guest response")
	}
	select {
	case <-writer.writing:
	case <-watchdog.Done():
		t.Fatal("fixture did not enter final original-output Write")
	}
	if !time.Now().Before(instance.ExpiresAt) {
		t.Fatal("fixture did not hold the final chunk Write before READY lease expiry")
	}
	select {
	case <-handlerDone:
		t.Fatal("ordinary upstream EOF terminated original output before lease expiry")
	default:
	}
	// The upstream body has finished, and its forwarding permit may already
	// have settled. The still-blocked original HTTP scope nevertheless retains
	// the node grant's deadline obligation until handler completion.
	select {
	case <-writer.interrupted:
		if watchdog.Err() != nil {
			t.Fatal("final chunk Write was interrupted only at the test watchdog")
		}
		if time.Now().Before(instance.ExpiresAt) {
			t.Fatal("normal upstream EOF was mistaken for authorization revocation")
		}
	case <-watchdog.Done():
		t.Fatalf("upstream EOF completed before READY expiry, but final original-output Write survived its lease (active guest permits: %d)", h.agent.guestTransport.active.Load())
	}
	select {
	case <-handlerDone:
		if watchdog.Err() != nil {
			t.Fatal("original HTTP scope finished only at the test watchdog")
		}
	case <-watchdog.Done():
		t.Fatal("lease interruption did not settle the original HTTP scope")
	}
	budgetIdle(t, h.agent)
}
