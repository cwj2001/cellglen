package nodeagent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

// Count actual descriptors, including losing preparations that never reached
// the group registry. Other descriptors can disappear during enumeration.
func countStreamTimerFDs(t *testing.T) int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	mustOK(t, err)
	count := 0
	for _, fd := range fds {
		target, err := os.Readlink("/proc/self/fd/" + fd.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		mustOK(t, err)
		if target == "anon_inode:[timerfd]" {
			count++
		}
	}
	return count
}

func TestLocalDataStreamPreparedTimerRevalidation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		extensions int
	}{
		{"peer-moved", 0},
		{"extended", 1},
		{"extended-twice", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newCacheJournal(t)
			i := insertCacheBinding(t, j, "sandbox")
			peer := netip.MustParseAddr("10.200.0.3")
			engine := &forwardPeerEngine{id: i.ID}
			engine.setPeer(peer, nil)
			a := &Agent{cfg: Config{ID: i.Owner.NodeID}, journal: j, lifeCtx: t.Context(), directPeer: engine}
			defer a.Close()
			_, rt, err := a.DataTarget(t.Context(), i.ID, i.AccessToken, core.EnvdPort)
			mustOK(t, err)

			// Resolve runs after the binding read. Publish each change there so
			// only a fresh gate after timer preparation can observe it.
			lookups := 0
			engine.resolve = func() (netip.Addr, error) {
				lookups++
				if tc.extensions == 0 && lookups > 1 {
					return netip.MustParseAddr("10.200.0.5"), nil
				}
				if lookups <= tc.extensions {
					i.ExpiresAt = i.ExpiresAt.Add(time.Minute)
					_, err := j.db.Exec("UPDATE bindings SET payload=? WHERE id=?", fixtureJSON(t, instanceWire(i)), i.ID)
					return peer, err
				}
				return peer, nil
			}
			baseline := countStreamTimerFDs(t)
			// Start with a live but superseded grant. Its final cleanup must
			// neither leave a timer open nor unlink a replacement group.
			old := i
			old.ExpiresAt = old.ExpiresAt.Add(-time.Minute)
			a.mu.Lock()
			_, finishOld, err := a.registerDataStreamLocked(t.Context(), old)
			stale := a.dataStreams[i.ID]
			a.mu.Unlock()
			mustOK(t, err)
			defer finishOld()

			selected := guestproxy.Request{ID: i.ID, Token: i.AccessToken, GuestPort: core.EnvdPort}
			_, _, finish, err := rt.(*localDataTransport).registerStream(t.Context(), selected, false)
			if context.Cause(stale.ctx) != errDataStreamRevoked {
				t.Error("superseded grant was not revoked")
			}
			finishOld()
			if finish != nil {
				a.mu.Lock()
				deadline := a.dataStreams[i.ID].grant.deadline
				a.mu.Unlock()
				finish()
				if deadline.deadlineNS != uint64(i.ExpiresAt.UnixNano()) {
					t.Fatal("installed a timer for a superseded deadline")
				}
			}
			if tc.extensions == 0 {
				if err == nil || err.Error() != "execution target changed" || finish != nil {
					t.Fatalf("accepted a moved peer: %v", err)
				}
			} else if err != nil || finish == nil {
				t.Fatalf("extended grant not admitted: %v", err)
			}
			if countStreamTimerFDs(t) != baseline {
				t.Fatal("prepared timer leaked")
			}
		})
	}
}

func TestLocalDataStreamConcurrentRoundTrip(t *testing.T) {
	const streams = 64
	for _, tc := range []struct {
		name    string
		seconds int
		cause   error
	}{
		{"complete", 60, errDataStreamComplete},
		{"expiry", 2, errDataStreamExpired},
		{"revocation", 60, errDataStreamRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			ended := make(chan error, streams)
			guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, err := io.WriteString(w, "done")
					ended <- err
				case <-r.Context().Done():
					ended <- r.Context().Err()
				}
			}))
			defer guest.Close()
			defer guest.CloseClientConnections()
			f := newStreamLifecycleFixture(t, guest.URL, 2*streams)
			a := f.harness.agent
			// Stress one timer group above the production per-sandbox cap.
			a.guestTransport.perSandbox = streams
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			i := f.create(t, tc.seconds)
			target, transport, err := a.DataTarget(ctx, i.ID, i.AccessToken, core.EnvdPort)
			mustOK(t, err)
			target.Path = "/files"
			baseline := countStreamTimerFDs(t)

			type result struct {
				response *http.Response
				err      error
			}
			results := make(chan result, streams)
			start := make(chan struct{})
			var ready sync.WaitGroup
			ready.Add(streams)
			for range streams {
				req := budgetRequest(t, ctx, target.String())
				go func() {
					ready.Done()
					<-start
					resp, err := transport.RoundTrip(req)
					results <- result{resp, err}
				}()
			}
			ready.Wait()
			close(start)
			var responses [streams]*http.Response
			for n := range responses {
				select {
				case r := <-results:
					mustOK(t, r.err)
					if r.response.StatusCode != http.StatusOK {
						t.Fatalf("stream %d: %s", n, r.response.Status)
					}
					responses[n] = r.response
				case <-ctx.Done():
					t.Fatalf("only %d streams opened", n)
				}
			}

			a.mu.Lock()
			group := a.dataStreams[i.ID]
			shared := len(a.dataStreams) == 1 && group != nil && len(group.streams) == streams
			a.mu.Unlock()
			if !shared || a.guestTransport.active.Load() != streams {
				t.Fatal("concurrent requests did not share one live group with 64 permits")
			}
			if got := countStreamTimerFDs(t) - baseline; got != 1 {
				t.Fatalf("open timerfds = %d, want one shared timer", got)
			}
			switch tc.cause {
			case errDataStreamComplete:
				close(release)
			case errDataStreamExpired:
				// Keep the periodic removal sweep from racing the real timerfd.
				a.mu.Lock()
				select {
				case <-group.ctx.Done():
				case <-ctx.Done():
				}
				a.mu.Unlock()
				mustOK(t, ctx.Err())
			case errDataStreamRevoked:
				mustOK(t, f.service.Remove(ctx, i.ID))
			}
			for range streams {
				select {
				case err := <-ended:
					if (err == nil) != (tc.cause == errDataStreamComplete) {
						t.Fatalf("unexpected guest termination: %v", err)
					}
				case <-ctx.Done():
					t.Fatal("guest requests did not terminate")
				}
			}
			if tc.cause != errDataStreamComplete {
				budgetIdle(t, a) // Caller cleanup must not mask a leaked permit.
			}
			for _, resp := range responses {
				if tc.cause == errDataStreamComplete {
					body, err := io.ReadAll(resp.Body)
					mustOK(t, err)
					if string(body) != "done" {
						t.Fatalf("incomplete response: %q", body)
					}
				}
				mustOK(t, resp.Body.Close())
				if cause := context.Cause(resp.Request.Context()); cause != tc.cause {
					t.Fatalf("stream ended with %v, want %v", cause, tc.cause)
				}
			}
			a.mu.Lock()
			detached := a.dataStreams == nil && len(group.streams) == 0
			a.mu.Unlock()
			if !detached || a.guestTransport.active.Load() != 0 || countStreamTimerFDs(t) != baseline {
				t.Fatal("stream registrations, permits or timers survived termination")
			}
			// Close joins every registered stream and timer waiter.
			closed := make(chan error, 1)
			go func() { closed <- a.Close() }()
			select {
			case err := <-closed:
				mustOK(t, err)
			case <-ctx.Done():
				t.Fatal("agent did not join stream goroutines")
			}
		})
	}
}
