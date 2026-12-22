// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func newTestPTYSession(t *testing.T, cfg PTYSessionStoreConfig, opts ...PTYSessionOption) (*PTYSessionStore, *PTYSession, net.Conn) {
	t.Helper()
	store := NewPTYSessionStore(cfg)
	pty, shell := net.Pipe()
	t.Cleanup(func() {
		_ = shell.Close()
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	session, err := store.Create("shell", pty, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return store, session, shell
}

func attachTestPTY(t *testing.T, store *PTYSessionStore) *PTYAttachment {
	t.Helper()
	a, err := store.Attach("shell")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func writeTestPTY(t *testing.T, w io.Writer, text string) {
	t.Helper()
	if n, err := io.WriteString(w, text); err != nil || n != len(text) {
		t.Errorf("wrote %d of %d bytes: %v", n, len(text), err)
	}
}

func readTestPTY(t *testing.T, r io.Reader, want string) {
	t.Helper()
	buf := make([]byte, len(want))
	if n, err := io.ReadFull(r, buf); err != nil || string(buf) != want {
		t.Fatalf("read %q, %v; want %q", buf[:n], err, want)
	}
}

func TestPTYSessionDetachAndReconnectReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, session, shell := newTestPTYSession(t, PTYSessionStoreConfig{})
		first := attachTestPTY(t, store)
		writeTestPTY(t, shell, "prompt> unread ")
		readTestPTY(t, first, "prompt> ")
		first.Detach()
		writeTestPTY(t, shell, "while away\n")
		synctest.Wait()

		next, err := store.TryAttach(session.ID())
		if err != nil {
			t.Fatal(err)
		}
		readTestPTY(t, next, "unread while away\n")
		go writeTestPTY(t, next, "pwd\n")
		readTestPTY(t, shell, "pwd\n")
		writeTestPTY(t, shell, "/tmp\n")
		readTestPTY(t, next, "/tmp\n")

		writeTestPTY(t, shell, "goodbye\n")
		_ = shell.Close()
		<-session.Done()
		readTestPTY(t, next, "goodbye\n")
		if n, err := next.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("after drain: read %d, %v; want 0, EOF", n, err)
		}
	})
}

func TestPTYSessionRingBufferWrapAround256KiB(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, session, shell := newTestPTYSession(t, PTYSessionStoreConfig{})
		const size = 256 * 1024
		data := make([]byte, 640*1024+37) // neither ring nor pump aligned
		for i := range data {
			data[i] = byte(i ^ i>>8 ^ i>>16)
		}
		if _, err := shell.Write(data); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		want := data[len(data)-size:]
		snapshot := session.Scrollback()
		if cap(session.ring.buf) != size || !bytes.Equal(snapshot, want) {
			t.Fatalf("incorrect retained tail: capacity %d, snapshot %d", cap(session.ring.buf), len(snapshot))
		}
		snapshot[0] ^= 0xff // snapshots must not alias the ring
		a := attachTestPTY(t, store)
		lost := uint64(len(data) - size)
		if got := a.DroppedBytes(); got != lost {
			t.Fatalf("dropped on attach = %d, want %d", got, lost)
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(a, buf); err != nil || !bytes.Equal(buf, want) {
			t.Fatalf("corrupt replay after wrap: %v", err)
		}

		// A stalled active reader must not apply backpressure either.
		if _, err := shell.Write(data[:size+41]); err != nil {
			t.Fatal(err)
		}
		_ = shell.Close()
		<-session.Done()
		if _, err := io.ReadFull(a, buf); err != nil || !bytes.Equal(buf, data[41:size+41]) {
			t.Fatalf("corrupt replay after active overrun: %v", err)
		}
		if got := a.DroppedBytes(); got != lost+41 {
			t.Fatalf("total dropped = %d, want %d", got, lost+41)
		}
	})
}

func TestPTYSessionSingleReaderAndHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, session, shell := newTestPTYSession(t, PTYSessionStoreConfig{IdleTimeout: time.Minute})
		old := attachTestPTY(t, store)
		if _, err := store.TryAttach("shell"); err != ErrPTYAlreadyAttached {
			t.Fatalf("TryAttach: %v", err)
		}
		result := make(chan error, 1)
		go func() {
			_, err := old.Read(make([]byte, 1))
			result <- err
		}()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("old reader returned before handoff: %v", err)
		default:
		}
		next := attachTestPTY(t, store)
		if err := <-result; err != ErrPTYDetached {
			t.Fatalf("blocked old read: %v", err)
		}
		old.Detach()
		_ = old.Close()
		if !session.Attached() || store.ExpireIdle(time.Now().Add(time.Hour)) != 0 {
			t.Fatal("stale detach affected the current attachment")
		}
		if _, err := old.Read(make([]byte, 1)); err != ErrPTYDetached {
			t.Fatalf("stale read: %v", err)
		}
		if _, err := old.Write([]byte("stale")); err != ErrPTYDetached {
			t.Fatalf("stale write: %v", err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			_, err := next.ReadContext(ctx, make([]byte, 1))
			result <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-result; err != context.Canceled {
			t.Fatalf("canceled read: %v", err)
		}
		writeTestPTY(t, shell, "still attached")
		readTestPTY(t, next, "still attached")
		go func() {
			_, err := next.Read(make([]byte, 1))
			result <- err
		}()
		synctest.Wait()
		if err := session.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != io.EOF {
			t.Fatalf("blocked read after close: %v", err)
		}
		if _, err := store.Attach("shell"); err != ErrPTYSessionNotFound {
			t.Fatalf("attach to closed session: %v", err)
		}
	})
}

func TestPTYInputCancellationReleasesBlockedAndQueuedHandlers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, h, user := newTestServer(t)
		initTestServer(t, h, testTokenA, user, t.TempDir(), nil)
		master, shell := net.Pipe()
		defer shell.Close()
		_, err := s.shells.Create("shell", processPTY{master, &managedProcess{}})
		if err != nil {
			t.Fatal(err)
		}
		input := func(ctx context.Context, text string) <-chan int {
			req := httptest.NewRequestWithContext(ctx, "POST", "/pty/input?shell_id=shell", strings.NewReader(text))
			req.Header.Set(accessTokenHeader, testTokenA)
			done := make(chan int, 1)
			go func() {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				done <- rec.Code
			}()
			synctest.Wait()
			select {
			case code := <-done:
				t.Fatalf("input returned before cancellation or drain: %d", code)
			default:
			}
			return done
		}
		check := func(done <-chan int, want int) {
			t.Helper()
			select {
			case code := <-done:
				if code != want {
					t.Fatalf("input status %d, want %d", code, want)
				}
			case <-time.After(time.Second):
				t.Fatal("input handler stuck")
			}
		}
		// No reader: the first write holds input ownership, the next waits.
		ctx, cancel := context.WithCancel(t.Context())
		active := input(ctx, "blocked")
		queuedCtx, cancelQueued := context.WithCancel(t.Context())
		queued := input(queuedCtx, "queued")
		cancelQueued()
		check(queued, http.StatusConflict)
		cancel()
		check(active, http.StatusConflict)

		res := doReq(t, h, "POST", "/pty/resize?shell_id=shell", testTokenA, strings.NewReader(`{"cols":80,"rows":24}`), nil)
		if res.Code != http.StatusNoContent {
			t.Fatalf("resize after cancellation: %d", res.Code)
		}
		next := input(t.Context(), "next")
		readTestPTY(t, shell, "next")
		check(next, http.StatusNoContent)
	})
}

func TestPTYSessionFullScrollbackReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, _, shell := newTestPTYSession(t, PTYSessionStoreConfig{RingBufferSize: 11})
		a := attachTestPTY(t, store)
		writeTestPTY(t, shell, "old:history")
		readTestPTY(t, a, "old:history")
		a.Detach()
		writeTestPTY(t, shell, "+new")
		synctest.Wait()
		full, err := store.AttachFromScrollbackStart("shell")
		if err != nil {
			t.Fatal(err)
		}
		readTestPTY(t, full, "history+new")
		writeTestPTY(t, shell, "!")
		readTestPTY(t, full, "!")
		full.Detach()
		writeTestPTY(t, shell, "?")
		synctest.Wait()

		// Interrupt a replay before it reaches the previous high-water mark.
		partial, err := store.AttachFromScrollbackStart("shell")
		if err != nil {
			t.Fatal(err)
		}
		readTestPTY(t, partial, "st")
		readTestPTY(t, attachTestPTY(t, store), "?")
	})
}

func TestPTYSessionIdleExpiry(t *testing.T) {
	t.Run("manual", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			now := time.Unix(100, 0)
			closed := 0
			store, session, shell := newTestPTYSession(t, PTYSessionStoreConfig{
				IdleTimeout: time.Minute, Now: func() time.Time { return now },
			}, WithPTYOnClose(func() error { closed++; return nil }))
			a := attachTestPTY(t, store)
			now = now.Add(time.Hour)
			if store.ExpireIdle(now) != 0 {
				t.Fatal("expired active session")
			}
			a.Detach()
			now = now.Add(45 * time.Second)
			go writeTestPTY(t, session, "input")
			readTestPTY(t, shell, "input")
			synctest.Wait()
			now = now.Add(time.Minute - time.Nanosecond)
			writeTestPTY(t, shell, "background output")
			synctest.Wait()
			now = now.Add(time.Minute - time.Nanosecond)
			if store.ExpireIdle(now) != 0 || closed != 0 {
				t.Fatal("expired detached session still producing output")
			}
			if err := session.FinishOutput(); err != nil {
				t.Fatal(err)
			}
			if store.ExpireIdle(now.Add(time.Minute-time.Nanosecond)) != 0 {
				t.Fatal("expired replay before a full timeout since exit")
			}
			if store.ExpireIdle(now.Add(time.Minute)) != 1 || store.Len() != 0 || closed != 1 {
				t.Fatal("exited session not removed and closed at idle boundary")
			}
		})
	})
	t.Run("sweeper", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store, session, _ := newTestPTYSession(t, PTYSessionStoreConfig{
				IdleTimeout: 2 * time.Second, SweepInterval: time.Second,
				Now: func() time.Time { return time.Now().Add(time.Hour) },
			})
			a := attachTestPTY(t, store)
			time.Sleep(4 * time.Second)
			synctest.Wait()
			if store.Len() != 1 {
				t.Fatal("sweeper expired attached session")
			}
			a.Detach()
			time.Sleep(2*time.Second - time.Nanosecond)
			synctest.Wait()
			if store.Len() != 1 {
				t.Fatal("sweeper expired detached session early")
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			if store.Len() != 0 {
				t.Fatal("sweeper missed idle boundary")
			}
			select {
			case <-session.Done():
			default:
				t.Fatal("expired PTY pump still running")
			}
		})
	})
}

func TestPTYFinishOutputUnblocksPumpAndRetainsReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, session, shell := newTestPTYSession(t, PTYSessionStoreConfig{MaxSessions: 1})
		writeTestPTY(t, shell, "detached tail")
		// Leave the slave open, as a surviving descendant can do after Wait.
		synctest.Wait()
		done := make(chan error, 1)
		go func() { done <- session.FinishOutput() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("FinishOutput waited for an open slave")
		}
		select {
		case <-session.Done():
		default:
			t.Fatal("output pump did not stop")
		}
		if _, err := session.Write([]byte("input")); err != ErrPTYSessionClosed {
			t.Fatalf("input after exit: %v", err)
		}
		if err := session.Resize(80, 24); err != ErrPTYSessionClosed {
			t.Fatalf("resize after exit: %v", err)
		}
		a := attachTestPTY(t, store)
		if got, err := io.ReadAll(a); err != nil || string(got) != "detached tail" {
			t.Fatalf("exit replay: %q, %v", got, err)
		}
		a.Detach()
		if err := session.FinishOutput(); err != nil {
			t.Fatal(err)
		}
		replay, err := store.AttachFromScrollbackStart("shell")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(replay); err != nil || string(got) != "detached tail" {
			t.Fatalf("full replay: %q, %v", got, err)
		}
	})
}

func TestPTYReplayEvictedInExitOrder(t *testing.T) {
	store := NewPTYSessionStore(PTYSessionStoreConfig{MaxSessions: 2, MaxExitedReplay: 2})
	defer store.Close()
	create := func(id string) *PTYSession {
		t.Helper()
		master, slave := net.Pipe()
		t.Cleanup(func() { slave.Close() })
		p, err := store.Create(id, master)
		if err != nil {
			t.Fatal(err)
		}
		writeTestPTY(t, slave, id)
		return p
	}
	a, b := create("a"), create("b")
	if err := b.FinishOutput(); err != nil {
		t.Fatal(err)
	}
	c := create("c")
	if err := a.FinishOutput(); err != nil {
		t.Fatal(err)
	}
	live := create("live")
	if err := c.FinishOutput(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Attach("b"); err != ErrPTYSessionNotFound {
		t.Fatalf("oldest exit still attachable: %v", err)
	}
	for _, id := range []string{"a", "c"} {
		reader, err := store.Attach(id)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(reader); err != nil || string(got) != id {
			t.Fatalf("retained replay for %s: %q, %v", id, got, err)
		}
	}
	if got, ok := store.Get("live"); !ok || got != live || store.Len() != 3 {
		t.Fatal("replay eviction displaced a running session")
	}
}

func TestPTYSessionStoreLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		closed := 0
		cleanupErr := errors.New("cleanup failed")
		store, session, shell := newTestPTYSession(t, PTYSessionStoreConfig{}, WithPTYOnClose(func() error {
			closed++
			return cleanupErr
		}))
		if _, err := store.Create("", shell); err == nil {
			t.Fatal("accepted empty shell ID")
		}
		if _, err := store.Create("other", nil); err == nil {
			t.Fatal("accepted nil PTY")
		}
		if _, err := store.Create("shell", shell); err != ErrPTYSessionExists {
			t.Fatalf("duplicate Create: %v", err)
		}
		if got, ok := store.Get("shell"); !ok || got != session {
			t.Fatal("duplicate Create replaced the original session")
		}
		a := attachTestPTY(t, store)
		writeTestPTY(t, shell, "last bytes")
		writeErr := make(chan error, 1)
		go func() {
			_, err := a.Write([]byte("blocked"))
			writeErr <- err
		}()
		synctest.Wait()
		if err := store.Remove("shell"); !errors.Is(err, cleanupErr) {
			t.Fatalf("Remove: %v", err)
		}
		if err := <-writeErr; !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("blocked write on removal: %v", err)
		}
		if got, err := io.ReadAll(a); err != nil || string(got) != "last bytes" {
			t.Fatalf("drain on removal: %q, %v", got, err)
		}
		if err := session.Close(); !errors.Is(err, cleanupErr) || closed != 1 {
			t.Fatalf("repeat Close: %v, hook calls: %d", err, closed)
		}
		if _, err := store.Attach("shell"); err != ErrPTYSessionNotFound {
			t.Fatalf("attach after removal: %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Create("other", shell); err != ErrPTYStoreClosed {
			t.Fatalf("Create after Close: %v", err)
		}
	})
}

func TestPTYSessionConcurrentRaceAndNoGoroutineLeaks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		baseline := runtime.NumGoroutine()
		resizes, closed := 0, 0
		store, session, shell := newTestPTYSession(t, PTYSessionStoreConfig{
			RingBufferSize: 1021, IdleTimeout: time.Minute, SweepInterval: time.Second,
		}, WithPTYResize(func(cols, rows uint32) error {
			if cols != 80 || rows != 24 {
				t.Errorf("resize: %dx%d", cols, rows)
			}
			resizes++
			return nil
		}), WithPTYOnClose(func() error { closed++; return nil }))

		var wg sync.WaitGroup
		wg.Go(func() {
			if n, err := io.Copy(io.Discard, shell); err != nil || n == 0 {
				t.Errorf("shell received %d bytes: %v", n, err)
			}
		})
		wg.Go(func() {
			chunk := bytes.Repeat([]byte("output"), 200)
			for {
				if _, err := shell.Write(chunk); err != nil {
					if !errors.Is(err, io.ErrClosedPipe) {
						t.Errorf("shell output: %v", err)
					}
					return
				}
			}
		})

		const workers = 8
		var busy sync.WaitGroup
		busy.Add(workers)
		for range workers {
			wg.Go(func() {
				var buf [64]byte
				for i := 0; ; i++ {
					if i == 64 {
						busy.Done()
					}
					a, err := store.Attach("shell")
					if err == ErrPTYStoreClosed {
						return
					}
					if err != nil {
						t.Errorf("attach: %v", err)
						return
					}
					if i%2 == 0 {
						_, err = session.Write([]byte("input"))
					} else {
						_, err = a.Write([]byte("key"))
					}
					if err != nil && err != ErrPTYDetached && err != ErrPTYSessionClosed && !errors.Is(err, io.ErrClosedPipe) {
						t.Errorf("write: %v", err)
					}
					if err := session.Resize(80, 24); err != nil && err != ErrPTYSessionClosed {
						t.Errorf("resize: %v", err)
					}
					ctx, cancel := context.WithCancel(t.Context())
					wg.Go(cancel)
					_, err = a.ReadContext(ctx, buf[:])
					if err != nil && err != ErrPTYDetached && err != context.Canceled && err != io.EOF {
						t.Errorf("read: %v", err)
					}
					a.Detach()
				}
			})
		}
		busy.Wait()
		closeStore := func() {
			if err := store.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
		}
		wg.Go(closeStore)
		closeStore()
		wg.Wait()
		synctest.Wait()
		if resizes == 0 || closed != 1 || store.Len() != 0 {
			t.Fatalf("resizes=%d, cleanup calls=%d, sessions=%d", resizes, closed, store.Len())
		}
		if got := runtime.NumGoroutine(); got > baseline {
			t.Fatalf("goroutines after Close = %d, baseline = %d", got, baseline)
		}
	})
}
