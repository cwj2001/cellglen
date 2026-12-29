package nodeagent_test

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type tcpAdmissionTarget struct {
	*nodeagent.Agent
	beforeDispatch func(context.Context)
}

func (a tcpAdmissionTarget) DataTarget(ctx context.Context, id, token string, port int) (url.URL, http.RoundTripper, error) {
	target, transport, err := a.Agent.DataTarget(ctx, id, token, port)
	if err != nil || a.beforeDispatch == nil {
		return target, transport, err
	}
	return target, observedRoundTrip(func(r *http.Request) (*http.Response, error) {
		a.beforeDispatch(r.Context())
		return transport.RoundTrip(r)
	}), nil
}

func localUpgradeRequest(id, token string, websocket bool) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("E2b-Sandbox-Id", id)
	r.Header.Set("E2b-Sandbox-Port", "8080")
	r.Header.Set("X-Access-Token", token)
	r.Header.Set("Connection", "Upgrade")
	if websocket {
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
		r.Header.Set("Sec-WebSocket-Version", "13")
	} else {
		r.Header.Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
		r.Header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	}
	return r
}

func TestLocalTCPSetupDeadlineInterruptsJournalWait(t *testing.T) {
	for _, name := range []string{"lookup", "registration", "lookup/held admission", "registration/held admission", "lookup/websocket", "registration/websocket"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, i, db := nodeagent.NewTCPStreamTest(t, 20101)
				phase, mode, held := strings.Cut(name, "/")
				if held {
					// A warm binding forces the tunnel to reach the contended mutex.
					if _, _, err := a.DataTarget(t.Context(), i.ID, i.AccessToken, core.EnvdPort); err != nil {
						t.Fatal(err)
					}
				}
				waits := db.Stats().WaitCount
				var writer *sql.Tx
				var released chan struct{}
				block := func() {
					var err error
					writer, err = db.Begin()
					if err != nil {
						t.Fatal(err)
					}
					// Retain the sole writer past the deadline, even on regression.
					time.AfterFunc(11*time.Second, func() { _ = writer.Rollback() })
					if held {
						released = make(chan struct{})
						go func() {
							defer close(released)
							defer nodeagent.LockAdmissionTest(a)()
							var n int
							if err := db.QueryRowContext(t.Context(), "SELECT 1").Scan(&n); err != nil {
								t.Error(err)
							}
						}()
						synctest.Wait()
						if db.Stats().WaitCount == waits {
							t.Fatal("admission holder did not reach the SQLite writer")
						}
						return
					}
					// Otherwise force this request itself to miss the cache.
					if _, err := writer.Exec("UPDATE bindings SET phase='paused' WHERE id=?", i.ID); err != nil {
						t.Fatal(err)
					}
				}
				target := tcpAdmissionTarget{Agent: a}
				if phase == "lookup" {
					block()
				} else {
					target.beforeDispatch = func(context.Context) { block() }
				}
				h := datagateway.NewHandlerWithOptions(func(string) (datagateway.DataTarget, error) { return target, nil }, datagateway.HandlerOptions{MaxConcurrentTCPTunnels: 1})
				request := func(token string) int {
					r := localUpgradeRequest(i.ID, token, mode == "websocket")
					w := &webSocketPipeWriter{ResponseRecorder: httptest.NewRecorder()}
					h.ServeHTTP(w, r)
					return w.Code
				}
				start := time.Now()
				if code := request(i.AccessToken); code != http.StatusGatewayTimeout || time.Since(start) != 10*time.Second || db.Stats().WaitCount == waits {
					t.Fatalf("blocked %s: status=%d elapsed=%v writer waits=%d", phase, code, time.Since(start), db.Stats().WaitCount-waits)
				}
				if err := writer.Rollback(); err != nil {
					t.Fatalf("setup required the writer to finish first: %v", err)
				}
				if held {
					<-released
				}
				if code := request("invalid"); code != http.StatusUnauthorized {
					t.Fatalf("timed-out setup did not release its only permit: %d", code)
				}
			})
		})
	}
}

type stalledLocalHijack struct {
	*webSocketPipeWriter
	wait func()
}

func (w stalledLocalHijack) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.wait()
	return nil, nil, context.DeadlineExceeded
}

func TestLocalTCPTimeoutReleasesPermitBeforeRegistrationCleanup(t *testing.T) {
	t.Parallel()
	guest, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	a, i, _ := nodeagent.NewTCPStreamTest(t, guest.Addr().(*net.TCPAddr).Port)
	other, _, _ := nodeagent.NewTCPStreamTest(t, 20101)
	w := &stalledLocalHijack{webSocketPipeWriter: &webSocketPipeWriter{ResponseRecorder: httptest.NewRecorder()}}
	ioDone, returned := make(chan struct{}), make(chan struct{})
	var unlock func()
	target := tcpAdmissionTarget{Agent: a, beforeDispatch: func(ctx context.Context) {
		// Completions run in registration order, just before the node's finish.
		guestproxy.AfterStreamIO(ctx, func() { close(ioDone) })
		w.wait = func() {
			// Hijack is reached only after real stream registration and dial.
			unlock = nodeagent.LockAdmissionTest(a)
			<-guestproxy.TCPTunnelSetupContext(ctx).Done()
		}
	}}
	h := datagateway.NewHandlerWithOptions(func(id string) (datagateway.DataTarget, error) {
		if id == i.ID {
			return target, nil
		}
		return other, nil
	}, datagateway.HandlerOptions{MaxConcurrentTCPTunnels: 1})
	go func() {
		defer close(returned)
		h.ServeHTTP(w, localUpgradeRequest(i.ID, i.AccessToken, false))
	}()
	select {
	case <-ioDone:
	case <-time.After(15 * time.Second):
		t.Fatal("setup timeout did not terminate tunnel I/O")
	}
	if unlock == nil {
		t.Fatal("tunnel did not reach hijack")
	}
	// An unrelated node must get to authenticate, not hit the gateway's 503.
	probe := &webSocketPipeWriter{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(probe, localUpgradeRequest("other", "invalid", false))
	unlock()
	if w.Code != http.StatusGatewayTimeout || probe.Code != http.StatusUnauthorized {
		t.Fatalf("timed-out tunnel status=%d, competing request status=%d", w.Code, probe.Code)
	}
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("registration did not settle after unlocking admission")
	}
}
