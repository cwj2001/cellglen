package nodeagent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
)

type terminalTrafficRoute struct {
	method, path string
	port         int
	native, tcp  bool
}

func (r terminalTrafficRoute) request(ctx context.Context, target string, i core.Instance, token string) *http.Request {
	req := httptest.NewRequest(r.method, target+r.path, nil).WithContext(ctx)
	req.Header.Set("E2b-Sandbox-Id", i.ID)
	req.Header.Set("E2b-Sandbox-Port", strconv.Itoa(r.port))
	req.Header.Set("X-Access-Token", token)
	if r.tcp {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", guestproxy.TCPTunnelUpgradeProtocol)
		req.Header.Set(guestproxy.HeaderTCPTunnelVersion, guestproxy.TCPTunnelProtocolVersion)
	}
	return req
}

type terminalTrafficFixture struct {
	a    *Agent
	i    core.Instance
	peer *forwardPeerEngine
	now  time.Time
}

const terminalTrafficAppPort = 8080

func newTerminalTrafficFixture(t *testing.T) *terminalTrafficFixture {
	t.Helper()
	j := newCacheJournal(t)
	i := insertCacheBinding(t, j, "sandbox")
	i.Ports = append([]core.PortMapping{{GuestPort: terminalTrafficAppPort, HostPort: 20101}}, i.Ports...)
	i.Metadata = map[string]string{guestproxy.TCPPortsMetadata: i.ID + ":[8080]"}
	peer := &forwardPeerEngine{id: i.ID}
	peer.setPeer(netip.MustParseAddr("127.0.0.1"), nil)
	a := &Agent{cfg: Config{ID: i.Owner.NodeID, HTTPPorts: []int{terminalTrafficAppPort}}, journal: j, lifeCtx: t.Context(), directPeer: peer}
	f := &terminalTrafficFixture{a: a, i: i, peer: peer, now: i.CreatedAt}
	clock := func() time.Time { return f.now }
	a.wallNow.Store(&clock)
	_, err := j.db.Exec("UPDATE bindings SET payload=? WHERE id=?", fixtureJSON(t, instanceWire(i)), i.ID)
	mustOK(t, err)
	return f
}

func (f *terminalTrafficFixture) terminalize(ctx context.Context, phase, reason, token string) error {
	i := f.i
	i.AccessToken = token
	async := reason == "execution_failed"
	if async {
		i.State = "queued"
	}
	payload, err := json.Marshal(instanceWire(i))
	if err != nil {
		return err
	}
	tx, err := f.a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE bindings SET phase=?, payload=? WHERE id=?", phase, payload, i.ID); err != nil {
		return err
	}
	switch {
	case async:
		_, err = tx.Exec(`INSERT INTO operations(key,sid,digest,result,phase) VALUES(?,?,'fixture','{"code":"execution_failed"}','done')`, "create:"+i.ID, i.ID)
	case reason != "":
		obs := worker.UnexpectedExitObservation{Exited: true, OOMKilled: reason == "oom_killed", Reason: reason, ObservedAt: f.now}
		err = writeTerminalFailureTx(tx, i.ID, payload, &obs, nil)
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// The original lease is over, but terminal failure evidence is retained.
	f.now = i.ExpiresAt.Add(time.Minute)
	return nil
}

type terminalRelayRecorder struct{ *httptest.ResponseRecorder }

func (terminalRelayRecorder) EnableFullDuplex() error { return nil }

func assertTerminalRelayResponse(t *testing.T, resp *http.Response, wantStatus int, wantCode string) {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	mustOK(t, err)
	if resp.StatusCode != wantStatus {
		t.Fatalf("relay status = %d, want %d, body = %q", resp.StatusCode, wantStatus, body)
	}
	if wantCode == "" {
		if strings.Contains(string(body), "error_code") || wantStatus == http.StatusBadGateway && string(body) != EnvdNotFoundMessage+"\n" {
			t.Fatalf("legacy or unauthenticated relay response = %q", body)
		}
		return
	}
	var got struct {
		Code      int    `json:"code"`
		ErrorCode string `json:"error_code"`
		Message   string `json:"message"`
		Hint      string `json:"hint"`
	}
	mustOK(t, json.Unmarshal(body, &got))
	if resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Cache-Control") != "no-store" ||
		got.Code != wantStatus || got.ErrorCode != wantCode || got.Message == "" || strings.Contains(got.Message, "/logs") ||
		!strings.Contains(got.Hint, "/logs") || !strings.Contains(got.Hint, "DELETE") {
		t.Fatalf("typed refusal headers=%v body=%q; want %d %q", resp.Header, body, wantStatus, wantCode)
	}
}

func TestTerminalFailureDataRoutes(t *testing.T) {
	envd := core.EnvdPort
	for _, route := range []terminalTrafficRoute{
		{"POST", "/exec", envd, true, false},
		{"GET", "/pty", envd, true, false},
		{"POST", "/pty", envd, true, false},
		{"DELETE", "/pty", envd, true, false},
		{"GET", "/pty/attach", envd, true, false},
		{"POST", "/pty/input", envd, true, false},
		{"POST", "/pty/resize", envd, true, false},
		{"GET", "/health", envd, false, false},
		{"GET", "/files", envd, false, false},
		{"POST", "/files", envd, false, false},
		{"POST", "/files/compose", envd, false, false},
		{"GET", "/envs", envd, false, false},
		{"GET", "/metrics", envd, false, false},
		{"POST", "/process.Process/Start", envd, false, false},
		{"POST", "/filesystem.Filesystem/Stat", envd, false, false},
		{"GET", "/preview", terminalTrafficAppPort, true, false},
		{"GET", "/", terminalTrafficAppPort, true, true},
	} {
		for _, via := range []string{"local", "remote"} {
			for _, stage := range []string{"initial", "late"} {
				for _, auth := range []string{"valid", "bad token"} {
					t.Run(via+"/"+stage+"/"+auth+"/"+route.method+route.path, func(t *testing.T) {
						f := newTerminalTrafficFixture(t)
						a, i := f.a, f.i
						ctx := t.Context()
						requestToken, terminalToken := i.AccessToken, i.AccessToken
						wrong := strings.Repeat("x", 48)
						if auth == "bad token" {
							if stage == "initial" {
								requestToken = wrong
							} else {
								// Previously authorized transport, now stale.
								terminalToken = wrong
							}
						}
						wantStatus, wantCode := http.StatusBadGateway, ""
						if route.native {
							wantStatus, wantCode = http.StatusGone, "sandbox_oom_killed"
						}
						if auth == "bad token" {
							wantStatus, wantCode = http.StatusUnauthorized, ""
						}

						terminalize := func() error { return f.terminalize(ctx, "removed", "oom_killed", terminalToken) }
						if stage == "initial" {
							mustOK(t, terminalize())
						}
						if via == "remote" {
							if stage == "late" {
								// Peer resolution is after initial authorization, before
								// ReverseProxy invokes the stream-registration gate.
								f.peer.resolve = func() (netip.Addr, error) {
									return netip.MustParseAddr("127.0.0.1"), terminalize()
								}
							}
							w := terminalRelayRecorder{httptest.NewRecorder()}
							a.relay(w, route.request(ctx, "/v1/executions/"+i.ID, i, requestToken), i.Owner.Generation)
							assertTerminalRelayResponse(t, w.Result(), wantStatus, wantCode)
							return
						}
						if route.native && route.port == envd {
							ctx = guestproxy.WithNativeEnvdRoute(ctx)
						}
						if route.tcp {
							bound, finish := guestproxy.BindStreamIO(httptest.NewRecorder(), route.request(ctx, "", i, requestToken))
							defer finish()
							ctx = bound.Context()
						}
						target, transport, err := a.DataTarget(ctx, i.ID, requestToken, route.port)
						if stage == "late" {
							mustOK(t, err)
							mustOK(t, terminalize())
							resp, roundTripErr := transport.RoundTrip(route.request(ctx, target.String(), i, requestToken))
							if resp != nil {
								resp.Body.Close()
								t.Fatalf("local transport returned HTTP %d after terminalization", resp.StatusCode)
							}
							err = roundTripErr
						}
						var problem *guestproxy.Error
						if !errors.As(err, &problem) || problem.Status != wantStatus || problem.ErrorCode != wantCode ||
							wantStatus == http.StatusBadGateway && problem.Message != EnvdNotFoundMessage {
							t.Fatalf("local refusal = %#v, want %d %q", err, wantStatus, wantCode)
						}
					})
				}
			}
		}
	}
}

func TestTerminalFailureDataEvidence(t *testing.T) {
	for _, tc := range []struct {
		phase, reason, code string
		status              int
	}{
		{"removed", "process_missing", "sandbox_failed", http.StatusGone},
		{"removed", "execution_failed", "sandbox_failed", http.StatusGone},
		{"removing", "execution_failed", "sandbox_failed", http.StatusGone},
		{"cancelling", "execution_failed", "sandbox_failed", http.StatusGone},
		{"cancelled", "oom_killed", "", http.StatusBadGateway},
		{"removed", "", "", http.StatusBadGateway},
		{"ready", "", "", http.StatusBadGateway},
	} {
		t.Run(tc.phase+"/"+tc.reason, func(t *testing.T) {
			f := newTerminalTrafficFixture(t)
			mustOK(t, f.terminalize(t.Context(), tc.phase, tc.reason, f.i.AccessToken))
			for _, route := range []terminalTrafficRoute{{"POST", "/exec", core.EnvdPort, true, false}, {"GET", "/files", core.EnvdPort, false, false}} {
				w := terminalRelayRecorder{httptest.NewRecorder()}
				f.a.relay(w, route.request(t.Context(), "/v1/executions/"+f.i.ID, f.i, f.i.AccessToken), f.i.Owner.Generation)
				if route.native {
					assertTerminalRelayResponse(t, w.Result(), tc.status, tc.code)
				} else {
					assertTerminalRelayResponse(t, w.Result(), http.StatusBadGateway, "")
				}
			}
		})
	}
}

func TestTerminalFailureDoesNotBypassOwnerOrPortGrant(t *testing.T) {
	f := newTerminalTrafficFixture(t)
	mustOK(t, f.terminalize(t.Context(), "removed", "oom_killed", f.i.AccessToken))
	for _, tc := range []struct {
		route      terminalTrafficRoute
		generation uint64
		status     int
	}{
		{terminalTrafficRoute{"POST", "/exec", core.EnvdPort, true, false}, f.i.Owner.Generation + 1, http.StatusUnauthorized},
		{terminalTrafficRoute{"GET", "/preview", 8081, true, false}, f.i.Owner.Generation, http.StatusForbidden},
		{terminalTrafficRoute{"GET", "/", 8081, true, true}, f.i.Owner.Generation, http.StatusForbidden},
	} {
		w := terminalRelayRecorder{httptest.NewRecorder()}
		f.a.relay(w, tc.route.request(t.Context(), "/v1/executions/"+f.i.ID, f.i, f.i.AccessToken), tc.generation)
		assertTerminalRelayResponse(t, w.Result(), tc.status, "")
	}
}

func TestTerminalFailureRelayDoesNotWaitForUpload(t *testing.T) {
	for _, stage := range []string{"initial", "late"} {
		t.Run(stage, func(t *testing.T) {
			f := newTerminalTrafficFixture(t)
			terminalize := func() error { return f.terminalize(t.Context(), "removed", "oom_killed", f.i.AccessToken) }
			if stage == "initial" {
				mustOK(t, terminalize())
			} else {
				f.peer.resolve = func() (netip.Addr, error) {
					return netip.MustParseAddr("127.0.0.1"), terminalize()
				}
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				f.a.relay(w, req, f.i.Owner.Generation)
			}))
			defer srv.Close()
			conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 3*time.Second)
			mustOK(t, err)
			defer conn.Close()
			mustOK(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
			_, err = fmt.Fprintf(conn, "POST /v1/executions/%s/exec HTTP/1.1\r\nHost: relay\r\nE2b-Sandbox-Id: %s\r\nE2b-Sandbox-Port: %d\r\nX-Access-Token: %s\r\nContent-Length: 65536\r\n\r\n", f.i.ID, f.i.ID, core.EnvdPort, f.i.AccessToken)
			mustOK(t, err)
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, nil)
			mustOK(t, err)
			assertTerminalRelayResponse(t, resp, http.StatusGone, "sandbox_oom_killed")
			if !resp.Close {
				t.Fatal("relay kept an HTTP/1 connection with an unread request body")
			}
			if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("relay did not retire the unread upload: %v", err)
			}
		})
	}
}
