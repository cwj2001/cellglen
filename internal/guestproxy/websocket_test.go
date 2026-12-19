package guestproxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func handshakeRequest() *http.Request {
	r := request("GET", "/echo")
	r.Header.Set("E2b-Sandbox-Port", "8080")
	r.Header.Set("Upgrade", "WebSocket")
	r.Header.Set("Connection", "keep-alive, UpGrAdE")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
	return r
}

func TestWebSocketHandshakePolicy(t *testing.T) {
	r := handshakeRequest()
	v, problem := InspectValidated(r, "/echo")
	if problem != nil || !v.Request().WebSocket {
		t.Fatalf("valid application handshake: %+v, %v", v.Request(), problem)
	}
	bound := NewOutboundBinding(v)
	r.URL.RawPath = "/echo"
	bound.Bind(r)
	r.Header.Del("Upgrade")
	r.Header.Del("Connection")
	r = r.WithContext(context.WithValue(r.Context(), outboundBindingKey{}, &bound))
	if _, ok := MatchValidatedOutbound(r, "sbx-owned", "current-token", 8080); ok {
		t.Fatal("websocket reused HTTP fast path after rewrite")
	}
	for name, change := range map[string]func(*http.Request){
		"envd":               func(r *http.Request) { r.Header.Set("E2b-Sandbox-Port", "49983") },
		"CONNECT":            func(r *http.Request) { r.Method = "CONNECT" },
		"POST":               func(r *http.Request) { r.Method = "POST" },
		"body":               func(r *http.Request) { r.ContentLength = 1 },
		"transfer":           func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"h2c":                func(r *http.Request) { r.Header.Set("Upgrade", "h2c") },
		"empty":              func(r *http.Request) { r.Header.Set("Upgrade", "") },
		"duplicate":          func(r *http.Request) { r.Header.Add("Upgrade", "websocket") },
		"missing Upgrade":    func(r *http.Request) { r.Header.Del("Upgrade") },
		"missing Connection": func(r *http.Request) { r.Header.Set("Connection", "upgrade-insecure-requests") },
		"missing key":        func(r *http.Request) { r.Header.Del("Sec-WebSocket-Key") },
		"duplicate key":      func(r *http.Request) { r.Header.Add("Sec-WebSocket-Key", r.Header.Get("Sec-WebSocket-Key")) },
		"bad base64":         func(r *http.Request) { r.Header.Set("Sec-WebSocket-Key", "??????????????????????==") },
		"wrong length":       func(r *http.Request) { r.Header.Set("Sec-WebSocket-Key", "AAAAAAAAAAAAAAAAAAAAAAAA") },
		"missing version":    func(r *http.Request) { r.Header.Del("Sec-WebSocket-Version") },
		"duplicate version":  func(r *http.Request) { r.Header.Add("Sec-WebSocket-Version", "13") },
		"wrong version":      func(r *http.Request) { r.Header.Set("Sec-WebSocket-Version", "12") },
	} {
		t.Run(name, func(t *testing.T) {
			r := handshakeRequest()
			change(r)
			if _, problem := Inspect(r, "/files"); problem == nil || problem.Status != 403 || problem.Message != "sandbox tunnels and upgrades are not exposed" {
				t.Fatalf("handshake not refused: %v", problem)
			}
		})
	}
}

type hijackWriter struct {
	*httptest.ResponseRecorder
	conn     net.Conn
	onHijack func()
}

func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.onHijack != nil {
		w.onHijack()
	}
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func TestUpgradeStreamRevocation(t *testing.T) {
	for _, when := range []string{"normal", "during hijack", "after hijack"} {
		t.Run(when, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			client.SetDeadline(time.Now().Add(2 * time.Second))
			w := &hijackWriter{ResponseRecorder: httptest.NewRecorder(), conn: server}
			r, finish := BindStreamIO(w, handshakeRequest())
			completed := 0
			AfterStreamIO(r.Context(), func() { completed++ })
			if when == "during hijack" {
				w.onHijack = func() { RevokeStreamIO(r.Context()) }
			}
			wrapped := BindUpgradeWriter(r.Context(), w)
			response := &http.Response{StatusCode: 101, Body: server, Header: http.Header{"Connection": {"Upgrade"}}}
			PrepareStreamResponse(r.Context(), wrapped, response)
			if response.Body != server || response.Close || response.Header.Get("Connection") != "Upgrade" {
				t.Fatal("upgrade response lost duplex body or framing")
			}
			conn, _, err := http.NewResponseController(wrapped).Hijack()
			if when == "during hijack" {
				if err == nil || conn != nil || err.Error() != "sandbox stream revoked" {
					t.Fatalf("revoked handshake established: %v", err)
				}
			} else if err != nil || conn != server {
				t.Fatalf("hijack failed: %v", err)
			} else if when == "normal" {
				conn.Close()
			} else {
				RevokeStreamIO(r.Context())
			}
			if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("downstream not closed: %v", err)
			}
			func() {
				defer func() {
					v := recover()
					if when != "normal" && v != http.ErrAbortHandler || when == "normal" && v != nil {
						t.Fatalf("unexpected finish panic: %v", v)
					}
				}()
				finish()
			}()
			if completed != 1 || w.Flushed {
				t.Fatalf("completed %d times, flushed=%v", completed, w.Flushed)
			}
		})
	}
}
