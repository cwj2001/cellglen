package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const tcpSwitch = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: cellglen-tcp\r\nX-CellGlen-TCP-Version: 1\r\n\r\n"
const tcpTrailer = "HALFCLOSE_EOF_OK"

func tcpTestConfig(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.RequestURI != "/" || r.Proto != "HTTP/1.1" || r.Host != r.Context().Value(http.LocalAddrContextKey).(net.Addr).String() || r.Body != http.NoBody {
			t.Errorf("unexpected tunnel request: %s %s %s host=%s", r.Method, r.RequestURI, r.Proto, r.Host)
		}
		if r.Header.Get("Upgrade") != "cellglen-tcp" || !strings.Contains(r.Header.Get("Connection"), "Upgrade") || r.Header.Get("X-CellGlen-TCP-Version") != "1" ||
			r.Header.Get("E2b-Sandbox-Id") != "sb-tcp" || r.Header.Get("E2b-Sandbox-Port") != "8080" || r.Header.Get("X-Access-Token") != "tunnel-token" || len(r.Header.Values("X-API-KEY")) != 0 {
			t.Error("wrong TCP upgrade headers or credentials")
		}
		handler(w, r)
	})
	p, err := loadProfile(h.config, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := saveCachedHandle(p, "sb-tcp", "tunnel-token"); err != nil {
		t.Fatal(err)
	}
	return h.config
}

func tcpEcho(t *testing.T, early string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		// Send the banner in the same TLS record as the upgrade response.
		if _, err := io.WriteString(conn, tcpSwitch+early); err != nil {
			t.Error(err)
			return
		}
		if _, err := io.Copy(conn, rw.Reader); err != nil {
			t.Error(err)
			return
		}
		if _, err := io.WriteString(conn, tcpTrailer); err != nil {
			t.Error(err)
		}
	}
}

func TestTCPForwardListener(t *testing.T) {
	cfg := tcpTestConfig(t, tcpEcho(t, ""))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r, diag := io.Pipe()
	defer r.Close()
	done := make(chan int, 1)
	go func() {
		defer diag.Close()
		done <- Run(ctx, []string{"--config", cfg, "tcp", "forward", "sb-tcp", "8080", "--listen", "127.0.0.1:0"}, nil, io.Discard, diag)
	}()
	line, err := bufio.NewReader(r).ReadString('\n')
	var addr string
	if _, scanErr := fmt.Sscanf(line, "Forwarding %s -> sandbox sb-tcp port 8080\n", &addr); err != nil || scanErr != nil {
		t.Fatalf("announcement: %q (%v, %v)", line, err, scanErr)
	}
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := make([]byte, 64<<10)
	rand.Read(payload)
	payload[0], payload[1] = 0, 0xff
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, append(payload, tcpTrailer...)) {
		t.Fatalf("echo and EOF trailer: got %d bytes, err=%v", len(got), err)
	}
	cancel()
	if extra, err := io.ReadAll(r); err != nil || len(extra) != 0 || <-done != 0 {
		t.Fatalf("listener shutdown: diag=%q err=%v", extra, err)
	}
}

func TestTCPForwardStdio(t *testing.T) {
	const early = "SSH-2.0-test\r\n"
	cfg := tcpTestConfig(t, tcpEcho(t, early))
	handle, err := cachedHandlePath("sb-tcp")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	args := []string{"--config", cfg, "tcp", "forward", "sb-tcp", "8080", "--stdio"}
	var out, diag bytes.Buffer
	if exit := Run(t.Context(), args, bytes.NewReader(nil), &out, &diag); exit != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "no valid cached handle for sandbox sb-tcp; run 'cellglen sandbox connect sb-tcp' or pass --handle <file>") {
		t.Fatalf("missing handle: exit=%d out=%q diag=%q", exit, out.String(), diag.String())
	}
	diag.Reset()
	payload := []byte("\x00\xffhello\r\n")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	exit := Run(ctx, append(args, "--handle", handle, "-o", "json"), bytes.NewReader(payload), &out, &diag)
	if exit != 0 || out.String() != early+string(payload)+tcpTrailer || diag.Len() != 0 {
		t.Fatalf("stdio: exit=%d out=%q diag=%q", exit, out.String(), diag.String())
	}
}

func TestTCPForwardStdioRemoteEOF(t *testing.T) {
	cfg := tcpTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		io.WriteString(conn, tcpSwitch+"bye")
	})
	in, writer := io.Pipe()
	defer writer.Close()
	var out, diag bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Run(t.Context(), []string{"--config", cfg, "tcp", "forward", "sb-tcp", "8080", "--stdio"}, in, &out, &diag)
	}()
	select {
	case exit := <-done:
		if exit != 0 || out.String() != "bye" {
			t.Fatalf("remote EOF: exit=%d out=%q diag=%q", exit, out.String(), diag.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("remote EOF waited for stdin")
	}
}

func TestTCPForwardListenerSurvivesRefusal(t *testing.T) {
	var calls atomic.Int32
	cfg := tcpTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(401)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, tcpSwitch+"ready")
		io.Copy(io.Discard, conn)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r, out := io.Pipe()
	defer r.Close()
	var diag bytes.Buffer
	done := make(chan int, 1)
	go func() {
		defer out.Close()
		done <- Run(ctx, []string{"--config", cfg, "tcp", "forward", "sb-tcp", "8080", "-o", "json"}, nil, out, &diag)
	}()
	var env struct {
		Command, Status string
		Data            struct {
			Listen, SandboxID string
			Port              int
		}
	}
	if err := json.NewDecoder(r).Decode(&env); err != nil || env.Command != "tcp forward" || env.Status != "succeeded" || env.Data.SandboxID != "sb-tcp" || env.Data.Port != 8080 || !strings.HasPrefix(env.Data.Listen, "127.0.0.1:") {
		t.Fatalf("listener JSON: %+v err=%v", env, err)
	}
	for _, want := range []string{"", "ready"} {
		conn, err := net.DialTimeout("tcp", env.Data.Listen, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if want != "" {
			buf := make([]byte, len(want))
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != want {
				t.Fatalf("second connection: %q err=%v", buf, err)
			}
			cancel()
		}
		if b, err := io.ReadAll(conn); err != nil || len(b) != 0 {
			t.Fatalf("expected local close, got %q err=%v", b, err)
		}
	}
	if exit := <-done; exit != 0 || diag.String() != "tcp forward: remote_refusal\n" {
		t.Fatalf("exit=%d diag=%q", exit, diag.String())
	}
}

func TestTCPForwardRefusal(t *testing.T) {
	for _, tc := range []struct {
		status, exit int
		code         string
	}{{401, 3, "remote_refusal"}, {101, 8, "invalid_response"}} {
		t.Run(tc.code, func(t *testing.T) {
			cfg := tcpTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 101 {
					w.Header().Set("Connection", "Upgrade")
					w.Header().Set("Upgrade", "cellglen-tcp") // Missing version.
				}
				w.WriteHeader(tc.status)
			})
			var out, diag bytes.Buffer
			exit := Run(t.Context(), []string{"--config", cfg, "tcp", "forward", "sb-tcp", "8080", "--stdio", "-o", "json"}, bytes.NewReader(nil), &out, &diag)
			var env envelope
			if exit != tc.exit || out.Len() != 0 || json.Unmarshal(diag.Bytes(), &env) != nil || env.Command != "tcp forward" || env.HTTPStatus != tc.status || env.Error == nil || env.Error.Code != tc.code {
				t.Fatalf("exit=%d out=%q diag=%q", exit, out.String(), diag.String())
			}
		})
	}
}

func TestTCPForwardArguments(t *testing.T) {
	for _, tc := range []struct {
		args string
		exit int
		code string
	}{
		{"forward sb 0", 2, "invalid_arguments"},
		{"forward sb 49983", 2, "invalid_arguments"},
		{"forward sb 70000", 2, "invalid_arguments"},
		{"forward sb 0x50", 2, "invalid_arguments"},
		{"forward ../bad 80", 2, "invalid_arguments"},
		{"forward sb 80 --listen 127.0.0.1:0 --stdio", 2, "invalid_arguments"},
		{"forward sb 80 extra", 2, "invalid_arguments"},
		{"forward sb", 2, "invalid_arguments"},
		{"forward sb 80 -o raw", 2, "unsupported_output"},
		{"forward sb 80 -o jsonl", 2, "unsupported_output"},
		{"bogus", 7, "unsupported_command"},
	} {
		var out, diag bytes.Buffer
		args := append([]string{"--config", "/nonexistent/tcp.json", "tcp"}, strings.Fields(tc.args)...)
		exit := Run(t.Context(), args, nil, &out, &diag)
		if exit != tc.exit || !strings.Contains(out.String()+diag.String(), tc.code) || strings.Contains(tc.args, "--stdio") && out.Len() != 0 {
			t.Errorf("%s: exit=%d out=%q diag=%q", tc.args, exit, out.String(), diag.String())
		}
	}
}
