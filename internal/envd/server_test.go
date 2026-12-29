// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

const (
	testTokenA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testTokenB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testTokenC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func newTestServer(t *testing.T, opts ...func(*Config)) (*Server, http.Handler, string) {
	t.Helper()
	curUser, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Version: DefaultVersion,
		IsNotFC: true,
	}
	for _, fn := range opts {
		fn(&cfg)
	}
	srv := NewServer(cfg)
	t.Cleanup(srv.Close)
	return srv, srv.Handler(), curUser.Username
}

func doReq(t *testing.T, h http.Handler, method, target, token string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	if token != "" {
		req.Header.Set(accessTokenHeader, token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func initTestServer(t *testing.T, h http.Handler, token, defaultUser, defaultWorkdir string, envs map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	payload := map[string]any{
		"accessToken":    token,
		"defaultUser":    defaultUser,
		"defaultWorkdir": defaultWorkdir,
		"envVars":        envs,
		"timestamp":      time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, h, http.MethodPost, "/init", "", bytes.NewReader(raw), map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("init failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	return rec
}

func TestRetiredGuestRoutesReturnNotFound(t *testing.T) {
	_, h, defaultUser := newTestServer(t)
	initTestServer(t, h, testTokenA, defaultUser, t.TempDir(), nil)

	for _, tc := range []struct {
		name, method, path, token string
	}{
		{"list workspace checkpoints", http.MethodGet, "/workspace/checkpoints", testTokenA},
		{"create workspace checkpoint", http.MethodPost, "/workspace/checkpoints", testTokenA},
		{"restore workspace checkpoint", http.MethodPost, "/workspace/checkpoints/step-1/restore", testTokenA},
		{"delete workspace checkpoint", http.MethodDelete, "/workspace/checkpoints/step-1", testTokenA},
		{"stage restore hook", http.MethodPost, "/bootstrap/after-restore-v1", testTokenA},
		{"collapse", http.MethodPost, "/collapse", testTokenA},
		// An invalid token keeps a regression from freezing the test host.
		{"filesystem freeze", http.MethodPost, "/fsfreeze", testTokenB},
		{"filesystem thaw", http.MethodPost, "/fsthaw", testTokenB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doReq(t, h, tc.method, tc.path, tc.token, nil, nil)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s %s: status=%d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestServeWithoutListeners(t *testing.T) {
	srv, _, _ := newTestServer(t)
	if err := srv.Serve(t.Context()); !errors.Is(err, errNoListeners) {
		t.Fatalf("serve without a listener or port: %v", err)
	}
	srv, _, _ = newTestServer(t, func(cfg *Config) { cfg.VsockPort = VsockPortAny })
	if err := srv.Serve(t.Context()); !errors.Is(err, ErrInvalidVsockPort) {
		t.Fatalf("serve with invalid configured port: %v", err)
	}
}

func TestServeMultipleListeners(t *testing.T) {
	for _, mode := range []string{"shutdown", "serve error"} {
		t.Run(mode, func(t *testing.T) {
			// Exercise both transports' lifecycle without requiring AF_VSOCK.
			listeners := make([]net.Listener, 2)
			for i := range listeners {
				ln, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				listeners[i] = ln
			}
			srv, _, _ := newTestServer(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Serve(ctx, listeners...) }()

			var wg sync.WaitGroup
			for i, ln := range listeners {
				wg.Go(func() {
					tr := new(http.Transport)
					if i == 1 {
						tr.Protocols = new(http.Protocols)
						tr.Protocols.SetUnencryptedHTTP2(true)
					}
					defer tr.CloseIdleConnections()
					client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
					resp, err := client.Get("http://" + ln.Addr().String() + "/health")
					if err != nil {
						t.Error(err)
						return
					}
					resp.Body.Close()
					if resp.ProtoMajor != i+1 || resp.StatusCode != http.StatusNoContent || resp.Header.Get("X-Envd-Version") != DefaultVersion {
						t.Errorf("%s: %s %s %v", ln.Addr(), resp.Proto, resp.Status, resp.Header)
					}
				})
			}
			wg.Wait()
			var want error
			if mode == "shutdown" {
				cancel()
			} else {
				want = net.ErrClosed
				if err := listeners[0].Close(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("serve returned %v, want %v", err, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("serve did not stop")
			}
			for _, ln := range listeners {
				if err := ln.Close(); !errors.Is(err, net.ErrClosed) {
					t.Errorf("%s not closed by serve: %v", ln.Addr(), err)
				}
			}
		})
	}
}

func TestHealthDoesNotAdvertiseInFlightInit(t *testing.T) {
	s, handler, _ := newTestServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered := make(chan struct{})
	s.injectEntropy = func([]byte) error {
		close(entered)
		<-ctx.Done()
		return errors.New("entropy injection failed")
	}
	done := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/init", strings.NewReader(`{"entropySeedBase64":"AQID"}`)))
		done <- w.Code
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("init did not start")
	}
	probe := func(wantReady string) {
		t.Helper()
		w := doReq(t, handler, http.MethodGet, "/health", "", nil, nil)
		if w.Code != http.StatusNoContent {
			t.Fatalf("health returned %d", w.Code)
		}
		got := w.Header().Values("X-Envd-Init-Ready")
		if wantReady == "" && len(got) != 0 || wantReady != "" && (len(got) != 1 || got[0] != wantReady) {
			t.Errorf("health readiness = %q, want %q", got, wantReady)
		}
	}
	probe("")
	cancel()
	select {
	case status := <-done:
		if status != http.StatusInternalServerError {
			t.Fatalf("init returned %d", status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("init did not finish")
	}
	probe("init-ready-v1")
}

func TestHealthAndPreInitGuards(t *testing.T) {
	if !core.ValidEnvdVersion(DefaultVersion) {
		t.Fatalf("DefaultVersion %q rejected by core.ValidEnvdVersion", DefaultVersion)
	}
	_, h, curUser := newTestServer(t)

	// Before /init, /health returns 204 with exact version header and no body.
	rec := doReq(t, h, http.MethodGet, "/health", "", nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("pre-init /health status=%d", rec.Code)
	}
	if vals := rec.Header().Values("X-Envd-Version"); len(vals) != 1 || vals[0] != DefaultVersion {
		t.Fatalf("X-Envd-Version=%v", vals)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "" || rec.Body.Len() != 0 {
		t.Fatalf("unexpected health headers/body: %v %q", rec.Header(), rec.Body.String())
	}

	// Before /init, every other endpoint refuses with 401.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/envs"},
		{http.MethodGet, "/metrics"},
		{http.MethodGet, "/files?path=/etc/hostname"},
		{http.MethodPost, "/identity/rotate"},
		{http.MethodPost, "/freeze"},
		{http.MethodPost, "/unfreeze"},
		{http.MethodPost, "/bootstrap/storage-v1"},
		{http.MethodPost, "/process.Process/List"},
		{http.MethodPost, "/filesystem.Filesystem/Stat"},
	} {
		r := doReq(t, h, tc.method, tc.path, "", strings.NewReader("{}"), map[string]string{"Content-Type": "application/json"})
		if r.Code != http.StatusUnauthorized {
			t.Errorf("pre-init %s %s status=%d want 401", tc.method, tc.path, r.Code)
		}
	}

	// Initialize once and check capability headers.
	initRec := initTestServer(t, h, testTokenA, curUser, t.TempDir(), map[string]string{
		"APP_MODE":    "test",
		"E2B_SANDBOX": "override-attempt",
	})
	if initRec.Header().Get("X-Envd-Process-Env-Mode") != "explicit-v1" {
		t.Fatalf("missing X-Envd-Process-Env-Mode: %v", initRec.Header())
	}
	if initRec.Header().Get("X-Envd-Storage-Bootstrap") != "transaction-v1" {
		t.Fatalf("missing X-Envd-Storage-Bootstrap: %v", initRec.Header())
	}

	// Repeat /init is refused: 401 without/wrong token, 409 with valid token.
	if r := doReq(t, h, http.MethodPost, "/init", "", strings.NewReader(`{"accessToken":"`+testTokenB+`"}`), nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated repeat /init status=%d want 401", r.Code)
	}
	if r := doReq(t, h, http.MethodPost, "/init", testTokenA, strings.NewReader(`{"accessToken":"`+testTokenB+`"}`), nil); r.Code != http.StatusConflict {
		t.Fatalf("authenticated repeat /init status=%d want 409", r.Code)
	}

	// /health remains accessible regardless of token after /init (matches worker/fc-template).
	for _, tok := range []string{"", testTokenA, "wrong-token"} {
		r := doReq(t, h, http.MethodGet, "/health", tok, nil, nil)
		if r.Code != http.StatusNoContent || r.Header().Get("X-Envd-Version") != DefaultVersion {
			t.Fatalf("/health with tok=%q failed: status=%d version=%q", tok, r.Code, r.Header().Get("X-Envd-Version"))
		}
		if got := r.Header().Values("X-Envd-Init-Ready"); len(got) != 0 {
			t.Errorf("health advertised consumed init: %v", got)
		}
	}

	// Protected E2B_SANDBOX cannot be overridden by /init envVars.
	envRec := doReq(t, h, http.MethodGet, "/envs", testTokenA, nil, nil)
	if envRec.Code != http.StatusOK || envRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("/envs failed: status=%d headers=%v", envRec.Code, envRec.Header())
	}
	var envs map[string]string
	if err := json.Unmarshal(envRec.Body.Bytes(), &envs); err != nil {
		t.Fatal(err)
	}
	if envs["APP_MODE"] != "test" || envs["E2B_SANDBOX"] != "false" {
		t.Fatalf("unexpected envs: APP_MODE=%q E2B_SANDBOX=%q", envs["APP_MODE"], envs["E2B_SANDBOX"])
	}
}

func TestIdentityRotationAndSignedURLInvalidation(t *testing.T) {
	_, h, curUser := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, curUser, dir, nil)

	filePath := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(filePath, []byte("survives-rotation"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileURL := "/files?" + url.Values{"path": {filePath}, "username": {curUser}}.Encode()

	signURL := func(tok string, exp string) string {
		raw := filePath + ":read:" + curUser + ":" + tok
		if exp != "" {
			raw += ":" + exp
		}
		sum := sha256.Sum256([]byte(raw))
		q := url.Values{
			"path":      {filePath},
			"username":  {curUser},
			"signature": {"v1_" + base64.RawStdEncoding.EncodeToString(sum[:])},
		}
		if exp != "" {
			q.Set("signature_expiration", exp)
		}
		return "/files?" + q.Encode()
	}

	// Signed URL with old token works before rotation; expired signature fails.
	if r := doReq(t, h, http.MethodGet, signURL(testTokenA, ""), "", nil, nil); r.Code != http.StatusOK || r.Body.String() != "survives-rotation" {
		t.Fatalf("signed URL failed before rotation: %d %q", r.Code, r.Body.String())
	}
	if r := doReq(t, h, http.MethodGet, signURL(testTokenA, "100"), "", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expired signed URL status=%d want 401", r.Code)
	}

	// Invalid rotation payloads leave old token intact.
	for _, tc := range []struct {
		name, tok, body string
		want            int
	}{
		{"missing token", "", `{"accessToken":"` + testTokenB + `"}`, http.StatusUnauthorized},
		{"wrong token", "bad", `{"accessToken":"` + testTokenB + `"}`, http.StatusUnauthorized},
		{"empty body", testTokenA, "", http.StatusBadRequest},
		{"empty object", testTokenA, `{}`, http.StatusBadRequest},
		{"null", testTokenA, `null`, http.StatusBadRequest},
		{"null field", testTokenA, `{"accessToken":null}`, http.StatusBadRequest},
		{"empty field", testTokenA, `{"accessToken":""}`, http.StatusBadRequest},
		{"wrong type", testTokenA, `{"accessToken":123}`, http.StatusBadRequest},
		{"unknown field", testTokenA, `{"accessToken":"` + testTokenB + `","extra":1}`, http.StatusBadRequest},
		{"unchanged", testTokenA, `{"accessToken":"` + testTokenA + `"}`, http.StatusBadRequest},
		{"oversized", testTokenA, `{"accessToken":"` + strings.Repeat("x", 5000) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		r := doReq(t, h, http.MethodPost, "/identity/rotate", tc.tok, strings.NewReader(tc.body), map[string]string{"Content-Type": "application/json"})
		if r.Code != tc.want {
			t.Errorf("%s: status=%d want %d", tc.name, r.Code, tc.want)
		}
	}

	// Rotate to testTokenB.
	rot := doReq(t, h, http.MethodPost, "/identity/rotate", testTokenA, strings.NewReader(`{"accessToken":"`+testTokenB+`"}`), map[string]string{"Content-Type": "application/json"})
	if rot.Code != http.StatusNoContent {
		t.Fatalf("rotate status=%d body=%s", rot.Code, rot.Body.String())
	}

	// Old token and old signed URL are immediately rejected.
	if r := doReq(t, h, http.MethodGet, fileURL, testTokenA, nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("old token still accepted: %d", r.Code)
	}
	if r := doReq(t, h, http.MethodGet, signURL(testTokenA, ""), "", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("old signed URL still accepted: %d", r.Code)
	}
	if r := doReq(t, h, http.MethodPost, "/identity/rotate", testTokenA, strings.NewReader(`{"accessToken":"`+testTokenC+`"}`), nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("old token rotation still accepted: %d", r.Code)
	}

	// New token and new signed URL succeed.
	if r := doReq(t, h, http.MethodGet, fileURL, testTokenB, nil, nil); r.Code != http.StatusOK {
		t.Fatalf("new token rejected: %d", r.Code)
	}
	if r := doReq(t, h, http.MethodGet, signURL(testTokenB, fmt.Sprintf("%d", time.Now().Unix()+60)), "", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("new signed URL rejected: %d", r.Code)
	}

	// Firecracker mode (-isnotfc=false) rejects rotation with 409.
	_, fcHandler, _ := newTestServer(t, func(c *Config) { c.IsNotFC = false })
	initTestServer(t, fcHandler, testTokenA, curUser, dir, nil)
	if r := doReq(t, fcHandler, http.MethodPost, "/identity/rotate", testTokenA, strings.NewReader(`{"accessToken":"`+testTokenB+`"}`), nil); r.Code != http.StatusConflict {
		t.Fatalf("FC mode rotate status=%d want 409", r.Code)
	}
}

func TestIdentityRotationConcurrentHasSingleWinner(t *testing.T) {
	_, h, curUser := newTestServer(t)
	initTestServer(t, h, testTokenA, curUser, t.TempDir(), nil)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	replacements := []string{testTokenB, testTokenC}
	conns := make([]net.Conn, len(replacements))
	readers := make([]*bufio.Reader, len(replacements))
	bodies := make([]string, len(replacements))
	reqs := make([]*http.Request, len(replacements))
	addr := strings.TrimPrefix(ts.URL, "http://")

	for i, rep := range replacements {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		body := `{"accessToken":"` + rep + `"}`
		_, err = fmt.Fprintf(conn, "POST /identity/rotate HTTP/1.1\r\nHost: %s\r\nX-Access-Token: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n", addr, testTokenA, len(body))
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/identity/rotate", nil)
		rd := bufio.NewReader(conn)
		interim, err := http.ReadResponse(rd, req)
		if err != nil || interim.StatusCode != http.StatusContinue {
			t.Fatalf("expected 100-continue, got err=%v resp=%v", err, interim)
		}
		_ = interim.Body.Close()
		conns[i], readers[i], bodies[i], reqs[i] = conn, rd, body, req
	}

	var wg sync.WaitGroup
	statuses := make([]int, len(replacements))
	for i := range replacements {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = io.WriteString(conns[idx], bodies[idx])
			resp, err := http.ReadResponse(readers[idx], reqs[idx])
			if err != nil {
				t.Errorf("read response %d: %v", idx, err)
				return
			}
			statuses[idx] = resp.StatusCode
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}(i)
	}
	wg.Wait()

	winners := 0
	for _, st := range statuses {
		switch st {
		case http.StatusNoContent:
			winners++
		case http.StatusUnauthorized:
		default:
			t.Fatalf("unexpected concurrent rotation status: %v", statuses)
		}
	}
	if winners != 1 {
		t.Fatalf("expected exactly 1 rotation winner, got %d (%v)", winners, statuses)
	}
}

func TestFreezeUnfreezeLegacyAndHierarchy(t *testing.T) {
	cgRoot := t.TempDir()
	for _, sub := range []string{"user", "pty"} {
		d := filepath.Join(cgRoot, sub)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "cgroup.freeze"), []byte("0"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "cgroup.events"), []byte("populated 0\nfrozen 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	_, h, curUser := newTestServer(t, func(c *Config) { c.CgroupRoot = cgRoot })
	initTestServer(t, h, testTokenA, curUser, t.TempDir(), nil)

	// Without maxWaitMs -> 204 No Content.
	r204 := doReq(t, h, http.MethodPost, "/freeze", testTokenA, nil, nil)
	if r204.Code != http.StatusNoContent {
		t.Fatalf("freeze without maxWaitMs status=%d want 204", r204.Code)
	}

	// With maxWaitMs=1000 -> 200 OK JSON matching worker.freeze contract (idempotent on repeat!).
	for attempt := 0; attempt < 2; attempt++ {
		r200 := doReq(t, h, http.MethodPost, "/freeze?maxWaitMs=1000", testTokenA, nil, nil)
		if r200.Code != http.StatusOK {
			t.Fatalf("attempt %d: freeze status=%d body=%s", attempt, r200.Code, r200.Body.String())
		}
		var res FreezeResult
		if err := json.Unmarshal(r200.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.Mode != "legacy" || res.Frozen != 2 || res.Requested != 2 || res.Failed != 0 || res.NotFrozen != 0 || res.Unobservable != 0 {
			t.Fatalf("attempt %d: unexpected FreezeResult: %+v", attempt, res)
		}
		for _, sub := range []string{"user", "pty"} {
			got, _ := os.ReadFile(filepath.Join(cgRoot, sub, "cgroup.freeze"))
			if string(got) != "1" {
				t.Fatalf("%s cgroup.freeze=%q want 1", sub, string(got))
			}
		}
	}

	// Unfreeze resets both cgroup.freeze files to "0".
	unfreeze := doReq(t, h, http.MethodPost, "/unfreeze", testTokenA, nil, nil)
	if unfreeze.Code != http.StatusNoContent {
		t.Fatalf("unfreeze status=%d", unfreeze.Code)
	}
	for _, sub := range []string{"user", "pty"} {
		got, _ := os.ReadFile(filepath.Join(cgRoot, sub, "cgroup.freeze"))
		if string(got) != "0" {
			t.Fatalf("%s cgroup.freeze after unfreeze=%q want 0", sub, string(got))
		}
	}

	// Hierarchy mode walks subdirectories and respects preFrozen.
	customDir := filepath.Join(cgRoot, "custom-workload")
	_ = os.MkdirAll(customDir, 0o755)
	_ = os.WriteFile(filepath.Join(customDir, "cgroup.freeze"), []byte("1"), 0o644)
	_ = os.WriteFile(filepath.Join(customDir, "cgroup.events"), []byte("frozen 1\n"), 0o644)

	rh := doReq(t, h, http.MethodPost, "/freeze?mode=hierarchy&maxWaitMs=500", testTokenA, nil, nil)
	if rh.Code != http.StatusOK {
		t.Fatalf("hierarchy freeze status=%d", rh.Code)
	}
	var hRes FreezeResult
	if err := json.Unmarshal(rh.Body.Bytes(), &hRes); err != nil {
		t.Fatal(err)
	}
	if hRes.Mode != "hierarchy" || hRes.Visited != 3 || hRes.PreFrozen != 3 {
		t.Fatalf("unexpected hierarchy FreezeResult: %+v", hRes)
	}
}

func TestMetricsSample(t *testing.T) {
	_, h, curUser := newTestServer(t)
	initTestServer(t, h, testTokenA, curUser, t.TempDir(), nil)

	rec := doReq(t, h, http.MethodGet, "/metrics", testTokenA, nil, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("/metrics status=%d headers=%v", rec.Code, rec.Header())
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, hasOOM := raw["oom_kills"]; hasOOM {
		t.Fatal("oom_kills should be omitted in non-FC mode")
	}
	var m MetricsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.TS <= 0 || m.CPUCount <= 0 || m.MemTotal == 0 || m.DiskTotal == 0 || m.MemUsed > m.MemTotal || m.DiskUsed > m.DiskTotal || m.CPUUsedPct < 0 || m.CPUUsedPct > 100 {
		t.Fatalf("invalid metrics sample: %+v", m)
	}
}

func TestStorageBootstrapContract(t *testing.T) {
	stageDir := filepath.Join(t.TempDir(), "platform-storage")
	if err := os.Mkdir(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hostsFile := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n172.30.0.1 host.cellglen.internal\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var ranLimit time.Duration
	_, h, curUser := newTestServer(t, func(c *Config) {
		c.StorageDir = stageDir
		c.HostsPath = hostsFile
		c.StorageExpectedOwner = func() (uint32, uint32) {
			return uint32(os.Getuid()), uint32(os.Getgid())
		}
		c.StorageRunner = func(ctx context.Context, limit time.Duration) error {
			ranLimit = limit
			return nil
		}
	})
	initTestServer(t, h, testTokenA, curUser, t.TempDir(), nil)

	validPayload, _ := json.Marshal(map[string]any{
		"endpoint":    "https://host.cellglen.internal:15901",
		"bucket":      "dataset-a",
		"region":      "us-east-1",
		"addresses":   []string{"host"},
		"credentials": []byte("accesskey:secretkey\n"),
		"ca":          []byte("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"),
	})

	// Missing Basic root auth -> 401 without consuming latch!
	rNoBasic := doReq(t, h, http.MethodPost, "/bootstrap/storage-v1", testTokenA, bytes.NewReader(validPayload), map[string]string{"Content-Type": "application/json"})
	if rNoBasic.Code != http.StatusUnauthorized {
		t.Fatalf("missing basic root status=%d want 401", rNoBasic.Code)
	}

	// Valid request succeeds and stages all files with exact permissions.
	rOK := doReq(t, h, http.MethodPost, "/bootstrap/storage-v1", testTokenA, bytes.NewReader(validPayload), map[string]string{
		"Content-Type":       "application/json",
		"Authorization":      "Basic " + base64.StdEncoding.EncodeToString([]byte("root:")),
		"Connect-Timeout-Ms": "15000",
	})
	if rOK.Code != http.StatusNoContent {
		t.Fatalf("storage bootstrap status=%d body=%s", rOK.Code, rOK.Body.String())
	}
	if ranLimit != 15*time.Second {
		t.Fatalf("ranLimit=%v want 15s", ranLimit)
	}

	// Verify staged files and mount.sh invocation behavior with a mock s3fs.
	for name, wantMode := range map[string]os.FileMode{
		"passwd.next": 0o600,
		"endpoint":    0o600,
		"bucket":      0o600,
		"region":      0o600,
		"hosts":       0o600,
		"ca.pem":      0o600,
		"mount.sh":    0o700,
	} {
		info, err := os.Lstat(filepath.Join(stageDir, name))
		if err != nil {
			t.Fatalf("missing staged file %s: %v", name, err)
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("%s mode=%04o want %04o", name, info.Mode().Perm(), wantMode)
		}
	}
	hostsData, _ := os.ReadFile(filepath.Join(stageDir, "hosts"))
	if !strings.Contains(string(hostsData), "172.30.0.1 host.cellglen.internal\n") {
		t.Fatalf("unexpected staged hosts: %q", string(hostsData))
	}
	mountData, _ := os.ReadFile(filepath.Join(stageDir, "mount.sh"))
	if !strings.Contains(string(mountData), "export CURL_CA_BUNDLE=/run/platform-storage/ca.pem\n") {
		t.Fatalf("mount.sh missing CURL_CA_BUNDLE: %q", string(mountData))
	}

	// Execute mount.sh with paths substituted to verify s3fs flags without trailing newlines.
	captureBin := filepath.Join(t.TempDir(), "fake-s3fs")
	if err := os.WriteFile(captureBin, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(string(mountData), "/run/platform-storage", stageDir)
	script = strings.ReplaceAll(script, "/usr/bin/s3fs", "'"+captureBin+"'")
	if out, err := exec.Command("/bin/sh", "-eu", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("mount.sh execution failed: %v (%s)", err, string(out))
	}
	loggedArgs, _ := os.ReadFile(filepath.Join(stageDir, "s3fs.log"))
	for _, want := range []string{"dataset-a\n/dataset\n", "url=https://host.cellglen.internal:15901", "endpoint=us-east-1", "ro,nodev,nosuid,noexec,allow_other,default_permissions,uid=1000,gid=1000,umask=022"} {
		if !strings.Contains(string(loggedArgs), want) {
			t.Fatalf("s3fs invocation missing %q in:\n%s", want, string(loggedArgs))
		}
	}

	// Second attempt is permanently rejected with 409 Conflict.
	rSecond := doReq(t, h, http.MethodPost, "/bootstrap/storage-v1", testTokenA, bytes.NewReader(validPayload), map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("root:")),
	})
	if rSecond.Code != http.StatusConflict {
		t.Fatalf("second bootstrap status=%d want 409", rSecond.Code)
	}
}

func TestFilesHTTPUploadDownloadMetadataAndCompose(t *testing.T) {
	_, h, curUser := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, curUser, dir, nil)

	// 1. Octet-stream + gzip upload + metadata headers.
	payload := bytes.Repeat([]byte{0x00, 0x01, 0xfe, 0xff, 'A', 'B'}, 1024)
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write(payload)
	_ = gzw.Close()

	target1 := filepath.Join(dir, "sub", "bin.dat")
	rUp := doReq(t, h, http.MethodPost, "/files?path="+url.QueryEscape(target1), testTokenA, &gzBuf, map[string]string{
		"Content-Type":      "application/octet-stream",
		"Content-Encoding":  "gzip",
		"X-Metadata-MiXeD":  "first",
		"X-Metadata-Remove": "old",
	})
	if rUp.Code != http.StatusOK {
		t.Fatalf("gzip octet-stream upload status=%d body=%s", rUp.Code, rUp.Body.String())
	}

	// Download plain and gzip; verify 406 on unacceptable encoding.
	rDown := doReq(t, h, http.MethodGet, "/files?path="+url.QueryEscape(target1), testTokenA, nil, nil)
	if rDown.Code != http.StatusOK || !bytes.Equal(rDown.Body.Bytes(), payload) {
		t.Fatalf("download mismatch: status=%d len=%d", rDown.Code, rDown.Body.Len())
	}
	for _, accept := range []string{"gzip", "gzip, identity", "gzip;q=1, identity;q=0"} {
		rDownGzip := doReq(t, h, http.MethodGet, "/files?path="+url.QueryEscape(target1), testTokenA, nil, map[string]string{"Accept-Encoding": accept})
		if rDownGzip.Code != http.StatusOK || rDownGzip.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("gzip download (%q) status=%d headers=%v", accept, rDownGzip.Code, rDownGzip.Header())
		}
		gzr, err := gzip.NewReader(bytes.NewReader(rDownGzip.Body.Bytes()))
		if err != nil {
			t.Fatalf("gzip reader (%q): %v", accept, err)
		}
		unpacked, err := io.ReadAll(gzr)
		_ = gzr.Close()
		if err != nil || !bytes.Equal(unpacked, payload) {
			t.Fatalf("gzip download (%q) content mismatch: err=%v len=%d", accept, err, len(unpacked))
		}
	}
	for _, accept := range []string{"identity", "*", "identity;q=1, gzip;q=0.5", "gzip;q=0", "gzip;q=invalid", "gzip;q=2", "gzip;q=-0.5"} {
		rPlain := doReq(t, h, http.MethodGet, "/files?path="+url.QueryEscape(target1), testTokenA, nil, map[string]string{"Accept-Encoding": accept})
		if rPlain.Code != http.StatusOK || rPlain.Header().Get("Content-Encoding") != "" || !bytes.Equal(rPlain.Body.Bytes(), payload) {
			t.Fatalf("plain download (%q) status=%d encoding=%q len=%d", accept, rPlain.Code, rPlain.Header().Get("Content-Encoding"), rPlain.Body.Len())
		}
	}
	multiReq := httptest.NewRequest(http.MethodGet, "/files?path="+url.QueryEscape(target1), nil)
	multiReq.Header.Set("X-Access-Token", testTokenA)
	multiReq.Header.Add("Accept-Encoding", "br")
	multiReq.Header.Add("Accept-Encoding", "gzip")
	multiRec := httptest.NewRecorder()
	h.ServeHTTP(multiRec, multiReq)
	if multiRec.Code != http.StatusOK || multiRec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("multi Accept-Encoding download status=%d headers=%v", multiRec.Code, multiRec.Header())
	}
	if r406 := doReq(t, h, http.MethodGet, "/files?path="+url.QueryEscape(target1), testTokenA, nil, map[string]string{"Accept-Encoding": "br;q=1, identity;q=0"}); r406.Code != http.StatusNotAcceptable {
		t.Fatalf("expected 406, got %d", r406.Code)
	}

	// Invalid metadata value must reject with 400 BEFORE truncating file.
	rBadMeta := doReq(t, h, http.MethodPost, "/files?path="+url.QueryEscape(target1), testTokenA, strings.NewReader("truncated"), map[string]string{
		"Content-Type":     "application/octet-stream",
		"X-Metadata-Valid": "bad\nvalue",
	})
	if rBadMeta.Code != http.StatusBadRequest {
		t.Fatalf("invalid metadata status=%d want 400", rBadMeta.Code)
	}
	afterBad, _ := os.ReadFile(target1)
	if !bytes.Equal(afterBad, payload) {
		t.Fatal("invalid metadata upload modified existing file")
	}

	// 2. Multi-file multipart upload preserving full absolute paths in filename!
	var mpBuf bytes.Buffer
	mpw := multipart.NewWriter(&mpBuf)
	pA := filepath.Join(dir, "batch", "a.txt")
	pB := filepath.Join(dir, "batch", "b.txt")
	for _, item := range []struct{ p, data string }{{pA, "alpha"}, {pB, "beta"}} {
		hdr := make(textproto.MIMEHeader)
		hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, item.p))
		part, err := mpw.CreatePart(hdr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(part, item.data)
	}
	_ = mpw.Close()
	rBatch := doReq(t, h, http.MethodPost, "/files", testTokenA, &mpBuf, map[string]string{"Content-Type": mpw.FormDataContentType()})
	if rBatch.Code != http.StatusOK {
		t.Fatalf("batch multipart upload status=%d body=%s", rBatch.Code, rBatch.Body.String())
	}
	gotA, _ := os.ReadFile(pA)
	gotB, _ := os.ReadFile(pB)
	if string(gotA) != "alpha" || string(gotB) != "beta" {
		t.Fatalf("batch files mismatch: a=%q b=%q", gotA, gotB)
	}

	// 3. Truncated multipart fails (400) without publishing a partial file.
	truncPath := filepath.Join(dir, "trunc.bin")
	truncBody := "--bound123\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.bin\"\r\n\r\nPARTIAL_PREFIX"
	rTrunc := doReq(t, h, http.MethodPost, "/files?path="+url.QueryEscape(truncPath), testTokenA, strings.NewReader(truncBody), map[string]string{
		"Content-Type": "multipart/form-data; boundary=bound123",
	})
	if rTrunc.Code != http.StatusBadRequest {
		t.Fatalf("truncated multipart status=%d want 400", rTrunc.Code)
	}
	if _, err := os.Lstat(truncPath); !os.IsNotExist(err) {
		t.Fatalf("truncated upload published its destination: %v", err)
	}

	// 4. POST /files/compose (ordered concat + source deletion + negative no-effect checks).
	dstCompose := filepath.Join(dir, "batch", "composed.txt")
	rMiss := doReq(t, h, http.MethodPost, "/files/compose", testTokenA, strings.NewReader(fmt.Sprintf(`{"source_paths":[%q,%q],"destination":%q}`, filepath.Join(dir, "nope"), pA, dstCompose)), nil)
	if rMiss.Code != http.StatusNotFound {
		t.Fatalf("compose missing source status=%d want 404", rMiss.Code)
	}
	rSelf := doReq(t, h, http.MethodPost, "/files/compose", testTokenA, strings.NewReader(fmt.Sprintf(`{"source_paths":[%q,%q],"destination":%q}`, pA, pB, pA)), nil)
	if rSelf.Code != http.StatusBadRequest {
		t.Fatalf("compose source==dest status=%d want 400", rSelf.Code)
	}
	rComp := doReq(t, h, http.MethodPost, "/files/compose", testTokenA, strings.NewReader(fmt.Sprintf(`{"source_paths":[%q,%q],"destination":%q}`, pB, pA, dstCompose)), nil)
	if rComp.Code != http.StatusOK {
		t.Fatalf("compose status=%d body=%s", rComp.Code, rComp.Body.String())
	}
	composedBytes, _ := os.ReadFile(dstCompose)
	if string(composedBytes) != "betaalpha" {
		t.Fatalf("composed=%q want betaalpha", string(composedBytes))
	}
	if _, err := os.Stat(pA); !os.IsNotExist(err) {
		t.Fatal("compose did not remove source pA")
	}
	if _, err := os.Stat(pB); !os.IsNotExist(err) {
		t.Fatal("compose did not remove source pB")
	}
}
