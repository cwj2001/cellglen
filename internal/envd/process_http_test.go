// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHTTPReconnectablePTY(t *testing.T) {
	s, h, user := newTestServer(t)
	initTestServer(t, h, testTokenA, user, t.TempDir(), nil)
	server := httptest.NewServer(h)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request := func(method, path, body string, status int) string {
		t.Helper()
		rec := doReq(t, h, method, path, testTokenA, strings.NewReader(body), nil)
		if rec.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	create := func() string {
		t.Helper()
		// Disable echo before the first command so the replay is byte-exact.
		body := request("POST", "/pty", `{"cols":92,"rows":28,"process":{"cmd":"/bin/sh","args":["-c","stty -echo; stty size; read x; stty size; read x; printf %s \"$x\""]}}`, 201)
		var got shellInfo
		if err := json.Unmarshal([]byte(body), &got); err != nil || got.ShellID == "" {
			t.Fatalf("invalid shell: %s", body)
		}
		return "?shell_id=" + got.ShellID
	}
	stream := func(query string) *bufio.Reader {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, "GET", server.URL+"/pty/attach"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set(accessTokenHeader, testTokenA)
		resp, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("attach: %s %v", resp.Status, resp.Header)
		}
		return bufio.NewReader(resp.Body)
	}
	q := create()
	first := stream(q)
	readTestPTY(t, first, "28 92\r\n")
	list := request("GET", "/pty", "", 200)
	if !strings.Contains(list, strings.TrimPrefix(q, "?shell_id=")) || !strings.Contains(list, `"attached":true`) {
		t.Fatal(list)
	}
	// A second attachment takes the stream without killing the process.
	next := stream(q)
	if _, err := first.ReadByte(); err != io.EOF {
		t.Fatalf("superseded attachment: %v", err)
	}
	request("POST", "/pty/resize"+q, `{"cols":65536,"rows":1}`, 400)
	request("POST", "/pty/resize"+q, `{"cols":120,"rows":40}`, 204)
	request("POST", "/pty/input"+q, "resized\n", 204)
	readTestPTY(t, next, "40 120\r\n")
	replay := stream(q + "&replay=true")
	readTestPTY(t, replay, "28 92\r\n40 120\r\n")
	request("POST", "/pty/input"+q, "goodbye\n", 204)
	if tail, err := io.ReadAll(replay); err != nil || string(tail) != "goodbye" {
		t.Fatalf("end of shell: %q, %v", tail, err)
	}
	// The final slave close can wake the pump just before Wait completes.
	for len(s.procs.list()) != 0 {
		select {
		case <-ctx.Done():
			t.Fatal("exited shell still registered")
		case <-time.After(time.Millisecond):
		}
	}
	if got := request("GET", "/pty/attach"+q+"&replay=true", "", 200); got != "28 92\r\n40 120\r\ngoodbye" {
		t.Fatalf("post-exit replay: %q", got)
	}
	request("POST", "/pty/input"+q, "ignored", 409)
	request("DELETE", "/pty"+q, "", 204)
	request("GET", "/pty/attach"+q, "", 404)
	q = create()
	last := stream(q)
	readTestPTY(t, last, "28 92\r\n")
	request("DELETE", "/pty"+q, "", 204)
	if _, err := last.ReadByte(); err != io.EOF || s.shells.Len() != 0 {
		t.Fatalf("closed shell still active: %v", err)
	}
	request("POST", "/pty/input"+q, "ignored", 404)
}

func TestHTTPPTYPreReservation(t *testing.T) {
	s, h, user := newTestServer(t)
	initTestServer(t, h, testTokenA, user, t.TempDir(), nil)
	if err := s.shells.Close(); err != nil {
		t.Fatal(err)
	}
	s.shells = NewPTYSessionStore(PTYSessionStoreConfig{MaxSessions: 1})
	post := func(cmd string) int {
		return doReq(t, h, "POST", "/pty", testTokenA, strings.NewReader(cmd), nil).Code
	}
	if got := post(`{"process":{"cmd":"/no/such/executable"}}`); got != http.StatusNotFound {
		t.Fatalf("failed start: %d", got)
	}

	// No command can reach cmd.Start until we release spawnMu. All but
	// one request must already have failed admission at that point.
	const clients = 12
	status := make(chan int, clients)
	s.procs.spawnMu.Lock()
	for range clients {
		go func() { status <- post(`{"process":{"cmd":"/bin/sh","args":["-c","read x"]}}`) }()
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for range clients - 1 {
		select {
		case got := <-status:
			if got != http.StatusTooManyRequests {
				t.Errorf("excess request: %d", got)
			}
		case <-timer.C:
			s.procs.spawnMu.Unlock()
			t.Fatal("excess requests reached the spawn lock")
		}
	}
	s.procs.spawnMu.Unlock()
	select {
	case got := <-status:
		if got != http.StatusCreated || len(s.procs.list()) != 1 {
			t.Fatalf("reserved command did not run: %d", got)
		}
	case <-timer.C:
		t.Fatal("reserved command stuck")
	}
}

func TestHTTPPTYExitWithSlaveStillOpen(t *testing.T) {
	s, h, user := newTestServer(t)
	initTestServer(t, h, testTokenA, user, t.TempDir(), nil)
	body := `{"process":{"cmd":"/bin/sh","args":["-c","stty -echo; tty; read x; printf tail"]}}`
	rec := doReq(t, h, "POST", "/pty", testTokenA, strings.NewReader(body), nil)
	var shell shellInfo
	if rec.Code != 201 || json.Unmarshal(rec.Body.Bytes(), &shell) != nil {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	a, err := s.shells.Attach(shell.ShellID)
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(a).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "/dev/pts/") {
		t.Fatalf("slave: %q, %v", line, err)
	}
	a.Detach()
	// Keep a second reference to the real slave past cmd.Wait. Neither the
	// kernel nor the child will deliver an EOF to the master's blocked read.
	slave, err := os.Open(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	procs := s.procs.list()
	if len(procs) != 1 {
		t.Fatalf("expected one running shell, got %d", len(procs))
	}
	proc, err := s.procs.lookup(&ProcessSelector{PID: &procs[0].PID})
	if err != nil {
		t.Fatal(err)
	}
	q := "?shell_id=" + shell.ShellID
	if rec := doReq(t, h, "POST", "/pty/input"+q, testTokenA, strings.NewReader("exit\n"), nil); rec.Code != 204 {
		t.Fatalf("input: %d", rec.Code)
	}
	select {
	case <-proc.doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("process teardown blocked waiting for the PTY pump")
	}
	out := doReq(t, h, "GET", "/pty/attach"+q+"&replay=true", testTokenA, nil, nil)
	if out.Code != 200 || out.Body.String() != line+"tail" {
		t.Fatalf("replay with inherited slave: %d %q", out.Code, out.Body)
	}
}

func TestHTTPPTYFiftyShortCommands(t *testing.T) {
	s, h, user := newTestServer(t)
	initTestServer(t, h, testTokenA, user, t.TempDir(), nil)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var first string
	for i := range 50 {
		body := fmt.Sprintf(`{"process":{"cmd":"/bin/sh","args":["-c","printf command-%d"]}}`, i)
		rec := doReq(t, h, "POST", "/pty", testTokenA, strings.NewReader(body), nil)
		var shell shellInfo
		if rec.Code != 201 || json.Unmarshal(rec.Body.Bytes(), &shell) != nil || shell.ShellID == "" {
			t.Fatalf("command %d: %d %s", i, rec.Code, rec.Body)
		}
		if i == 0 {
			first = shell.ShellID
		}
		req := httptest.NewRequestWithContext(ctx, "GET", "/pty/attach?shell_id="+shell.ShellID, nil)
		req.Header.Set(accessTokenHeader, testTokenA)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		if out.Code != 200 || out.Body.String() != fmt.Sprintf("command-%d", i) || ctx.Err() != nil {
			t.Fatalf("command %d output: %d %q (%v)", i, out.Code, out.Body, ctx.Err())
		}
	}
	replay := doReq(t, h, "GET", "/pty/attach?shell_id="+first+"&replay=true", testTokenA, nil, nil)
	if replay.Code != 200 || replay.Body.String() != "command-0" || s.shells.Len() != 50 {
		t.Fatalf("retained %d sessions; first replay %d %q", s.shells.Len(), replay.Code, replay.Body)
	}
}

func TestHTTPPTYDetachedReplayBound(t *testing.T) {
	s, h, user := newTestServer(t)
	initTestServer(t, h, testTokenA, user, t.TempDir(), nil)
	rec := doReq(t, h, "POST", "/pty", testTokenA, strings.NewReader(`{"process":{"cmd":"/bin/sh","args":["-c","head -c 300000 /dev/zero; printf done; read x"]}}`), nil)
	var shell shellInfo
	if rec.Code != 201 || json.Unmarshal(rec.Body.Bytes(), &shell) != nil {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	session, ok := s.shells.Get(shell.ShellID)
	if !ok {
		t.Fatal("missing shell")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	session.mu.Lock()
	stop := context.AfterFunc(ctx, func() {
		session.mu.Lock()
		session.cond.Broadcast()
		session.mu.Unlock()
	})
	defer stop()
	for session.ring.totalWritten < 300004 && ctx.Err() == nil {
		session.cond.Wait()
	}
	session.mu.Unlock()
	a, err := s.shells.Attach(shell.ShellID)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Detach()
	if dropped := a.DroppedBytes(); dropped != 300004-256*1024 {
		t.Fatalf("lost %d bytes, want just the overwritten prefix", dropped)
	}
	readTestPTY(t, a, strings.Repeat("\x00", 256*1024-4)+"done")
}

func TestHTTPExecLimits(t *testing.T) {
	_, h, user := newTestServer(t)
	initTestServer(t, h, testTokenA, user, t.TempDir(), map[string]string{"TEST_ENV": "abcdef"})
	run := func(body string) CommandOutputResult {
		t.Helper()
		rec := doReq(t, h, "POST", "/exec", testTokenA, strings.NewReader(body), nil)
		var result CommandOutputResult
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &result) != nil {
			t.Fatalf("exec: %d %s", rec.Code, rec.Body)
		}
		return result
	}
	got := run(`{"process":{"cmd":"/bin/sh","args":["-c","printf %s $TEST_ENV; head -c 1048576 /dev/zero; printf warning >&2; exit 5"]},"maxStdoutBytes":3,"maxStderrBytes":4}`)
	if got.ExitCode != 5 || got.TimedOut || string(got.Stdout) != "abc" || string(got.Stderr) != "warn" || !got.StdoutTruncated || !got.StderrTruncated || got.StdoutDroppedBytes != 1048579 || got.StderrDroppedBytes != 3 {
		t.Fatalf("wrong limited result: %+v", got)
	}
	got = run(`{"process":{"cmd":"/bin/sh","args":["-c","printf start; sleep 10 & wait"]},"timeoutMs":200}`)
	if !got.TimedOut || got.ExitCode != -1 || string(got.Stdout) != "start" {
		t.Fatalf("timeout: %+v", got)
	}
	for _, field := range []string{`"maxStderrBytes":-1`, `"maxStdoutBytes":4194305`, `"timeoutMs":-1`, `"timeoutMs":9223372036854775807`} {
		rec := doReq(t, h, "POST", "/exec", testTokenA, strings.NewReader(`{"process":{"cmd":"/bin/true"},`+field+`}`), nil)
		if rec.Code != 400 {
			t.Errorf("accepted %s: %d", field, rec.Code)
		}
	}
	for _, path := range []string{"/exec", "/pty", "/pty/input?shell_id=abc", "/pty/resize?shell_id=abc"} {
		if rec := doReq(t, h, "POST", path, testTokenB, nil, nil); rec.Code != 401 {
			t.Errorf("unauthorized %s: %d", path, rec.Code)
		}
	}
}
