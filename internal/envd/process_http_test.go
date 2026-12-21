// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
	for s.shells.Len() != 0 || len(s.procs.list()) != 0 {
		select {
		case <-ctx.Done():
			t.Fatal("exited shell still registered")
		case <-time.After(time.Millisecond):
		}
	}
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
