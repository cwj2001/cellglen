// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"golang.org/x/sys/unix"
)

func connectFrame(payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

type parsedStreamEvent struct {
	Event struct {
		Start *struct {
			PID uint32 `json:"pid"`
		} `json:"start"`
		Data *struct {
			Stdout []byte `json:"stdout"`
			Stderr []byte `json:"stderr"`
			PTY    []byte `json:"pty"`
		} `json:"data"`
		End *struct {
			ExitCode int32   `json:"exitCode"`
			Exited   bool    `json:"exited"`
			Status   string  `json:"status"`
			Error    *string `json:"error"`
		} `json:"end"`
		KeepAlive *struct{} `json:"keepalive"`
	} `json:"event"`
}

func readAllConnectJSONFrames(t *testing.T, body io.Reader) ([]parsedStreamEvent, map[string]any) {
	t.Helper()
	var events []parsedStreamEvent
	var endFrame map[string]any
	for {
		var hdr [5]byte
		_, err := io.ReadFull(body, hdr[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read frame header: %v", err)
		}
		n := binary.BigEndian.Uint32(hdr[1:5])
		raw := make([]byte, n)
		if _, err := io.ReadFull(body, raw); err != nil {
			t.Fatalf("read frame payload: %v", err)
		}
		if hdr[0]&connectFlagEndStream != 0 {
			if err := json.Unmarshal(raw, &endFrame); err != nil {
				t.Fatalf("decode end frame %q: %v", string(raw), err)
			}
			break
		}
		var ev parsedStreamEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatalf("decode event frame %q: %v", string(raw), err)
		}
		events = append(events, ev)
	}
	return events, endFrame
}

type drainTestPipe struct {
	r, w *os.File
	gate <-chan struct{}
	done chan struct{}
	out  bytes.Buffer
	err  error
}

func newDrainTestPipe(t *testing.T, gate <-chan struct{}) *drainTestPipe {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = w.Close()
		_ = r.Close()
	})
	return &drainTestPipe{r: r, w: w, gate: gate, done: make(chan struct{})}
}

func (p *drainTestPipe) writeAndClose(t *testing.T, data string) {
	t.Helper()
	if _, err := p.w.WriteString(data); err != nil {
		t.Fatal(err)
	}
	if err := p.w.Close(); err != nil {
		t.Fatal(err)
	}
}

func (p *drainTestPipe) read(progress *pipeProgressTracker) {
	defer close(p.done)
	defer p.r.Close()
	if p.gate != nil {
		<-p.gate
	}
	var buf [256]byte
	for {
		n, err := p.r.Read(buf[:])
		if n > 0 {
			progress.record(n)
			p.out.Write(buf[:n])
		}
		if err != nil {
			p.err = err
			return
		}
	}
}

func (p *drainTestPipe) checkOutput(t *testing.T, want string) {
	t.Helper()
	if p.err != io.EOF || p.out.String() != want {
		t.Errorf("read %q, %v; want %q, EOF", p.out.String(), p.err, want)
	}
}

func startTestPipeDrain(cfg pipeDrainConfig, pipes ...*drainTestPipe) <-chan struct{} {
	progress := newPipeProgressTracker()
	files := make([]*os.File, len(pipes))
	for i, p := range pipes {
		files[i] = p.r
		go p.read(progress)
	}
	ioDone := make(chan struct{})
	go func() {
		for _, p := range pipes {
			<-p.done
		}
		close(ioDone)
	}()
	drained := make(chan struct{})
	go func() {
		waitForPipeDrain(ioDone, progress, cfg, files...)
		close(drained)
	}()
	return drained
}

func awaitTestPipeDrain(t *testing.T, drained <-chan struct{}) {
	t.Helper()
	select {
	case <-drained:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for pipe drain")
	}
}

func TestWaitForPipeDrainDelayedReaderWithUnreadBytes(t *testing.T) {
	cfg := pipeDrainConfig{stallTimeout: 50 * time.Millisecond, hardCap: 120 * time.Millisecond}
	gate := make(chan struct{})
	stdout := newDrainTestPipe(t, gate)
	stderr := newDrainTestPipe(t, gate)
	stdout.writeAndClose(t, "dp-ok\n")
	stderr.writeAndClose(t, "err-ok\n")

	drained := startTestPipeDrain(cfg, stdout, stderr)
	time.Sleep(220 * time.Millisecond)
	close(gate)
	awaitTestPipeDrain(t, drained)
	stdout.checkOutput(t, "dp-ok\n")
	stderr.checkOutput(t, "err-ok\n")
}

func TestWaitForPipeDrainActiveProgressAndHardCap(t *testing.T) {
	t.Run("active_progress_extends_deadline", func(t *testing.T) {
		cfg := pipeDrainConfig{stallTimeout: 70 * time.Millisecond, hardCap: 500 * time.Millisecond}
		p := newDrainTestPipe(t, nil)
		drained := startTestPipeDrain(cfg, p)
		for _, chunk := range []string{"one", "two", "three"} {
			if _, err := p.w.WriteString(chunk); err != nil {
				t.Fatal(err)
			}
			time.Sleep(35 * time.Millisecond)
		}
		p.writeAndClose(t, "four")
		awaitTestPipeDrain(t, drained)
		p.checkOutput(t, "onetwothreefour")
	})

	t.Run("noisy_grandchild_bounded_by_hard_cap", func(t *testing.T) {
		cfg := pipeDrainConfig{stallTimeout: 70 * time.Millisecond, hardCap: 200 * time.Millisecond}
		p := newDrainTestPipe(t, nil)
		ticker := time.NewTicker(15 * time.Millisecond)
		t.Cleanup(ticker.Stop)
		deadline := time.After(time.Second)
		start := time.Now()
		drained := startTestPipeDrain(cfg, p)
		for {
			select {
			case <-ticker.C:
				if _, err := p.w.WriteString("x"); err != nil && !errors.Is(err, unix.EPIPE) {
					t.Fatal(err)
				}
			case <-drained:
				elapsed := time.Since(start)
				if elapsed < cfg.hardCap || elapsed >= time.Second || !errors.Is(p.err, os.ErrClosed) || p.out.Len() == 0 {
					t.Fatalf("drained after %v, read %d bytes, err=%v", elapsed, p.out.Len(), p.err)
				}
				return
			case <-deadline:
				t.Fatal("continuous writes prevented the hard cap from ending the drain")
			}
		}
	})
}

func TestWaitForPipeDrainOnePipeHupUnreadOtherPipeLeaked(t *testing.T) {
	cfg := pipeDrainConfig{stallTimeout: 60 * time.Millisecond, hardCap: time.Second}
	gate := make(chan struct{})
	stdout := newDrainTestPipe(t, gate)
	stdout.writeAndClose(t, "buffered-stdout\n")
	stderr := newDrainTestPipe(t, nil)

	start := time.Now()
	drained := startTestPipeDrain(cfg, stdout, stderr)
	select {
	case <-stderr.done:
		if elapsed := time.Since(start); elapsed < cfg.stallTimeout || !errors.Is(stderr.err, os.ErrClosed) {
			t.Errorf("silent stderr finished after %v, err=%v", elapsed, stderr.err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Error("silent stderr still open while buffered stdout waits for its reader")
	}
	time.Sleep(time.Until(start.Add(140 * time.Millisecond)))
	close(gate)
	awaitTestPipeDrain(t, drained)
	stdout.checkOutput(t, "buffered-stdout\n")
}

func TestProcessStartSubscriberBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sub := newEventSubscriber(true)
		proc := &managedProcess{
			doneCh:      make(chan struct{}),
			subscribers: map[*eventSubscriber]struct{}{sub: {}},
		}
		observer, _ := proc.subscribe()
		const count, size = 8192, 2048
		const capacity = maxSubscriberQueueBytes / size
		chunk := make([]byte, size)
		go func() {
			for range count {
				proc.broadcast(ProcessEvent{Data: &ProcessDataEvent{Stdout: chunk}})
			}
			proc.finish(&ProcessEndEvent{Exited: true})
		}()

		// Stall Start at the byte limit and leave Connect unread throughout.
		synctest.Wait()
		if len(sub.queue) != capacity {
			t.Fatalf("queued %d chunks, want %d", len(sub.queue), capacity)
		}
		total := 0
		for i := 0; ; i++ {
			if i == count-capacity {
				synctest.Wait()
				select {
				case <-proc.doneCh:
				default:
					t.Fatal("End blocked on a full queue")
				}
			}
			ev, ok, err := sub.Next(t.Context())
			if err != nil || !ok {
				t.Fatalf("missing process event: %v", err)
			}
			if ev.End != nil {
				if total != count*size || !ev.End.Exited {
					t.Fatalf("End=%+v after %d of %d bytes", ev.End, total, count*size)
				}
				break
			}
			total += len(ev.Data.Stdout)
		}
		if _, ok, err := observer.Next(t.Context()); ok || !errors.Is(err, errSubscriberOverflow) {
			t.Fatalf("slow Connect subscriber: event=%v, err=%v; want overflow", ok, err)
		}
	})
}

func TestProcessConnectOverflowSendsErrorFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proc := &managedProcess{pid: 1, doneCh: make(chan struct{}), subscribers: make(map[*eventSubscriber]struct{})}
		sub, _ := proc.subscribe()
		go func() {
			for range maxSubscriberQueueEvents + 1 {
				proc.broadcast(ProcessEvent{KeepAlive: &KeepAliveEvent{}})
			}
			proc.finish(&ProcessEndEvent{Exited: true})
		}()
		synctest.Wait()
		select {
		case <-proc.doneCh:
		default:
			t.Fatal("overflowed subscriber blocked the process")
		}

		w := httptest.NewRecorder()
		(&Server{}).streamProcessEvents(t.Context(), newConnectStreamWriter(w, codecJSON), proc.pid, sub, nil)
		events, trailer := readAllConnectJSONFrames(t, w.Body)
		streamErr, _ := trailer["error"].(map[string]any)
		if len(events) != 1 || events[0].Event.Start == nil || streamErr["code"] != connectResourceExhausted {
			t.Fatalf("events=%+v trailer=%+v; want Start followed by a Connect overflow error", events, trailer)
		}
	})
}

func TestProcessSIGTERMSignalsProcessGroup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	leader := exec.CommandContext(ctx, "/bin/sleep", "30")
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := leader.Start(); err != nil {
		t.Fatal(err)
	}
	defer leader.Wait()
	defer leader.Process.Kill()

	child := exec.CommandContext(ctx, "/bin/sleep", "30")
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: leader.Process.Pid}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()

	proc := &managedProcess{pid: uint32(leader.Process.Pid), ownPgrp: true}
	if err := proc.sendSignal(unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err := child.Wait()
	waited = true
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != unix.SIGTERM {
		t.Fatalf("child wait = %v; want SIGTERM", err)
	}
}

func TestProcessSIGTERMFallsBackToPIDWithoutGroup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	proc := &managedProcess{pid: uint32(cmd.Process.Pid), ownPgrp: true}
	if err := proc.sendSignal(unix.SIGTERM); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != unix.SIGTERM {
		t.Fatalf("wait = %v; want SIGTERM", err)
	}
}

func TestProcessLeakedGrandchildTerminatesWithinStallTimeout(t *testing.T) {
	srv, _, curUser := newTestServer(t)
	u, err := srv.users.lookupUser(curUser)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	stdinOff := false
	start := time.Now()
	proc, sub, err := srv.procs.startProcess(startProcessOpts{
		user:        u,
		defaultDirs: dir,
		req: &StartRequest{
			Process: &ProcessConfig{
				Cmd:  "/bin/sh",
				Args: []string{"-c", `sleep 30 & echo $! > child.pid; printf "parent-out\n"`},
			},
			Stdin: &stdinOff,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proc.unsubscribe(sub)
	t.Cleanup(func() {
		raw, err := os.ReadFile(filepath.Join(dir, "child.pid"))
		pid, ok := parseUint32Strict(strings.TrimSpace(string(raw)))
		if err != nil || !ok || pid <= 1 {
			_ = proc.sendSignal(unix.SIGKILL)
			t.Errorf("invalid child PID file: %q, %v", raw, err)
			return
		}
		if err := unix.Kill(int(pid), unix.SIGKILL); err != nil {
			t.Errorf("kill leaked sleep: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var stdout bytes.Buffer
	for {
		ev, ok, err := sub.Next(ctx)
		if err != nil || !ok {
			t.Fatalf("missing EndEvent: %v", err)
		}
		if ev.Data != nil {
			stdout.Write(ev.Data.Stdout)
		}
		if ev.End != nil {
			elapsed := time.Since(start)
			if !ev.End.Exited || ev.End.ExitCode != 0 || stdout.String() != "parent-out\n" {
				t.Fatalf("EndEvent=%+v, stdout=%q", ev.End, stdout.String())
			}
			if elapsed < postExitPipeStallTimeout || elapsed >= 2*time.Second {
				t.Fatalf("unexpected time to EndEvent: %v", elapsed)
			}
			return
		}
	}
}

func TestProcessExitInterruptsBlockedStdinWrite(t *testing.T) {
	srv, _, curUser := newTestServer(t)
	u, err := srv.users.lookupUser(curUser)
	if err != nil {
		t.Fatal(err)
	}
	srv.procs.pipeDrain = pipeDrainConfig{stallTimeout: 75 * time.Millisecond, hardCap: 200 * time.Millisecond}
	// Save stdin explicitly: a background job otherwise gets /dev/null.
	// The grandchild must ignore group TERM and keep stdin open even after
	// the output drain closes the stdout reader.
	proc, sub, err := srv.procs.startProcess(startProcessOpts{
		user:        u,
		defaultDirs: t.TempDir(),
		req: &StartRequest{Process: &ProcessConfig{
			Cmd: "/bin/sh",
			Args: []string{"-c", `
trap 'exit 0' TERM
exec 3<&0
(trap '' PIPE TERM; while printf x; do sleep 0.02; done; exec sleep 30) <&3 3<&- 2>/dev/null &
wait
`},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proc.unsubscribe(sub)
	defer unix.Kill(-int(proc.pid), unix.SIGKILL)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	next := func() ProcessEvent {
		t.Helper()
		ev, ok, err := sub.Next(ctx)
		if err != nil || !ok {
			t.Fatalf("missing process event: %v", err)
		}
		return ev
	}
	proc.stdinMu.Lock()
	stdin := proc.stdin
	proc.stdinMu.Unlock()
	writeDone := make(chan error, 1)
	go func() { writeDone <- proc.writeInput(make([]byte, 2<<20)) }()
	// No one reads stdin. Once the oversized write has filled the pipe,
	// the writer holds stdinMu until the pipe is closed.
	for {
		ev := next()
		if ev.End != nil {
			t.Fatalf("early exit: %+v", ev.End)
		}
		if ev.Data != nil && len(ev.Data.Stdout) != 0 && inspectPipeDrainState(stdin).unread > 0 {
			break
		}
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- proc.closeStdin() }()
	if err := proc.sendSignal(unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-writeDone:
		var inputErr *connectError
		if !errors.As(err, &inputErr) || inputErr.Code != connectFailedPrecondition {
			t.Fatalf("blocked write returned %v; want failed precondition", err)
		}
	case <-ctx.Done():
		t.Fatal("blocked write was not interrupted by process exit")
	}
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("concurrent CloseStdin: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("CloseStdin was not released")
	}
	for {
		if end := next().End; end != nil {
			if !end.Exited || end.ExitCode != 0 {
				t.Fatalf("unexpected EndEvent: %+v", end)
			}
			break
		}
	}
	if err := unix.Kill(-int(proc.pid), 0); err != nil {
		t.Fatalf("grandchild did not outlive EndEvent: %v", err)
	}
}

func TestProcessStartCleanEnvAndNonZeroExit(t *testing.T) {
	_, h, curUser := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, curUser, dir, map[string]string{"DEFAULT_CANARY": "present"})
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	// 1. Default env merge + stdout/stderr separation + non-zero exit code.
	startBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{
			"cmd":  "/bin/sh",
			"args": []string{"-c", `printf "out:%s\n" "$DEFAULT_CANARY:$OVERRIDE"; printf "err:exact\n" >&2; exit 37`},
			"envs": map[string]string{"OVERRIDE": "val"},
			"cwd":  dir,
		},
		"stdin": false,
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/Start", bytes.NewReader(connectFrame(startBody)))
	req.Header.Set("Content-Type", "application/connect+json")
	req.Header.Set("X-Access-Token", testTokenA)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Start status=%d", resp.StatusCode)
	}
	events, endFrame := readAllConnectJSONFrames(t, resp.Body)
	if endFrame["error"] != nil {
		t.Fatalf("unexpected end stream error: %v", endFrame)
	}
	var stdout, stderr bytes.Buffer
	var pid uint32
	var exitCode int32
	var exited bool
	var endErr *string
	for _, ev := range events {
		if ev.Event.Start != nil {
			pid = ev.Event.Start.PID
		}
		if ev.Event.Data != nil {
			stdout.Write(ev.Event.Data.Stdout)
			stderr.Write(ev.Event.Data.Stderr)
		}
		if ev.Event.End != nil {
			exitCode = ev.Event.End.ExitCode
			exited = ev.Event.End.Exited
			endErr = ev.Event.End.Error
		}
	}
	if pid == 0 || stdout.String() != "out:present:val\n" || stderr.String() != "err:exact\n" || exitCode != 37 || !exited || endErr == nil {
		t.Fatalf("unexpected result: pid=%d out=%q err=%q exit=%d exited=%t endErr=%v", pid, stdout.String(), stderr.String(), exitCode, exited, endErr)
	}

	// 2. clearEnv=true drops ALL server/default env vars (exact explicit-v1 contract).
	cleanBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{
			"cmd":      "/bin/sh",
			"args":     []string{"-c", `printf "%s|%s|%s\n" "${DEFAULT_CANARY:-NONE}" "${E2B_SANDBOX:-NONE}" "${ONLY_EXPLICIT:-NONE}"`},
			"envs":     map[string]string{"ONLY_EXPLICIT": "yes"},
			"cwd":      "/",
			"clearEnv": true,
		},
		"tag":   "_system",
		"stdin": false,
	})
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/Start", bytes.NewReader(connectFrame(cleanBody)))
	req2.Header.Set("Content-Type", "application/connect+json")
	req2.Header.Set("X-Access-Token", testTokenA)
	resp2, err := ts.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	events2, _ := readAllConnectJSONFrames(t, resp2.Body)
	var cleanOut bytes.Buffer
	for _, ev := range events2 {
		if ev.Event.Data != nil {
			cleanOut.Write(ev.Event.Data.Stdout)
		}
	}
	if cleanOut.String() != "NONE|NONE|yes\n" {
		t.Fatalf("clearEnv leaked environment: %q", cleanOut.String())
	}
}

func TestApplicationStartBrokerEnvironment(t *testing.T) {
	t.Setenv("AMBIENT_CANARY", "daemon-only")
	root := t.TempDir()
	brokerDir := filepath.Join(root, "broker")
	_, h, _ := newTestServer(t, func(c *Config) {
		c.CgroupRoot = root
		c.BrokerCADir = brokerDir
		c.SystemCABundlePath = filepath.Join(root, "missing-ca")
		c.PasswdPath = filepath.Join(root, "missing-passwd")
		c.GroupPath = filepath.Join(root, "missing-group")
		c.DefaultEnvs = map[string]string{
			"IMAGE_CANARY":  "image-only",
			"SSL_CERT_FILE": "/image/ca.pem",
		}
	})
	ca, _ := generateTestCAPEM(t, "Application Broker Test")
	init, err := json.Marshal(map[string]any{
		"accessToken": testTokenA,
		"brokerCA":    ca,
		"envVars":     map[string]string{"INIT_CANARY": "init-only"},
		"brokerEnvVars": map[string]string{
			"BROKER_KEY":   "broker-placeholder",
			"OVERRIDE_KEY": "another-placeholder",
			"BASH_ENV":     "/unapproved/path",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := doReq(t, h, http.MethodPost, "/init", "", bytes.NewReader(init), nil); r.Code != http.StatusNoContent {
		t.Fatalf("init: %d %s", r.Code, r.Body)
	}

	explicit := map[string]string{"OVERRIDE_KEY": "instance-value", "AWS_CA_BUNDLE": ""}
	bundle := filepath.Join(brokerDir, "ca-bundle.pem")
	wantBroker := map[string]string{
		"BROKER_KEY":          "broker-placeholder",
		"OVERRIDE_KEY":        "instance-value",
		"SSL_CERT_FILE":       bundle,
		"REQUESTS_CA_BUNDLE":  bundle,
		"CURL_CA_BUNDLE":      bundle,
		"NODE_EXTRA_CA_CERTS": filepath.Join(brokerDir, "ca.pem"),
		"GIT_SSL_CAINFO":      bundle,
		"AWS_CA_BUNDLE":       "",
	}

	start := func(t *testing.T, tag string, optIn bool, want map[string]string) {
		t.Helper()
		req := StartRequest{
			Process: &ProcessConfig{Cmd: "/usr/bin/env", Args: []string{"-0"}, Envs: explicit, Cwd: new("/"), ClearEnv: true},
			Tag:     &tag,
			Stdin:   new(false),
		}
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		headers := map[string]string{"Content-Type": "application/connect+json", "Authorization": "Basic cm9vdDo="}
		if optIn {
			headers["X-Cellglen-Application-Env"] = "broker-v1"
		}
		r := doReq(t, h, http.MethodPost, "/process.Process/Start", testTokenA, bytes.NewReader(connectFrame(body)), headers)
		if r.Code != http.StatusOK {
			t.Fatalf("Start: %d %s", r.Code, r.Body)
		}
		events, end := readAllConnectJSONFrames(t, r.Body)
		if end["error"] != nil {
			t.Fatalf("Start stream error: %v", end)
		}
		var output bytes.Buffer
		exited := false
		for _, e := range events {
			if e.Event.Data != nil {
				output.Write(e.Event.Data.Stdout)
			}
			if e.Event.End != nil {
				exited = e.Event.End.Exited && e.Event.End.ExitCode == 0
			}
		}
		got := make(map[string]string)
		for _, entry := range strings.Split(strings.TrimSuffix(output.String(), "\x00"), "\x00") {
			key, value, ok := strings.Cut(entry, "=")
			if !ok {
				t.Fatalf("invalid child environment: %q", output.String())
			}
			got[key] = value
		}
		if !exited || !maps.Equal(got, want) {
			t.Fatalf("child exited cleanly=%t, environment=%v; want %v", exited, got, want)
		}
	}

	t.Run("launch", func(t *testing.T) { start(t, "platform-application", true, wantBroker) })
	t.Run("command_probe", func(t *testing.T) { start(t, "platform-readiness", true, wantBroker) })
	t.Run("no_opt_in", func(t *testing.T) { start(t, "platform-application", false, explicit) })
	t.Run("system_stays_isolated", func(t *testing.T) { start(t, "_system", true, explicit) })
	t.Run("inventory_excludes_broker_overlay", func(t *testing.T) {
		const tag = "platform-application"
		body, err := json.Marshal(StartRequest{
			Process: &ProcessConfig{Cmd: "/bin/sh", Args: []string{"-c", "read -r line"}, Envs: explicit, Cwd: new("/"), ClearEnv: true},
			Tag:     new(tag),
			Stdin:   new(true),
		})
		if err != nil {
			t.Fatal(err)
		}

		// A disconnected Start stream leaves the managed process running.
		ctx, disconnect := context.WithCancel(t.Context())
		disconnect()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/process.Process/Start", bytes.NewReader(connectFrame(body)))
		req.Header.Set("Content-Type", "application/connect+json")
		req.Header.Set(accessTokenHeader, testTokenA)
		req.Header.Set("X-Cellglen-Application-Env", "broker-v1")
		req.SetBasicAuth("root", "")
		h.ServeHTTP(httptest.NewRecorder(), req)
		headers := map[string]string{"Content-Type": "application/json", "Authorization": "Basic cm9vdDo="}
		defer doReq(t, h, http.MethodPost, "/process.Process/CloseStdin", testTokenA, strings.NewReader(`{"process":{"tag":"`+tag+`"}}`), headers)

		r := doReq(t, h, http.MethodPost, "/process.Process/List", testTokenA, strings.NewReader("{}"), headers)
		var list ListResponse
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &list) != nil || len(list.Processes) != 1 ||
			list.Processes[0].Config == nil || !maps.Equal(list.Processes[0].Config.Envs, explicit) {
			t.Fatalf("managed process inventory should contain only explicit envs: %d %s", r.Code, r.Body)
		}
	})

	r := doReq(t, h, http.MethodPost, "/broker/ca", testTokenA, strings.NewReader(`{"caPem":""}`), map[string]string{"Authorization": "Basic cm9vdDo="})
	if r.Code != http.StatusNoContent {
		t.Fatalf("remove broker CA: %d %s", r.Code, r.Body)
	}
	t.Run("no_broker", func(t *testing.T) { start(t, "platform-readiness", true, explicit) })
}

func TestProcessProtoCodecStdinConnectSignalAndTimeout(t *testing.T) {
	_, h, curUser := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, curUser, dir, nil)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	// Start a tagged process using protobuf wire framing (application/connect+proto)!
	tag := "proto-tag-1"
	stdinTrue := true
	startReq := &StartRequest{
		Process: &ProcessConfig{
			Cmd:  "/bin/sh",
			Args: []string{"-c", `trap 'printf "TRAPPED\n"; exit 42' TERM; printf "READY\n"; while IFS= read -r line; do printf "ECHO:%s\n" "$line"; done; printf "EOF\n"`},
			Cwd:  &dir,
		},
		Tag:   &tag,
		Stdin: &stdinTrue,
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/Start", bytes.NewReader(connectFrame(startReq.marshalProto())))
	req.Header.Set("Content-Type", "application/connect+proto")
	req.Header.Set("X-Access-Token", testTokenA)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/connect+proto" {
		t.Fatalf("proto Start status=%d ct=%s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	// Read first proto frame -> StartEvent with PID.
	flags, firstPayload, err := readConnectFrame(resp.Body, "")
	if err != nil || flags != 0 {
		t.Fatalf("read first proto frame: flags=%d err=%v", flags, err)
	}
	if len(firstPayload) == 0 {
		t.Fatal("empty proto StartResponse")
	}

	// List via proto unary codec to verify PID + tag.
	listReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/List", bytes.NewReader((&ListRequest{}).marshalProto()))
	listReq.Header.Set("Content-Type", "application/proto")
	listReq.Header.Set("X-Access-Token", testTokenA)
	listResp, err := ts.Client().Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	listRaw, _ := io.ReadAll(listResp.Body)
	_ = listResp.Body.Close()
	var listMsg ListResponse
	if err := listMsg.unmarshalProto(listRaw); err != nil {
		t.Fatal(err)
	}
	if len(listMsg.Processes) != 1 || listMsg.Processes[0].Tag == nil || *listMsg.Processes[0].Tag != tag {
		t.Fatalf("unexpected ListResponse: %+v", listMsg.Processes)
	}
	pid := listMsg.Processes[0].PID

	// Connect with a short Connect-Timeout-Ms -> must expire with deadline_exceeded WITHOUT killing process!
	connReqBody, _ := json.Marshal(map[string]any{"process": map[string]any{"tag": tag}})
	connReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/Connect", bytes.NewReader(connectFrame(connReqBody)))
	connReq.Header.Set("Content-Type", "application/connect+json")
	connReq.Header.Set("Connect-Timeout-Ms", "150")
	connReq.Header.Set("X-Access-Token", testTokenA)
	connResp, err := ts.Client().Do(connReq)
	if err != nil {
		t.Fatal(err)
	}
	_, connEnd := readAllConnectJSONFrames(t, connResp.Body)
	_ = connResp.Body.Close()
	if errObj, ok := connEnd["error"].(map[string]any); !ok || errObj["code"] != connectDeadlineExceeded {
		t.Fatalf("expected deadline_exceeded from short Connect, got %v", connEnd)
	}

	// SendInput via JSON unary + StreamInput via connect+json client stream.
	sendReqBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{"pid": pid},
		"input":   map[string]any{"stdin": []byte("hello-1\n")},
	})
	sr := doReq(t, h, http.MethodPost, "/process.Process/SendInput", testTokenA, bytes.NewReader(sendReqBody), map[string]string{"Content-Type": "application/json"})
	if sr.Code != http.StatusOK {
		t.Fatalf("SendInput status=%d body=%s", sr.Code, sr.Body.String())
	}

	// StreamInput client stream.
	f1, _ := json.Marshal(map[string]any{"start": map[string]any{"process": map[string]any{"tag": tag}}})
	f2, _ := json.Marshal(map[string]any{"data": map[string]any{"input": map[string]any{"stdin": []byte("hello-2\n")}}})
	streamBody := append(connectFrame(f1), connectFrame(f2)...)
	sir := doReq(t, h, http.MethodPost, "/process.Process/StreamInput", testTokenA, bytes.NewReader(streamBody), map[string]string{"Content-Type": "application/connect+json"})
	if sir.Code != http.StatusOK {
		t.Fatalf("StreamInput status=%d body=%s", sir.Code, sir.Body.String())
	}

	// SendSignal with unsupported signal 0 -> HTTP 501 unimplemented.
	badSig := doReq(t, h, http.MethodPost, "/process.Process/SendSignal", testTokenA, strings.NewReader(`{"process":{"tag":"`+tag+`"},"signal":0}`), map[string]string{"Content-Type": "application/json"})
	if badSig.Code != http.StatusNotImplemented || !strings.Contains(badSig.Body.String(), `"unimplemented"`) {
		t.Fatalf("invalid signal status=%d body=%s", badSig.Code, badSig.Body.String())
	}

	// CloseStdin -> causes shell loop to hit EOF and exit cleanly with 0!
	closeRec := doReq(t, h, http.MethodPost, "/process.Process/CloseStdin", testTokenA, strings.NewReader(`{"process":{"tag":"`+tag+`"}}`), map[string]string{"Content-Type": "application/json"})
	if closeRec.Code != http.StatusOK {
		t.Fatalf("CloseStdin status=%d body=%s", closeRec.Code, closeRec.Body.String())
	}

	// Drain remaining proto frames until EndStream.
	var sawEnd bool
	for {
		fl, pl, err := readConnectFrame(resp.Body, "")
		if err != nil {
			t.Fatalf("drain proto stream: %v", err)
		}
		if fl&connectFlagEndStream != 0 {
			sawEnd = true
			if string(pl) != "{}" {
				t.Fatalf("unexpected proto end stream payload: %s", string(pl))
			}
			break
		}
	}
	if !sawEnd {
		t.Fatal("missing EndStream frame")
	}

	// Exited process must be unlisted and missing PID kill returns 404 not_found.
	listRec2 := doReq(t, h, http.MethodPost, "/process.Process/List", testTokenA, strings.NewReader("{}"), map[string]string{"Content-Type": "application/json"})
	if !strings.Contains(listRec2.Body.String(), "{}") && strings.Contains(listRec2.Body.String(), tag) {
		t.Fatalf("exited process still listed: %s", listRec2.Body.String())
	}
	missSig := doReq(t, h, http.MethodPost, "/process.Process/SendSignal", testTokenA, strings.NewReader(`{"process":{"pid":4294967295},"signal":"SIGNAL_SIGKILL"}`), map[string]string{"Content-Type": "application/json"})
	if missSig.Code != http.StatusNotFound || !strings.Contains(missSig.Body.String(), `"not_found"`) {
		t.Fatalf("missing PID signal status=%d body=%s", missSig.Code, missSig.Body.String())
	}
}

func TestProcessPTYExitWithGrandchildHoldingSlave(t *testing.T) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("PTY unavailable: %v", err)
	}
	ptmx.Close()
	srv, _, curUser := newTestServer(t)
	u, err := srv.users.lookupUser(curUser)
	if err != nil {
		t.Fatal(err)
	}
	proc, sub, err := srv.procs.startProcess(startProcessOpts{
		user:        u,
		defaultDirs: t.TempDir(),
		req: &StartRequest{
			PTY: &PTY{},
			Process: &ProcessConfig{
				Cmd:  "/bin/sh",
				Args: []string{"-c", `trap '' HUP; sleep 30 & read line; echo hi`},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proc.unsubscribe(sub)
	defer unix.Kill(-int(proc.pid), unix.SIGKILL)
	if err := proc.resize(100, 40); err != nil {
		t.Fatal(err)
	}
	if err := proc.writeInput([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var output bytes.Buffer
	for {
		ev, ok, err := sub.Next(ctx)
		if err != nil || !ok {
			t.Fatalf("missing PTY EndEvent: %v", err)
		}
		if ev.Data != nil {
			output.Write(ev.Data.PTY)
		}
		if ev.End != nil {
			if !ev.End.Exited || ev.End.ExitCode != 0 || !strings.Contains(output.String(), "hi") {
				t.Fatalf("End=%+v, PTY output=%q", ev.End, output.String())
			}
			if err := unix.Kill(-int(proc.pid), 0); err != nil {
				t.Fatalf("grandchild did not outlive End: %v", err)
			}
			return
		}
	}
}

func TestProcessPTYResizeDisconnectReconnectAndKill(t *testing.T) {
	_, h, curUser := newTestServer(t)
	dir := t.TempDir()
	initTestServer(t, h, testTokenA, curUser, dir, nil)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	startBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{
			"cmd":  "/bin/sh",
			"args": []string{},
			"cwd":  dir,
			"envs": map[string]string{"PS1": ""},
		},
		"pty": map[string]any{"size": map[string]any{"cols": 91, "rows": 27}},
	})
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	req, _ := http.NewRequestWithContext(ctx1, http.MethodPost, ts.URL+"/process.Process/Start", bytes.NewReader(connectFrame(startBody)))
	req.Header.Set("Content-Type", "application/connect+json")
	req.Header.Set("X-Access-Token", testTokenA)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}

	// Read StartEvent to get PID.
	_, rawStart, err := readConnectFrame(resp.Body, "")
	if err != nil {
		t.Fatal(err)
	}
	var startEv parsedStreamEvent
	if err := json.Unmarshal(rawStart, &startEv); err != nil || startEv.Event.Start == nil || startEv.Event.Start.PID == 0 {
		t.Fatalf("invalid PTY start event: %s (%v)", string(rawStart), err)
	}
	pid := startEv.Event.Start.PID

	// Collect PTY output asynchronously.
	outCh := make(chan string, 64)
	go func() {
		defer close(outCh)
		for {
			fl, raw, err := readConnectFrame(resp.Body, "")
			if err != nil || fl&connectFlagEndStream != 0 {
				return
			}
			var ev parsedStreamEvent
			if json.Unmarshal(raw, &ev) == nil && ev.Event.Data != nil && len(ev.Event.Data.PTY) > 0 {
				outCh <- string(ev.Event.Data.PTY)
			}
		}
	}()

	waitForSubstr := func(ch <-chan string, want string) {
		t.Helper()
		var acc strings.Builder
		deadline := time.After(5 * time.Second)
		for {
			select {
			case chunk, ok := <-ch:
				if !ok {
					t.Fatalf("stream closed waiting for %q (got %q)", want, acc.String())
				}
				acc.WriteString(chunk)
				if strings.Contains(acc.String(), want) {
					return
				}
			case <-deadline:
				t.Fatalf("timeout waiting for %q (got %q)", want, acc.String())
			}
		}
	}

	sendPTY := func(s string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{
			"process": map[string]any{"pid": pid},
			"input":   map[string]any{"pty": []byte(s)},
		})
		r := doReq(t, h, http.MethodPost, "/process.Process/SendInput", testTokenA, bytes.NewReader(b), map[string]string{"Content-Type": "application/json"})
		if r.Code != http.StatusOK {
			t.Fatalf("PTY SendInput failed: %d %s", r.Code, r.Body.String())
		}
	}

	// Verify initial PTY size 27x91.
	sendPTY("stty -echo; printf 'SIZE1:%s\\n' \"$(stty size)\"\n")
	waitForSubstr(outCh, "SIZE1:27 91")

	// Resize PTY to 39x113 via Update RPC.
	resizeBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{"pid": pid},
		"pty":     map[string]any{"size": map[string]any{"cols": 113, "rows": 39}},
	})
	if r := doReq(t, h, http.MethodPost, "/process.Process/Update", testTokenA, bytes.NewReader(resizeBody), map[string]string{"Content-Type": "application/json"}); r.Code != http.StatusOK {
		t.Fatalf("PTY Update failed: %d %s", r.Code, r.Body.String())
	}
	sendPTY("printf 'SIZE2:%s\\n' \"$(stty size)\"\n")
	waitForSubstr(outCh, "SIZE2:39 113")

	// Disconnect first stream — PTY shell must survive!
	cancel1()
	_ = resp.Body.Close()

	// Reconnect via Connect RPC and verify live shell responds.
	connBody, _ := json.Marshal(map[string]any{"process": map[string]any{"pid": pid}})
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/Connect", bytes.NewReader(connectFrame(connBody)))
	req2.Header.Set("Content-Type", "application/connect+json")
	req2.Header.Set("X-Access-Token", testTokenA)
	resp2, err := ts.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	_, rawConnStart, err := readConnectFrame(resp2.Body, "")
	if err != nil {
		t.Fatal(err)
	}
	var connEv parsedStreamEvent
	if err := json.Unmarshal(rawConnStart, &connEv); err != nil || connEv.Event.Start == nil || connEv.Event.Start.PID != pid {
		t.Fatalf("unexpected PTY reconnect start: %s", string(rawConnStart))
	}
	outCh2 := make(chan string, 64)
	done2 := make(chan bool, 1)
	go func() {
		defer close(outCh2)
		for {
			fl, raw, err := readConnectFrame(resp2.Body, "")
			if err != nil || fl&connectFlagEndStream != 0 {
				return
			}
			var ev parsedStreamEvent
			if json.Unmarshal(raw, &ev) == nil {
				if ev.Event.Data != nil && len(ev.Event.Data.PTY) > 0 {
					outCh2 <- string(ev.Event.Data.PTY)
				}
				if ev.Event.End != nil {
					done2 <- ev.Event.End.ExitCode != 0
				}
			}
		}
	}()
	sendPTY("printf 'RECONNECTED_OK\\n'\n")
	waitForSubstr(outCh2, "RECONNECTED_OK")

	// Kill PTY with SIGKILL and confirm non-zero terminal event.
	killBody, _ := json.Marshal(map[string]any{"process": map[string]any{"pid": pid}, "signal": "SIGNAL_SIGKILL"})
	if r := doReq(t, h, http.MethodPost, "/process.Process/SendSignal", testTokenA, bytes.NewReader(killBody), map[string]string{"Content-Type": "application/json"}); r.Code != http.StatusOK {
		t.Fatalf("PTY SIGKILL status=%d body=%s", r.Code, r.Body.String())
	}
	select {
	case nonZero := <-done2:
		if !nonZero {
			t.Fatal("expected non-zero exit code on SIGKILL")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for PTY EndEvent after SIGKILL")
	}
}

func TestH2CConnectRPCRoundtrip(t *testing.T) {
	_, h, curUser := newTestServer(t)
	initTestServer(t, h, testTokenA, curUser, t.TempDir(), nil)

	ts := httptest.NewServer(h2c.NewHandler(h, &http2.Server{}))
	t.Cleanup(ts.Close)

	h2Client := &http.Client{
		Transport: &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		},
	}

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/List", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Access-Token", testTokenA)
	resp, err := h2Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
		t.Fatalf("h2c expected HTTP/2 200, got HTTP/%d %d", resp.ProtoMajor, resp.StatusCode)
	}
}
