// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestStartDeadlineAndSigtermTrapAndWatchTimeout(t *testing.T) {
	_, h, curUser := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, curUser, root, nil)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	// 1. Start with Connect-Timeout-Ms returns deadline_exceeded AND kills the process.
	startBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{
			"cmd":  "/bin/sh",
			"args": []string{"-c", "sleep 30"},
			"cwd":  root,
		},
		"stdin": false,
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/Start", bytes.NewReader(connectFrame(startBody)))
	req.Header.Set("Content-Type", "application/connect+json")
	req.Header.Set("Connect-Timeout-Ms", "150")
	req.Header.Set("X-Access-Token", testTokenA)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	events, endFrame := readAllConnectJSONFrames(t, resp.Body)
	_ = resp.Body.Close()
	if errObj, ok := endFrame["error"].(map[string]any); !ok || errObj["code"] != connectDeadlineExceeded {
		t.Fatalf("expected deadline_exceeded on Start timeout, got %v", endFrame)
	}
	if len(events) == 0 || events[0].Event.Start == nil || events[0].Event.Start.PID == 0 {
		t.Fatalf("missing StartEvent before timeout: %+v", events)
	}
	timedOutPID := events[0].Event.Start.PID

	// Verify the timed-out process is killed and unlisted shortly after.
	settled := false
	for i := 0; i < 40; i++ {
		if err := unix.Kill(int(timedOutPID), 0); err == unix.ESRCH {
			settled = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !settled {
		t.Fatalf("timed-out process %d was not killed", timedOutPID)
	}

	// 2. SIGTERM trapped process exits with chosen code 42 and error string set.
	tag := "trap-42"
	trapBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{
			"cmd":  "/bin/sh",
			"args": []string{"-c", `trap 'kill $child 2>/dev/null; exit 42' TERM; sleep 30 & child=$!; printf "ARMED\n"; wait $child`},
			"cwd":  root,
		},
		"tag":   tag,
		"stdin": false,
	})
	reqTrap, _ := http.NewRequest(http.MethodPost, ts.URL+"/process.Process/Start", bytes.NewReader(connectFrame(trapBody)))
	reqTrap.Header.Set("Content-Type", "application/connect+json")
	reqTrap.Header.Set("X-Access-Token", testTokenA)
	respTrap, err := ts.Client().Do(reqTrap)
	if err != nil {
		t.Fatal(err)
	}
	defer respTrap.Body.Close()

	// Wait for ARMED stdout before sending SIGTERM.
	for {
		fl, raw, err := readConnectFrame(respTrap.Body, "")
		if err != nil || fl&connectFlagEndStream != 0 {
			t.Fatalf("unexpected early end waiting for ARMED: fl=%d err=%v", fl, err)
		}
		var ev parsedStreamEvent
		if json.Unmarshal(raw, &ev) == nil && ev.Event.Data != nil && strings.Contains(string(ev.Event.Data.Stdout), "ARMED") {
			break
		}
	}
	sigRec := doReq(t, h, http.MethodPost, "/process.Process/SendSignal", testTokenA, strings.NewReader(`{"process":{"tag":"`+tag+`"},"signal":"SIGNAL_SIGTERM"}`), map[string]string{"Content-Type": "application/json"})
	if sigRec.Code != http.StatusOK {
		t.Fatalf("SendSignal SIGTERM status=%d body=%s", sigRec.Code, sigRec.Body.String())
	}
	trapEvents, trapEndFrame := readAllConnectJSONFrames(t, respTrap.Body)
	if trapEndFrame["error"] != nil {
		t.Fatalf("unexpected trap endFrame error: %v", trapEndFrame)
	}
	var got42 bool
	for _, ev := range trapEvents {
		if ev.Event.End != nil && ev.Event.End.ExitCode == 42 && ev.Event.End.Exited && ev.Event.End.Error != nil {
			got42 = true
		}
	}
	if !got42 {
		t.Fatalf("expected trapped exitCode=42 with exited=true and non-nil error, got %+v", trapEvents)
	}

	// 3. WatchDir with Connect-Timeout-Ms returns deadline_exceeded AND reclaims inotify FD.
	baselineFDs := countSelfInotifyFDs(t)
	watchDir := filepath.Join(root, "watch-timeout")
	_ = os.MkdirAll(watchDir, 0o755)
	watchBody, _ := json.Marshal(map[string]any{"path": watchDir})
	reqW, _ := http.NewRequest(http.MethodPost, ts.URL+"/filesystem.Filesystem/WatchDir", bytes.NewReader(connectFrame(watchBody)))
	reqW.Header.Set("Content-Type", "application/connect+json")
	reqW.Header.Set("Connect-Timeout-Ms", "150")
	reqW.Header.Set("X-Access-Token", testTokenA)
	respW, err := ts.Client().Do(reqW)
	if err != nil {
		t.Fatal(err)
	}
	var sawDeadline bool
	for {
		fl, raw, err := readConnectFrame(respW.Body, "")
		if err != nil {
			t.Fatalf("WatchDir timeout read error: %v", err)
		}
		if fl&connectFlagEndStream != 0 {
			if strings.Contains(string(raw), `"deadline_exceeded"`) {
				sawDeadline = true
			}
			break
		}
	}
	_ = respW.Body.Close()
	if !sawDeadline {
		t.Fatal("WatchDir did not emit deadline_exceeded EndStream frame")
	}
	reclaimed := false
	for i := 0; i < 40; i++ {
		if countSelfInotifyFDs(t) == baselineFDs {
			reclaimed = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !reclaimed {
		t.Fatalf("WatchDir timeout leaked inotify FD: baseline=%d current=%d", baselineFDs, countSelfInotifyFDs(t))
	}
}

func TestXattrMetadataPersistenceReplaceAndClear(t *testing.T) {
	_, h, curUser := newTestServer(t)
	root := t.TempDir()
	// Probe whether this filesystem supports user.* xattrs.
	probe := filepath.Join(root, "xattr-probe")
	if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(probe, "user.e2b.probe", []byte("1"), 0); err != nil {
		t.Skipf("filesystem does not support user.* xattrs: %v", err)
	}

	initTestServer(t, h, testTokenA, curUser, root, nil)
	target := filepath.Join(root, "meta.txt")

	statMeta := func() map[string]string {
		t.Helper()
		r := doReq(t, h, http.MethodPost, "/filesystem.Filesystem/Stat", testTokenA, strings.NewReader(`{"path":"`+target+`"}`), map[string]string{"Content-Type": "application/json"})
		if r.Code != http.StatusOK {
			t.Fatalf("Stat status=%d body=%s", r.Code, r.Body.String())
		}
		var out struct {
			Entry EntryInfo `json:"entry"`
		}
		if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Entry.Metadata
	}

	// Write with mixed-case keys -> stored lowercase.
	r1 := doReq(t, h, http.MethodPost, "/files?path="+url.QueryEscape(target), testTokenA, strings.NewReader("first"), map[string]string{
		"Content-Type":       "application/octet-stream",
		"X-Metadata-MiXeD":   "one",
		"X-Metadata-Removed": "old",
	})
	if r1.Code != http.StatusOK {
		t.Fatalf("upload 1 status=%d", r1.Code)
	}
	m1 := statMeta()
	if len(m1) != 2 || m1["mixed"] != "one" || m1["removed"] != "old" {
		t.Fatalf("unexpected initial metadata: %v", m1)
	}

	// Replace metadata -> absent keys removed.
	r2 := doReq(t, h, http.MethodPost, "/files?path="+url.QueryEscape(target), testTokenA, strings.NewReader("second"), map[string]string{
		"Content-Type":     "application/octet-stream",
		"X-Metadata-MiXeD": "two",
		"X-Metadata-Added": "new",
	})
	if r2.Code != http.StatusOK {
		t.Fatalf("upload 2 status=%d", r2.Code)
	}
	m2 := statMeta()
	if len(m2) != 2 || m2["mixed"] != "two" || m2["added"] != "new" {
		t.Fatalf("unexpected replaced metadata: %v", m2)
	}

	// Upload with no X-Metadata-* clears all user.e2b.* metadata.
	r3 := doReq(t, h, http.MethodPost, "/files?path="+url.QueryEscape(target), testTokenA, strings.NewReader("third"), map[string]string{
		"Content-Type": "application/octet-stream",
	})
	if r3.Code != http.StatusOK {
		t.Fatalf("upload 3 status=%d", r3.Code)
	}
	m3 := statMeta()
	if len(m3) != 0 {
		t.Fatalf("expected cleared metadata, got %v", m3)
	}
}

func TestOwnedProcessGroupCancellationReapsChildWithoutTouchingUnrelated(t *testing.T) {
	srv, _, curUser := newTestServer(t)
	u, err := srv.users.lookupUser(curUser)
	if err != nil {
		t.Fatal(err)
	}

	unrelated := exec.Command("/bin/sleep", "30")
	if err := unrelated.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = unrelated.Process.Signal(syscall.SIGKILL)
		_ = unrelated.Wait()
	})

	childPIDFile := filepath.Join(t.TempDir(), "child.pid")
	procCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cwd := "/"
	stdinOff := false
	proc, sub, err := srv.procs.startProcess(startProcessOpts{
		user:          u,
		defaultDirs:   "/",
		req:           &StartRequest{Process: &ProcessConfig{Cmd: "/bin/sh", Args: []string{"-c", "sleep 30 & echo $! > " + childPIDFile + "; wait"}, Cwd: &cwd}, Stdin: &stdinOff},
		procCtx:       procCtx,
		procCancel:    cancel,
		ownPgrpCancel: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proc.unsubscribe(sub)

	var childPID int
	for i := 0; i < 60; i++ {
		if raw, err := os.ReadFile(childPIDFile); err == nil && len(bytes.TrimSpace(raw)) > 0 {
			_, _ = bytes.NewReader(raw).Read(nil)
			s := strings.TrimSpace(string(raw))
			for _, c := range s {
				childPID = childPID*10 + int(c-'0')
			}
			if childPID > 1 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if childPID <= 1 {
		t.Fatal("child process did not write its PID")
	}

	cancel()
	<-proc.doneCh

	childDead := false
	for i := 0; i < 40; i++ {
		if err := unix.Kill(childPID, 0); err == unix.ESRCH {
			childDead = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !childDead {
		_ = unix.Kill(childPID, syscall.SIGKILL)
		t.Fatalf("owned process group cancellation left child %d alive", childPID)
	}
	if err := unix.Kill(unrelated.Process.Pid, 0); err != nil {
		t.Fatalf("unrelated sibling process was affected: %v", err)
	}
}

func TestSignedFileURLsOmittedAndExplicitUsername(t *testing.T) {
	_, h, curUser := newTestServer(t)
	root := t.TempDir()
	initTestServer(t, h, testTokenA, curUser, root, nil)

	sign := func(path, op, user, tok string) string {
		sum := sha256.Sum256([]byte(path + ":" + op + ":" + user + ":" + tok))
		return "v1_" + base64.RawStdEncoding.EncodeToString(sum[:])
	}

	// 1. Default E2B >= 0.4.0 omitted-username upload & download URLs.
	relPath := "signed-default.txt"
	absPath := filepath.Join(root, relPath)
	upDefaultQ := url.Values{
		"path":      {relPath},
		"signature": {sign(relPath, "write", "", testTokenA)},
	}
	if r := doReq(t, h, http.MethodPost, "/files?"+upDefaultQ.Encode(), "", strings.NewReader("default-signed-body"), map[string]string{
		"Content-Type": "application/octet-stream",
	}); r.Code != http.StatusOK {
		t.Fatalf("omitted-user signed upload failed: status=%d body=%s", r.Code, r.Body.String())
	}
	gotDisk, err := os.ReadFile(absPath)
	if err != nil || string(gotDisk) != "default-signed-body" {
		t.Fatalf("omitted-user signed upload file mismatch: err=%v data=%q", err, gotDisk)
	}

	dlDefaultQ := url.Values{
		"path":      {relPath},
		"signature": {sign(relPath, "read", "", testTokenA)},
	}
	if r := doReq(t, h, http.MethodGet, "/files?"+dlDefaultQ.Encode(), "", nil, nil); r.Code != http.StatusOK || r.Body.String() != "default-signed-body" {
		t.Fatalf("omitted-user signed download failed: status=%d body=%q", r.Code, r.Body.String())
	}

	// Adding username to an omitted-user signature must be rejected.
	tamperedAddUser := url.Values{
		"path":      {relPath},
		"username":  {curUser},
		"signature": {sign(relPath, "read", "", testTokenA)},
	}
	if r := doReq(t, h, http.MethodGet, "/files?"+tamperedAddUser.Encode(), "", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when username added to omitted-user signature, got %d", r.Code)
	}

	// 2. Explicit-username upload & download URLs.
	explicitPath := filepath.Join(root, "signed-explicit.txt")
	upExplicitQ := url.Values{
		"path":      {explicitPath},
		"username":  {curUser},
		"signature": {sign(explicitPath, "write", curUser, testTokenA)},
	}
	if r := doReq(t, h, http.MethodPost, "/files?"+upExplicitQ.Encode(), "", strings.NewReader("explicit-signed-body"), map[string]string{
		"Content-Type": "application/octet-stream",
	}); r.Code != http.StatusOK {
		t.Fatalf("explicit-user signed upload failed: status=%d body=%s", r.Code, r.Body.String())
	}

	dlExplicitQ := url.Values{
		"path":      {explicitPath},
		"username":  {curUser},
		"signature": {sign(explicitPath, "read", curUser, testTokenA)},
	}
	if r := doReq(t, h, http.MethodGet, "/files?"+dlExplicitQ.Encode(), "", nil, nil); r.Code != http.StatusOK || r.Body.String() != "explicit-signed-body" {
		t.Fatalf("explicit-user signed download failed: status=%d body=%q", r.Code, r.Body.String())
	}

	// Omitting username on an explicit-user signature must be rejected.
	tamperedStripUser := url.Values{
		"path":      {explicitPath},
		"signature": {sign(explicitPath, "read", curUser, testTokenA)},
	}
	if r := doReq(t, h, http.MethodGet, "/files?"+tamperedStripUser.Encode(), "", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when username stripped from explicit-user signature, got %d", r.Code)
	}
}

func newWorkloadCgroupFixture(t *testing.T, controllers, threads string, limits ...string) *cgroupManager {
	t.Helper()
	c := newCgroupManager(t.TempDir())
	requireOK(t, os.WriteFile(filepath.Join(c.root, "cgroup.controllers"), []byte(controllers), 0o644))
	if threads != "" {
		requireOK(t, os.WriteFile(filepath.Join(c.root, "cgroup.threads"), []byte(threads), 0o644))
	}
	for _, dir := range c.legacyDirs() {
		requireOK(t, os.Mkdir(dir, 0o755))
		for _, file := range limits {
			requireOK(t, os.WriteFile(filepath.Join(dir, file), nil, 0o644))
		}
	}
	return c
}

func TestWorkloadCgroupMissingCPUWeight(t *testing.T) {
	c := newWorkloadCgroupFixture(t, "pids cpu\n", "1\n", "pids.max")
	kernel := t.TempDir()
	requireOK(t, os.WriteFile(filepath.Join(kernel, "threads-max"), []byte("101\n"), 0o644))

	requireOK(t, c.configureWorkloadLimits(kernel))
	for kind, want := range map[string]string{"user": "24", "pty": "12"} {
		raw, err := os.ReadFile(filepath.Join(c.root, kind, "pids.max"))
		requireOK(t, err)
		if string(raw) != want {
			t.Errorf("%s/pids.max = %q, want %q", kind, raw, want)
		}
		if _, err := os.Stat(filepath.Join(c.root, kind, "cpu.weight")); !os.IsNotExist(err) {
			t.Errorf("%s/cpu.weight: expected missing control, got %v", kind, err)
		}
	}
}

func TestWorkloadCgroupLimits(t *testing.T) {
	const tasks = "1\n\n  \n42\n"
	for _, tc := range []struct {
		name, threadsMax, pidMax, threads string
		userMax, ptyMax                   string
	}{
		{"too small", "80", "4096", tasks, "", ""},
		{"below minimum", "97", "4096", tasks, "", ""},
		{"no recyclable PIDs", "4096", "300", tasks, "", ""},
		{"below PID reserve", "4096", "299", tasks, "", ""},
		{"zero pid_max", "4096", "0", tasks, "", ""},
		{"minimum split after wraparound", "4096", "398", tasks, "21", "11"},
		{"quarter reserve", "400", "4096", tasks, "198", "100"},
		{"capped reserve after wraparound", "8192", "4096", tasks, "2358", "1180"},
		{"fallback", "-1", "unknown", tasks, "2558", "1280"},
		{"no root tasks", "4096", "4096", "\n", "", ""},
		{"missing cgroup.threads", "4096", "4096", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newWorkloadCgroupFixture(t, "cpu memory pids\n", tc.threads, "pids.max", "cpu.weight")
			kernel := t.TempDir()
			requireOK(t, os.WriteFile(filepath.Join(kernel, "threads-max"), []byte(tc.threadsMax+"\n"), 0o644))
			requireOK(t, os.WriteFile(filepath.Join(kernel, "pid_max"), []byte(tc.pidMax+"\n"), 0o644))
			requireOK(t, c.configureWorkloadLimits(kernel))
			for file, want := range map[string]string{
				"user/pids.max": tc.userMax, "pty/pids.max": tc.ptyMax,
				"user/cpu.weight": "20", "pty/cpu.weight": "20",
			} {
				raw, err := os.ReadFile(filepath.Join(c.root, file))
				requireOK(t, err)
				if strings.TrimSpace(string(raw)) != want {
					t.Errorf("%s = %q, want %q", file, raw, want)
				}
			}
		})
	}
}

func TestWorkloadCgroupControllers(t *testing.T) {
	for _, tc := range []struct {
		name, controllers, want string
	}{
		{"no workload controllers", "cpuset cpuacct memory\n", ""},
		{"pids only", "cpuset\tpids\nmemory", "+pids"},
		{"cpu only", "io\ncpu\tmemory", "+cpu"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newWorkloadCgroupFixture(t, tc.controllers, "1\n", "pids.max", "cpu.weight")
			requireOK(t, c.configureWorkloadLimits(t.TempDir()))
			raw, err := os.ReadFile(filepath.Join(c.root, "cgroup.subtree_control"))
			if tc.want == "" {
				if !os.IsNotExist(err) {
					t.Fatalf("wrote to subtree_control without an available controller: %q, %v", raw, err)
				}
			} else if err != nil || string(raw) != tc.want {
				t.Fatalf("subtree_control = %q, %v; want %q", raw, err, tc.want)
			}
			for file, controller := range map[string]string{"pids.max": "+pids", "cpu.weight": "+cpu"} {
				raw, err := os.ReadFile(filepath.Join(c.root, "user", file))
				requireOK(t, err)
				if (len(raw) > 0) != (controller == tc.want) {
					t.Errorf("user/%s = %q with controllers %q", file, raw, tc.controllers)
				}
			}
		})
	}
}

const testWorkloadPIDsAckHeader = "X-Envd-Workload-Pids-Max"

func newWorkloadPIDsInitFixture(t *testing.T, cap, threadsMax int) (*Server, http.Handler) {
	t.Helper()
	c := newWorkloadCgroupFixture(t, "cpu pids\n", "1\n", "pids.max")
	for _, dir := range c.legacyDirs() {
		requireOK(t, os.WriteFile(filepath.Join(dir, "pids.max"), []byte("max\n"), 0o644))
	}
	proc := t.TempDir()
	kernel := filepath.Join(proc, "sys", "kernel")
	requireOK(t, os.MkdirAll(kernel, 0o755))
	requireOK(t, os.WriteFile(filepath.Join(kernel, "threads-max"), []byte(strconv.Itoa(threadsMax)+"\n"), 0o644))
	requireOK(t, os.WriteFile(filepath.Join(kernel, "pid_max"), []byte("4194304\n"), 0o644))
	srv, h, _ := newTestServer(t, func(cfg *Config) {
		cfg.CgroupRoot = c.root
		cfg.ProcRoot = proc
		cfg.WorkloadPidsMax = cap
	})
	// Fixture files model cgroup v2 controls without touching the host mount.
	srv.cgroups.protected.Store(true)
	return srv, h
}

func assertWorkloadPIDsLimits(t *testing.T, c *cgroupManager, userMax, ptyMax string) {
	t.Helper()
	for kind, want := range map[cgroupKind]string{cgroupUser: userMax, cgroupPTY: ptyMax} {
		raw, err := os.ReadFile(filepath.Join(c.root, string(kind), "pids.max"))
		requireOK(t, err)
		if got := strings.TrimSpace(string(raw)); got != want {
			t.Errorf("%s/pids.max = %q, want %q", kind, got, want)
		}
	}
}

func TestInitWorkloadPidsMax(t *testing.T) {
	for _, tc := range []struct {
		name, request, userMax, ptyMax string
		configured, threadsMax         int
		status                         int
	}{
		{"automatic", `{}`, "", "", 0, 4096, http.StatusNoContent},
		{"zero overrides flag", `{"workloadPidsMax":0}`, "", "", 300, 4096, http.StatusNoContent},
		{"flag used by default", `{}`, "64", "32", 96, 4096, http.StatusNoContent},
		{"positive overrides flag", `{"workloadPidsMax":75}`, "50", "25", 300, 4096, http.StatusNoContent},
		{"below minimum", `{"workloadPidsMax":31}`, "", "", 0, 4096, http.StatusBadRequest},
		{"minimum", `{"workloadPidsMax":32}`, "21", "11", 0, 4096, http.StatusNoContent},
		{"maximum", `{"workloadPidsMax":1048576}`, "699050", "349526", 0, 1049000, http.StatusNoContent},
		{"above maximum", `{"workloadPidsMax":1048577}`, "", "", 0, 1049000, http.StatusBadRequest},
		{"negative", `{"workloadPidsMax":-1}`, "", "", 0, 4096, http.StatusBadRequest},
		{"invalid config", `{}`, "", "", 31, 4096, http.StatusBadRequest},
		{"clamped by available budget", `{"workloadPidsMax":100}`, "21", "11", 0, 97, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, h := newWorkloadPIDsInitFixture(t, tc.configured, tc.threadsMax)
			if tc.userMax == "" {
				// Zero and invalid values do not require or alter protected limits.
				srv.cgroups.protected.Store(false)
			}
			w := doReq(t, h, http.MethodPost, "/init", "", strings.NewReader(tc.request), nil)
			wantAck := ""
			if tc.userMax != "" {
				wantAck = "applied-v1"
			}
			if w.Code != tc.status || w.Header().Get(testWorkloadPIDsAckHeader) != wantAck {
				t.Fatalf("init status=%d ack=%q body=%s; want %d and %q", w.Code, w.Header().Get(testWorkloadPIDsAckHeader), w.Body.String(), tc.status, wantAck)
			}
			if tc.userMax == "" {
				assertWorkloadPIDsLimits(t, srv.cgroups, "max", "max")
			} else {
				assertWorkloadPIDsLimits(t, srv.cgroups, tc.userMax, tc.ptyMax)
			}
		})
	}
}

func TestInitWorkloadPidsMaxOneShot(t *testing.T) {
	srv, h := newWorkloadPIDsInitFixture(t, 32, 4096)
	w := doReq(t, h, http.MethodPost, "/init", "", strings.NewReader(`{"accessToken":"`+testTokenA+`","workloadPidsMax":66}`), nil)
	if w.Code != http.StatusNoContent || w.Header().Get(testWorkloadPIDsAckHeader) != "applied-v1" {
		t.Fatalf("init status=%d ack=%q body=%s", w.Code, w.Header().Get(testWorkloadPIDsAckHeader), w.Body.String())
	}
	for _, tc := range []struct {
		token  string
		status int
	}{
		{"", http.StatusUnauthorized},
		{testTokenA, http.StatusConflict},
	} {
		w = doReq(t, h, http.MethodPost, "/init", tc.token, strings.NewReader(`{"workloadPidsMax":800}`), nil)
		if w.Code != tc.status || w.Header().Get(testWorkloadPIDsAckHeader) != "" {
			t.Fatalf("repeat init status=%d ack=%q; want %d, no ack", w.Code, w.Header().Get(testWorkloadPIDsAckHeader), tc.status)
		}
	}
	assertWorkloadPIDsLimits(t, srv.cgroups, "44", "22")
	w = doReq(t, h, http.MethodGet, "/health", "", nil, nil)
	if w.Header().Get(testWorkloadPIDsAckHeader) != "" {
		t.Fatalf("/health advertises an init-only acknowledgement: %v", w.Header())
	}
}

func TestInitWorkloadPidsMaxUnavailable(t *testing.T) {
	const request = `{"accessToken":"` + testTokenA + `","workloadPidsMax":66}`
	checkFailure := func(t *testing.T, h http.Handler) {
		t.Helper()
		w := doReq(t, h, http.MethodPost, "/init", "", strings.NewReader(request), nil)
		if w.Code != http.StatusInternalServerError || w.Header().Get(testWorkloadPIDsAckHeader) != "" {
			t.Fatalf("failed init status=%d ack=%q body=%s; want 500 and no ack", w.Code, w.Header().Get(testWorkloadPIDsAckHeader), w.Body.String())
		}
		w = doReq(t, h, http.MethodGet, "/health", "", nil, nil)
		if w.Header().Get("X-Envd-Init-Ready") != "init-ready-v1" {
			t.Fatalf("failed init consumed the one-shot initialization: %v", w.Header())
		}
	}
	for _, failure := range []string{"unprotected", "missing controllers", "no pids controller", "missing root tasks", "malformed root tasks", "budget below minimum"} {
		t.Run(failure, func(t *testing.T) {
			srv, h := newWorkloadPIDsInitFixture(t, 0, 4096)
			controllers := filepath.Join(srv.cgroups.root, "cgroup.controllers")
			kernelLimit := filepath.Join(srv.cgroups.kernelDir, "threads-max")
			switch failure {
			case "unprotected":
				srv.cgroups.protected.Store(false)
			case "missing controllers":
				requireOK(t, os.Remove(controllers))
			case "no pids controller":
				requireOK(t, os.WriteFile(controllers, []byte("cpu\n"), 0o644))
			case "missing root tasks":
				requireOK(t, os.Remove(filepath.Join(srv.cgroups.root, "cgroup.threads")))
			case "malformed root tasks":
				requireOK(t, os.WriteFile(filepath.Join(srv.cgroups.root, "cgroup.threads"), []byte("1\nunknown\n"), 0o644))
			case "budget below minimum":
				requireOK(t, os.WriteFile(kernelLimit, []byte("96\n"), 0o644))
			}
			checkFailure(t, h)
			assertWorkloadPIDsLimits(t, srv.cgroups, "max", "max")
			if failure == "budget below minimum" {
				requireOK(t, os.WriteFile(kernelLimit, []byte("97\n"), 0o644))
				w := doReq(t, h, http.MethodPost, "/init", "", strings.NewReader(request), nil)
				if w.Code != http.StatusNoContent || w.Header().Get(testWorkloadPIDsAckHeader) != "applied-v1" {
					t.Fatalf("retry status=%d ack=%q body=%s", w.Code, w.Header().Get(testWorkloadPIDsAckHeader), w.Body.String())
				}
				assertWorkloadPIDsLimits(t, srv.cgroups, "21", "11")
			}
		})
	}
}

func TestInitWorkloadPidsMaxKernelCeilings(t *testing.T) {
	for _, tc := range []struct {
		name, threadsMax, pidMax string
		autoUser, autoPTY        string
	}{
		{"both missing", "", "", "2559", "1280"},
		{"threads-max missing", "", "4096", "2359", "1180"},
		{"pid_max missing", "4096", "", "2559", "1280"},
		{"both malformed", "invalid", "4096 8192", "2559", "1280"},
		{"threads-max malformed", "invalid", "4096", "2359", "1180"},
		{"pid_max malformed", "4096", "invalid", "2559", "1280"},
		{"threads-max invalid", "0", "4096", "2359", "1180"},
		{"pid_max invalid", "4096", "0", "max", "max"},
		{"pid_max below wraparound reserve", "4096", "299", "max", "max"},
		{"pid_max above kernel limit", "4096", "4194305", "2559", "1280"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, h := newWorkloadPIDsInitFixture(t, 66, 4096)
			c := srv.cgroups
			for name, value := range map[string]string{"threads-max": tc.threadsMax, "pid_max": tc.pidMax} {
				path := filepath.Join(c.kernelDir, name)
				if value == "" {
					requireOK(t, os.Remove(path))
				} else {
					requireOK(t, os.WriteFile(path, []byte(value+"\n"), 0o644))
				}
			}
			requireOK(t, c.configureWorkloadLimits(c.kernelDir))
			assertWorkloadPIDsLimits(t, c, tc.autoUser, tc.autoPTY)

			checkWorkloadPIDsInit(t, h, `{}`, http.StatusInternalServerError, "", "failed applying workload PID limit")
			assertWorkloadPIDsLimits(t, c, tc.autoUser, tc.autoPTY)
			checkWorkloadPIDsInit(t, h, `{"workloadPidsMax":0}`, http.StatusNoContent, "", "")
			assertWorkloadPIDsLimits(t, c, tc.autoUser, tc.autoPTY)
		})
	}
}

func TestInitWorkloadPidsMaxAccountsForReservedPIDs(t *testing.T) {
	srv, h := newWorkloadPIDsInitFixture(t, 66, 4096)
	pidMax := filepath.Join(srv.cgroups.kernelDir, "pid_max")
	requireOK(t, os.WriteFile(pidMax, []byte("396\n"), 0o644))
	checkWorkloadPIDsInit(t, h, `{}`, http.StatusInternalServerError, "", "failed applying workload PID limit")
	assertWorkloadPIDsLimits(t, srv.cgroups, "max", "max")

	requireOK(t, os.WriteFile(pidMax, []byte("397\n"), 0o644))
	checkWorkloadPIDsInit(t, h, `{}`, http.StatusNoContent, "applied-v1", "")
	assertWorkloadPIDsLimits(t, srv.cgroups, "21", "11")
}

func TestInitWorkloadPidsMaxParentCeiling(t *testing.T) {
	for _, tc := range []struct {
		name, ceiling, userMax, ptyMax string
		status                         int
	}{
		{"finite", "120", "36", "19", http.StatusNoContent},
		{"minimum budget", "97", "21", "11", http.StatusNoContent},
		{"unlimited", "max", "44", "22", http.StatusNoContent},
		{"below minimum", "96", "max", "max", http.StatusInternalServerError},
		{"malformed", "not a limit", "max", "max", http.StatusInternalServerError},
		{"negative", "-1", "max", "max", http.StatusInternalServerError},
		{"unreadable", "", "max", "max", http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, h := newWorkloadPIDsInitFixture(t, 66, 4096)
			parent := filepath.Join(srv.cgroups.root, "pids.max")
			if tc.ceiling == "" {
				requireOK(t, os.Mkdir(parent, 0o755))
			} else {
				requireOK(t, os.WriteFile(parent, []byte(tc.ceiling+"\n"), 0o644))
			}
			ack, failure := "", "failed applying workload PID limit"
			if tc.status == http.StatusNoContent {
				ack, failure = "applied-v1", ""
			}
			checkWorkloadPIDsInit(t, h, `{}`, tc.status, ack, failure)
			assertWorkloadPIDsLimits(t, srv.cgroups, tc.userMax, tc.ptyMax)
		})
	}
}

func checkWorkloadPIDsInit(t *testing.T, h http.Handler, body string, status int, ack, failure string) {
	t.Helper()
	w := doReq(t, h, http.MethodPost, "/init", "", strings.NewReader(body), nil)
	if w.Code != status || w.Header().Get(testWorkloadPIDsAckHeader) != ack || !strings.Contains(w.Body.String(), failure) {
		t.Fatalf("init status=%d ack=%q body=%s; want %d, ack %q, body containing %q", w.Code, w.Header().Get(testWorkloadPIDsAckHeader), w.Body.String(), status, ack, failure)
	}
}

func TestInitWorkloadPidsMaxRollsBackPartialApplication(t *testing.T) {
	for _, group := range []struct{ name, value string }{{"user", "44"}, {"pty", "22"}} {
		for _, fault := range []string{"write error", "partial write", "readback error", "readback mismatch", "missing prior limit", "invalid prior limit"} {
			t.Run(group.name+"/"+fault, func(t *testing.T) {
				srv, h := newWorkloadPIDsInitFixture(t, 66, 4096)
				c := srv.cgroups
				target := filepath.Join(c.root, group.name, "pids.max")
				switch fault {
				case "missing prior limit":
					requireOK(t, os.Remove(target))
				case "invalid prior limit":
					requireOK(t, writeWorkloadControl(target, "garbage"))
				case "write error", "partial write":
					c.writePIDLimit = func(path, value string) error {
						if path == target && value == group.value {
							if group.name == "pty" {
								assertWorkloadPIDsLimits(t, c, "44", "max")
							}
							if fault == "partial write" {
								requireOK(t, writeWorkloadControl(path, "2"))
							}
							return errors.New("failed writing cap")
						}
						return writeWorkloadControl(path, value)
					}
				case "readback error", "readback mismatch":
					c.readPIDLimit = func(path string) ([]byte, error) {
						raw, err := os.ReadFile(path)
						if path != target || string(raw) != group.value || err != nil {
							return raw, err
						}
						assertWorkloadPIDsLimits(t, c, "44", "22")
						if fault == "readback error" {
							return nil, os.ErrNotExist
						}
						return []byte("999\n"), nil
					}
				}

				checkWorkloadPIDsInit(t, h, `{}`, http.StatusInternalServerError, "", "failed applying workload PID limit")
				if fault == "missing prior limit" || fault == "invalid prior limit" {
					raw, err := os.ReadFile(target)
					if fault == "missing prior limit" && !os.IsNotExist(err) || fault == "invalid prior limit" && string(raw) != "garbage" {
						t.Fatal("overwrote an unverifiable limit")
					}
					requireOK(t, os.WriteFile(target, []byte("max\n"), 0o644))
				}
				assertWorkloadPIDsLimits(t, c, "max", "max")
				checkWorkloadPIDsInit(t, h, `{"workloadPidsMax":0}`, http.StatusNoContent, "", "")
				assertWorkloadPIDsLimits(t, c, "max", "max")
			})
		}
	}
}

func TestInitWorkloadPidsMaxRequiresWritableControlsEvenAtTarget(t *testing.T) {
	srv, h := newWorkloadPIDsInitFixture(t, 66, 4096)
	c := srv.cgroups
	requireOK(t, writeWorkloadControl(filepath.Join(c.root, "pty", "pids.max"), "22"))
	c.writePIDLimit = func(path, value string) error {
		if filepath.Base(filepath.Dir(path)) == "pty" {
			return os.ErrPermission
		}
		return writeWorkloadControl(path, value)
	}
	checkWorkloadPIDsInit(t, h, `{}`, http.StatusInternalServerError, "", "failed applying workload PID limit")
	assertWorkloadPIDsLimits(t, c, "max", "22")
}

func TestInitWorkloadPidsMaxRollsBackLaterFailures(t *testing.T) {
	for _, fault := range []string{"entropy", "network", "broker CA"} {
		t.Run(fault, func(t *testing.T) {
			for _, retry := range []string{"zero", "positive"} {
				t.Run(retry, func(t *testing.T) {
					srv, h := newWorkloadPIDsInitFixture(t, 66, 4096)
					c := srv.cgroups
					requireOK(t, c.configureWorkloadLimits(c.kernelDir))
					req := make(map[string]any)
					var failure string
					switch fault {
					case "entropy":
						srv.injectEntropy = func([]byte) error {
							assertWorkloadPIDsLimits(t, c, "44", "22")
							return errors.New("entropy unavailable")
						}
						req["entropySeedBase64"] = "AQID"
						failure = "failed injecting guest entropy"
					case "network":
						srv.networkRootDir = t.TempDir() // No etc or run directory.
						req["guestNetwork"] = json.RawMessage(networkKeep)
						failure = "failed applying guest network"
					case "broker CA":
						srv.brokerCADir = filepath.Join(t.TempDir(), "not-a-directory")
						requireOK(t, os.WriteFile(srv.brokerCADir, nil, 0o644))
						req["brokerCA"], _ = generateTestCAPEM(t, "PID rollback fixture")
						failure = "failed installing broker CA"
					}
					body, err := json.Marshal(req)
					requireOK(t, err)
					checkWorkloadPIDsInit(t, h, string(body), http.StatusInternalServerError, "", failure)
					assertWorkloadPIDsLimits(t, c, "2559", "1280")
					if retry == "zero" {
						checkWorkloadPIDsInit(t, h, `{"workloadPidsMax":0}`, http.StatusNoContent, "", "")
						assertWorkloadPIDsLimits(t, c, "2559", "1280")
					} else {
						checkWorkloadPIDsInit(t, h, `{"workloadPidsMax":90}`, http.StatusNoContent, "applied-v1", "")
						assertWorkloadPIDsLimits(t, c, "60", "30")
					}
				})
			}
		})
	}
}

func TestInitWorkloadPidsMaxBlocksRetryUntilRollbackVerified(t *testing.T) {
	for _, fault := range []string{"write", "readback"} {
		t.Run(fault, func(t *testing.T) {
			srv, h := newWorkloadPIDsInitFixture(t, 66, 4096)
			c := srv.cgroups
			pty := filepath.Join(c.root, "pty", "pids.max")
			srv.injectEntropy = func([]byte) error {
				return errors.New("entropy unavailable")
			}
			broken, restoring := true, false
			c.writePIDLimit = func(path, value string) error {
				if path == pty && value == "max" {
					restoring = true
					if broken && fault == "write" {
						return errors.New("cannot restore pty cap")
					}
				}
				return writeWorkloadControl(path, value)
			}
			c.readPIDLimit = func(path string) ([]byte, error) {
				raw, err := os.ReadFile(path)
				if broken && restoring && fault == "readback" && path == pty && string(raw) == "max" {
					return nil, errors.New("cannot verify restored pty cap")
				}
				return raw, err
			}

			checkWorkloadPIDsInit(t, h, `{"entropySeedBase64":"AQID"}`, http.StatusInternalServerError, "", "failed restoring workload PID limits")
			ptyMax := "22"
			if fault == "readback" {
				ptyMax = "max"
			}
			assertWorkloadPIDsLimits(t, c, "max", ptyMax)
			for _, body := range []string{`{"workloadPidsMax":0}`, `{"workloadPidsMax":90}`} {
				checkWorkloadPIDsInit(t, h, body, http.StatusInternalServerError, "", "failed restoring workload PID limits")
				assertWorkloadPIDsLimits(t, c, "max", ptyMax)
			}

			broken = false
			checkWorkloadPIDsInit(t, h, `{"workloadPidsMax":0}`, http.StatusNoContent, "", "")
			assertWorkloadPIDsLimits(t, c, "max", "max")
		})
	}
}

func TestWorkloadCgroupProtectionRequiresCgroup2(t *testing.T) {
	c := newCgroupManager(t.TempDir())
	requireOK(t, (&Server{cgroups: c}).ConfigureWorkloadCgroupProtection())
	if c.protected.Load() {
		t.Fatal("ordinary directory activated protected placement")
	}
	if _, err := os.Stat(filepath.Join(c.root, "user")); !os.IsNotExist(err) {
		t.Fatalf("non-cgroup root modified: %v", err)
	}
}

func TestOpenCgroupFDFailsClosedOnlyWhenProtected(t *testing.T) {
	for _, failure := range []string{"unconfigured", "mkdir", "missing procs", "open"} {
		t.Run(failure, func(t *testing.T) {
			c := newCgroupManager(t.TempDir())
			dir := filepath.Join(c.root, "pty")
			switch failure {
			case "unconfigured":
				c.root = ""
			case "mkdir":
				requireOK(t, os.WriteFile(dir, nil, 0o600))
			case "open":
				if os.Geteuid() == 0 {
					t.Skip("root can open a search-only directory")
				}
				requireOK(t, os.Mkdir(dir, 0o755))
				requireOK(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), nil, 0o644))
				requireOK(t, os.Chmod(dir, 0o111))
				defer os.Chmod(dir, 0o755)
			}
			for _, protected := range []bool{false, true} {
				c.protected.Store(protected)
				fd, path, cleanup, err := c.openCgroupFD(cgroupPTY)
				cleanup()
				if fd != -1 || path != "" || (err != nil) != protected {
					t.Fatalf("protected=%t: fd=%d path=%q err=%v", protected, fd, path, err)
				}
			}
		})
	}
}

func TestDeletedProtectedCgroupsStayDeleted(t *testing.T) {
	c := newCgroupManager(t.TempDir())
	requireOK(t, c.ensureLegacyDirs())
	c.protected.Store(true)
	for _, kind := range []cgroupKind{cgroupUser, cgroupPTY} {
		dir := filepath.Join(c.root, string(kind))
		requireOK(t, os.Remove(dir))
		fd, path, cleanup, err := c.openCgroupFD(kind)
		cleanup()
		if fd != -1 || path != "" || !os.IsNotExist(err) {
			t.Fatalf("open deleted %s: fd=%d path=%q err=%v", kind, fd, path, err)
		}
	}
	// Legacy freeze must not restore unrestricted directories for the next start.
	_, err := c.Freeze(t.Context(), "legacy", 0, 0)
	requireOK(t, err)
	for _, dir := range c.legacyDirs() {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("protected directory %s was recreated: %v", dir, err)
		}
	}
}

func TestCgroupStartFallbackPolicy(t *testing.T) {
	c := newCgroupManager(t.TempDir())
	for _, protected := range []bool{false, true} {
		c.protected.Store(protected)
		for errno, unsupported := range map[syscall.Errno]bool{
			unix.ENOSYS: true, unix.EINVAL: true, unix.EPERM: true, unix.EACCES: true,
			unix.EOPNOTSUPP: true, unix.ENOENT: true, unix.EBADF: true,
			unix.EAGAIN: false, unix.ENOMEM: false, unix.ENOSPC: false, unix.EBUSY: false, unix.EIO: false,
		} {
			err := &os.PathError{Op: "fork/exec", Path: "/bin/true", Err: errno}
			if got := c.allowCgroupFallback(err); got != (!protected && unsupported) {
				t.Errorf("protected=%t: %v fallback=%t", protected, errno, got)
			}
		}
	}
}

func TestProtectedStartProcessNeverEscapesToRoot(t *testing.T) {
	root := t.TempDir()
	s, _, username := newTestServer(t, func(cfg *Config) { cfg.CgroupRoot = root })
	user, err := s.users.lookupUser(username)
	requireOK(t, err)
	requireOK(t, s.cgroups.ensureLegacyDirs())
	s.cgroups.protected.Store(true)
	req := &StartRequest{Process: &ProcessConfig{Cmd: "/bin/true"}}
	opts := startProcessOpts{user: user, defaultDirs: root, req: req, procCtx: t.Context()}
	if _, _, err := s.procs.startProcess(opts); err == nil {
		t.Fatal("workload launched without cgroup.procs")
	}
	// A real directory FD outside cgroupfs makes CLONE_INTO_CGROUP fail.
	procs := filepath.Join(root, "user", "cgroup.procs")
	requireOK(t, os.WriteFile(procs, nil, 0o644))
	if _, _, err := s.procs.startProcess(opts); err == nil {
		t.Fatal("protected workload retried without atomic placement")
	}
	if raw, err := os.ReadFile(procs); err != nil || len(raw) != 0 {
		t.Fatalf("unexpected post-start migration: %q, %v", raw, err)
	}

	req.Tag = new("_system")
	proc, sub, err := s.procs.startProcess(opts)
	requireOK(t, err)
	defer proc.unsubscribe(sub)
	<-proc.doneCh
	if proc.endEvent.ExitCode != 0 {
		t.Fatalf("system command failed: %+v", proc.endEvent)
	}
}

func TestStartProcessCgroupFDFallbackWithStdin(t *testing.T) {
	// Point CgroupRoot at a regular temp dir (not cgroupfs) so openCgroupFD
	// returns a real dir FD and Linux clone3(CLONE_INTO_CGROUP) fails,
	// exercising the fresh-*exec.Cmd fallback and post-start cgroup.procs write.
	cgRoot := t.TempDir()
	userCGDir := filepath.Join(cgRoot, "user")
	if err := os.MkdirAll(userCGDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pre-create cgroup.procs so openCgroupFD returns a real FD on a non-cgroupfs
	// directory, forcing Linux clone3(CLONE_INTO_CGROUP) to fail and trigger retry.
	if err := os.WriteFile(filepath.Join(userCGDir, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	srv, _, curUser := newTestServer(t, func(cfg *Config) {
		cfg.CgroupRoot = cgRoot
	})
	u, err := srv.users.lookupUser(curUser)
	if err != nil {
		t.Fatal(err)
	}

	cwd := t.TempDir()
	stdinOn := true
	procCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	proc, sub, err := srv.procs.startProcess(startProcessOpts{
		user:        u,
		defaultDirs: cwd,
		req: &StartRequest{
			Process: &ProcessConfig{
				Cmd: "/bin/cat",
				Cwd: &cwd,
			},
			Stdin: &stdinOn,
		},
		procCtx:    procCtx,
		procCancel: cancel,
	})
	if err != nil {
		t.Fatalf("startProcess fallback failed: %v", err)
	}
	defer proc.unsubscribe(sub)

	if err := proc.writeInput([]byte("cgroup-fallback-ok\n")); err != nil {
		t.Fatalf("writeInput failed after fallback: %v", err)
	}
	if err := proc.closeStdin(); err != nil {
		t.Fatalf("closeStdin failed after fallback: %v", err)
	}

	readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer readCancel()

	var out bytes.Buffer
	var endEv *ProcessEndEvent
	for {
		ev, ok, err := sub.Next(readCtx)
		if err != nil {
			t.Fatalf("sub.Next error: %v", err)
		}
		if !ok {
			break
		}
		if ev.Data != nil {
			out.Write(ev.Data.Stdout)
		}
		if ev.End != nil {
			endEv = ev.End
			break
		}
	}
	if endEv == nil || !endEv.Exited || endEv.ExitCode != 0 {
		t.Fatalf("unexpected fallback EndEvent: %+v", endEv)
	}
	if out.String() != "cgroup-fallback-ok\n" {
		t.Fatalf("unexpected fallback stdout: %q", out.String())
	}

	procsRaw, err := os.ReadFile(filepath.Join(userCGDir, "cgroup.procs"))
	if err != nil {
		t.Fatalf("expected fallback cgroup.procs write: %v", err)
	}
	if strings.TrimSpace(string(procsRaw)) != strconv.FormatUint(uint64(proc.pid), 10) {
		t.Fatalf("cgroup.procs = %q, want %d", string(procsRaw), proc.pid)
	}
}

func TestPID1ZombieReaperSynchronizedWithSpawn(t *testing.T) {
	pm := newProcessManager(nil)
	fakeProc := t.TempDir()

	// Create two fake PID-1 zombies: 4242 (managed, being spawned) and 4243 (orphaned).
	for _, pid := range []int{4242, 4243} {
		dir := filepath.Join(fakeProc, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := strconv.Itoa(pid) + " (fast-child) Z " + strconv.Itoa(os.Getpid()) + " 1 1 0 -1 0\n"
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate an in-progress startProcess holding spawnMu.RLock() between
	// cmd.Start() and pm.byPID[pid] = proc.
	pm.spawnMu.RLock()

	var (
		mu     sync.Mutex
		reaped []int
		done   = make(chan struct{})
	)
	go func() {
		defer close(done)
		pm.reapOrphanedZombiesIn(fakeProc, func(pid int) {
			mu.Lock()
			reaped = append(reaped, pid)
			mu.Unlock()
		})
	}()

	// Reaper must remain blocked while spawnMu.RLock is held.
	select {
	case <-done:
		t.Fatal("reapOrphanedZombiesIn ran while spawnMu.RLock was held")
	case <-time.After(40 * time.Millisecond):
	}

	// Register 4242 as managed before releasing spawnMu.
	pm.mu.Lock()
	pm.byPID[4242] = &managedProcess{pid: 4242}
	pm.mu.Unlock()
	pm.spawnMu.RUnlock()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reapOrphanedZombiesIn did not finish after spawnMu.RUnlock")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reaped) != 1 || reaped[0] != 4243 {
		t.Fatalf("expected only untracked orphan 4243 reaped, got %v", reaped)
	}
	pm.remove(pm.byPID[4242])
	select {
	case <-pm.reapWake:
	default:
		t.Fatal("releasing a managed PID did not wake the reaper")
	}
}

func TestRecursiveWatchDirectoryRenameAndRecreate(t *testing.T) {
	root := t.TempDir()
	sub1 := filepath.Join(root, "sub1")
	sub2 := filepath.Join(root, "sub2")
	if err := os.MkdirAll(sub1, 0o755); err != nil {
		t.Fatal(err)
	}

	dw, err := newDirWatcher(root, true, false, false, nil)
	if err != nil {
		t.Fatalf("newDirWatcher failed: %v", err)
	}
	defer dw.Close()

	// Rename watched sub1 -> sub2 (preserves kernel inotify wd).
	if err := os.Rename(sub1, sub2); err != nil {
		t.Fatal(err)
	}

	waitForEvent := func(wantName string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case ev, ok := <-dw.events:
				if !ok {
					t.Fatalf("watcher closed while waiting for %q", wantName)
				}
				if ev.Name == wantName {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for watch event %q", wantName)
			}
		}
	}

	waitForEvent("sub2")

	// Recreate sub1 and write files inside both recreated sub1 and renamed sub2.
	if err := os.MkdirAll(sub1, 0o755); err != nil {
		t.Fatal(err)
	}
	waitForEvent("sub1")

	if err := os.WriteFile(filepath.Join(sub1, "recreated.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitForEvent("sub1/recreated.txt")

	if err := os.WriteFile(filepath.Join(sub2, "moved.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitForEvent("sub2/moved.txt")
}
