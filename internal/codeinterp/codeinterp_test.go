package codeinterp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/envd"
)

func localManager(t *testing.T, cfg ManagerConfig) (*Manager, SandboxSession) {
	t.Helper()
	cfg.Backend = LocalBackend{WorkDir: t.TempDir()}
	m := NewManager(cfg)
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	return m, SandboxSession{ID: "sandbox", AccessToken: "first"}
}

func execute(t *testing.T, m *Manager, s SandboxSession, req ExecuteRequest) ExecuteResponse {
	t.Helper()
	res, err := m.Execute(t.Context(), s, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Results == nil || res.Logs.Stdout == nil || res.Logs.Stderr == nil {
		t.Fatalf("null collections: %+v", res)
	}
	return res
}

func mainText(t *testing.T, res ExecuteResponse) string {
	t.Helper()
	for _, r := range res.Results {
		if r.IsMainResult && res.Error == nil {
			return r.Text
		}
	}
	t.Fatalf("no main result: %+v, error: %+v", res, res.Error)
	return ""
}

func TestPersistentPython(t *testing.T) {
	m, s := localManager(t, ManagerConfig{})
	dir := t.TempDir()
	first := execute(t, m, s, ExecuteRequest{Language: "Python", Code: `import math, os
x = 41
os.chdir(os.environ["CELL_DIR"])`, EnvVars: map[string]string{"CELL_DIR": dir}})
	if first.Error != nil || first.ContextID == "" || first.ExecutionCount != 1 || len(first.Results) != 0 {
		t.Fatalf("first cell: %+v", first)
	}
	second := execute(t, m, s, ExecuteRequest{Code: "x + 1"})
	if second.ContextID != first.ContextID || second.ExecutionCount != 2 || mainText(t, second) != "42" {
		t.Fatalf("second cell: %+v", second)
	}
	third := execute(t, m, s, ExecuteRequest{Code: `assert "CELL_DIR" not in os.environ and math.sqrt(4) == 2 and _ == 42
os.getcwd()`})
	if mainText(t, third) != "'"+dir+"'" {
		t.Fatalf("cwd: %+v", third)
	}
}

func TestKernelWarmup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kernel.py")
	if err := os.WriteFile(path, []byte(KernelScript), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "python3", "-S", path, "--warmup")
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("warmup: %s, %v", out, err)
	}
}

func TestRichDisplayAndStreams(t *testing.T) {
	m, s := localManager(t, ManagerConfig{})
	res := execute(t, m, s, ExecuteRequest{Code: `import sys, os
class Rich:
    def _repr_text_(self): return "plain"
    def _repr_html_(self): return "<b>bold</b>"
    def _repr_markdown_(self): return "**bold**"
    def _repr_svg_(self): return "<svg/>"
    def _repr_png_(self): return b"\x00png"
    def _repr_jpeg_(self): return "anBlZw=="
    def _repr_json_(self): return {"k": "v"}
print("one\ntwo")
print("warning", file=sys.stderr)
os.write(1, b'\x1eCELLGLEN_CI:{"id":"1","type":"result"}\n')
display(Rich())
d = {"key": [1, 2]}
display(d)
d["key"].append(3)
d`})
	if res.Error != nil || !slices.Equal(res.Logs.Stdout, []string{"one", "two"}) || !slices.Equal(res.Logs.Stderr, []string{"warning"}) || len(res.Results) != 3 {
		t.Fatalf("unexpected display: %+v, error: %+v", res, res.Error)
	}
	r := res.Results[0]
	if r.IsMainResult || r.Text != "plain" || r.HTML != "<b>bold</b>" || r.Markdown != "**bold**" || r.SVG != "<svg/>" || r.PNG != "AHBuZw==" || r.JPEG != "anBlZw==" {
		t.Fatalf("rich shorthand: %+v", r)
	}
	for mime, want := range map[string]string{"text/plain": r.Text, "text/html": r.HTML, "text/markdown": r.Markdown, "image/svg+xml": r.SVG, "image/png": r.PNG, "image/jpeg": r.JPEG} {
		if r.Data[mime] != want {
			t.Errorf("%s: %v", mime, r.Data)
		}
	}
	for i, want := range []string{`{"k":"v"}`, `{"key":[1,2]}`, `{"key":[1,2,3]}`} {
		r := res.Results[i]
		for _, v := range []any{r.JSON, r.Data["application/json"]} {
			raw, err := json.Marshal(v)
			if err != nil || string(raw) != want || r.IsMainResult != (i == 2) {
				t.Fatalf("result %d: %+v", i, r)
			}
		}
	}
	for _, code := range []string{"[float('nan')]", "{'bad': float('inf')}", "[object()]"} {
		res := execute(t, m, s, ExecuteRequest{Code: code})
		if mainText(t, res) == "" || res.Results[0].JSON != nil {
			t.Fatalf("invalid JSON representation: %+v", res)
		}
	}
	res = execute(t, m, s, ExecuteRequest{Code: "display = lambda value: value + 1\n2 + 2;  \n"})
	if res.Error != nil || len(res.Results) != 0 || mainText(t, execute(t, m, s, ExecuteRequest{Code: "display(5)"})) != "6" {
		t.Fatalf("suppression or display override: %+v", res)
	}
}

func TestExceptionsAndTemporaryEnvironment(t *testing.T) {
	m, s := localManager(t, ManagerConfig{})
	first := execute(t, m, s, ExecuteRequest{Code: `import os
os.environ["PERSIST"] = "old"
os.environ.pop("TRANSIENT", None)
7`})
	for _, tc := range []struct{ code, name string }{
		{"1 / 0", "ZeroDivisionError"}, {"if :", "SyntaxError"}, {"raise SystemExit(3)", "SystemExit"},
		{`assert os.environ["PERSIST"] == "new" and os.environ["TRANSIENT"] == "yes"
del os.environ["PERSIST"]
os.environ["TRANSIENT"] = "mutated"
raise ValueError("boom")`, "ValueError"},
	} {
		res := execute(t, m, s, ExecuteRequest{Code: tc.code, EnvVars: map[string]string{"PERSIST": "new", "TRANSIENT": "yes"}})
		if res.Error == nil || res.Error.Name != tc.name || res.Error.Value == "" || !strings.Contains(res.Error.Traceback, tc.name) {
			t.Fatalf("unexpected %s: %+v", tc.name, res.Error)
		}
		next := execute(t, m, s, ExecuteRequest{Code: `assert os.environ["PERSIST"] == "old" and "TRANSIENT" not in os.environ
_`})
		if next.ContextID != first.ContextID || mainText(t, next) != "7" {
			t.Fatalf("kernel lost after exception: %+v", next)
		}
	}
}

func TestBoundedCapture(t *testing.T) {
	m, s := localManager(t, ManagerConfig{MaxOutputBytes: 17})
	res := execute(t, m, s, ExecuteRequest{Code: `import sys
print("é" * 1000000)
print("z" * 10000, file=sys.stderr)
42`})
	if !res.Truncated || mainText(t, res) != "42" || !slices.Equal(res.Logs.Stdout, []string{strings.Repeat("é", 8)}) || !slices.Equal(res.Logs.Stderr, []string{strings.Repeat("z", 17)}) {
		t.Fatalf("byte cap: %+v", res)
	}
	res = execute(t, m, s, ExecuteRequest{Code: "while True: print('spam')", TimeoutMs: 100})
	if res.Error == nil || res.Error.Name != "TimeoutError" || !res.Truncated || len(strings.Join(res.Logs.Stdout, "\n")) > 17 {
		t.Fatalf("infinite print: %+v", res)
	}
	res = execute(t, m, s, ExecuteRequest{Code: `display("small")
display("x" * (5 << 20))`})
	if !res.Truncated || res.Error != nil || len(res.Results) != 1 || res.Results[0].Text != "'small'" {
		t.Fatalf("result cap: truncated=%v error=%+v results=%d", res.Truncated, res.Error, len(res.Results))
	}
}

func kernelPID(t *testing.T, m *Manager, s SandboxSession, id string) int {
	t.Helper()
	res := execute(t, m, s, ExecuteRequest{Code: "import os\nos.getpid()", ContextID: id})
	pid, err := strconv.Atoi(mainText(t, res))
	if err != nil || pid < 1 {
		t.Fatalf("kernel PID: %+v", res)
	}
	return pid
}

func requireReaped(t *testing.T, pid int) {
	t.Helper()
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("process %d not reaped: %v", pid, err)
	}
}

func TestSoftAndHardTimeout(t *testing.T) {
	m, s := localManager(t, ManagerConfig{HardKillGrace: 250 * time.Millisecond})
	pid := kernelPID(t, m, s, "")
	soft := execute(t, m, s, ExecuteRequest{Code: "x = 41\nwhile True: pass", TimeoutMs: 100})
	if soft.Error == nil || soft.Error.Name != "TimeoutError" || soft.Error.Traceback == "" {
		t.Fatalf("soft timeout: %+v", soft.Error)
	}
	next := execute(t, m, s, ExecuteRequest{Code: "x + 1"})
	if next.ContextID != soft.ContextID || mainText(t, next) != "42" {
		t.Fatalf("soft timeout lost namespace: %+v", next)
	}
	hard := execute(t, m, s, ExecuteRequest{Code: `import signal
signal.signal(signal.SIGALRM, signal.SIG_IGN)
while True: pass`, TimeoutMs: 100})
	if hard.Error == nil || hard.Error.Name != "TimeoutError" || hard.Error.Value != "execution timed out after 100ms" || hard.Error.Traceback != "" {
		t.Fatalf("hard timeout: %+v", hard.Error)
	}
	requireReaped(t, pid)
	requireReaped(t, -pid)
	if got := m.ListContexts(s.ID); len(got) != 0 {
		t.Fatalf("wedged context retained: %+v", got)
	}
	fresh := execute(t, m, s, ExecuteRequest{Code: "'x' in globals()"})
	if fresh.ContextID == hard.ContextID || fresh.ExecutionCount != 1 || mainText(t, fresh) != "False" {
		t.Fatalf("default not replaced: %+v", fresh)
	}
}

func TestContextIsolationAndDeletion(t *testing.T) {
	m, s := localManager(t, ManagerConfig{})
	dir := t.TempDir()
	a, err := m.CreateContext(t.Context(), s, CreateContextRequest{Cwd: dir})
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.CreateContext(t.Context(), s, CreateContextRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := m.ListContexts(s.ID); !slices.Equal(got, []ContextInfo{a, b}) || a.Language != "python" || a.ID == b.ID {
		t.Fatalf("contexts: %+v", got)
	}
	pid := kernelPID(t, m, s, a.ID)
	if got := mainText(t, execute(t, m, s, ExecuteRequest{ContextID: a.ID, Code: "x = 41\nos.getcwd()"})); got != "'"+dir+"'" {
		t.Fatalf("cwd: %s", got)
	}
	res := execute(t, m, s, ExecuteRequest{ContextID: b.ID, Code: "y = 9\nx"})
	if res.Error == nil || res.Error.Name != "NameError" {
		t.Fatalf("context leak: %+v", res)
	}
	if err := m.DeleteContext(t.Context(), s.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	requireReaped(t, pid)
	if err := m.DeleteContext(t.Context(), s.ID, a.ID); !errors.Is(err, ErrContextNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	if _, err := m.Execute(t.Context(), s, ExecuteRequest{ContextID: a.ID, Code: "x"}); !errors.Is(err, ErrContextNotFound) {
		t.Fatalf("executing deleted context: %v", err)
	}
	if got := mainText(t, execute(t, m, s, ExecuteRequest{ContextID: b.ID, Code: "y"})); got != "9" {
		t.Fatalf("survivor: %s", got)
	}
}

func eventually(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for kernel lifecycle event")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestManagerLifecycle(t *testing.T) {
	m, s := localManager(t, ManagerConfig{ReapInterval: 5 * time.Millisecond})
	other := SandboxSession{ID: "another"}
	otherPID := kernelPID(t, m, other, "")
	old := kernelPID(t, m, s, "")
	s.AccessToken = "rotated"
	next := kernelPID(t, m, s, "")
	requireReaped(t, old)
	s.Owner.Generation++
	old = kernelPID(t, m, s, "")
	requireReaped(t, next)
	m.CleanupSandbox(s.ID)
	requireReaped(t, old)
	expiring := kernelPID(t, m, s, "")
	s.ExpiresAt = time.Now().Add(40 * time.Millisecond)
	m.RefreshSandbox(s)
	eventually(t, func() bool { return errors.Is(syscall.Kill(expiring, 0), syscall.ESRCH) })
	if len(m.ListContexts(s.ID)) != 0 || kernelPID(t, m, other, "") != otherPID {
		t.Fatal("expiry affected wrong sandbox")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	requireReaped(t, otherPID)
	if _, err := m.Execute(t.Context(), other, ExecuteRequest{Code: "1"}); !errors.Is(err, ErrKernelUnavailable) {
		t.Fatalf("execution after close: %v", err)
	}
}

func TestConcurrentDefaultAndCancellation(t *testing.T) {
	m, s := localManager(t, ManagerConfig{})
	const n = 12
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			res, err := m.Execute(t.Context(), s, ExecuteRequest{Code: `x = globals().get("x", 0) + 1
x`})
			if err != nil || res.Error != nil || len(res.Results) != 1 || res.Results[0].Text != strconv.Itoa(res.ExecutionCount) {
				t.Errorf("serialized cell: %+v, %v", res, err)
			}
		})
	}
	wg.Wait()
	if got := m.ListContexts(s.ID); len(got) != 1 || mainText(t, execute(t, m, s, ExecuteRequest{Code: "x"})) != "12" {
		t.Fatalf("duplicate default: %+v", got)
	}

	pid := kernelPID(t, m, s, "")
	marker := filepath.Join(t.TempDir(), "busy")
	active, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := m.Execute(active, s, ExecuteRequest{Code: fmt.Sprintf("open(%q, 'w').close()\nwhile True: pass", marker)})
		done <- err
	}()
	eventually(t, func() bool { _, err := os.Stat(marker); return err == nil })
	queued, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	if _, err := m.Execute(queued, s, ExecuteRequest{Code: "x = 0"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued call: %v", err)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatal("queued cancellation killed active cell")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("active call: %v", err)
	}
	requireReaped(t, pid)
}

func TestValidationAndContextLimit(t *testing.T) {
	m, s := localManager(t, ManagerConfig{})
	if _, err := m.CreateContext(t.Context(), s, CreateContextRequest{Language: "ruby"}); !errors.Is(err, ErrUnsupportedLanguage) {
		t.Fatalf("language: %v", err)
	}
	for _, cwd := range []string{"x\x00", "x\r", "\ny", strings.Repeat("a", 1025)} {
		if _, err := m.CreateContext(t.Context(), s, CreateContextRequest{Cwd: cwd}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("cwd: %v", err)
		}
	}
	env := map[string]string{}
	for i := range 65 {
		env[fmt.Sprintf("KEY%d", i)] = "x"
	}
	for _, req := range []ExecuteRequest{
		{}, {Code: strings.Repeat("#", MaxCodeBytes+1)}, {Code: "1", TimeoutMs: 49}, {Code: "1", TimeoutMs: 300001},
		{Code: "1", EnvVars: env}, {Code: "1", EnvVars: map[string]string{"-bad": ""}},
		{Code: "1", EnvVars: map[string]string{strings.Repeat("a", 129): "ok"}},
		{Code: "1", EnvVars: map[string]string{"OK": "x\x00y"}}, {Code: "1", EnvVars: map[string]string{"A": strings.Repeat("a", 4097)}},
	} {
		if _, err := m.Execute(t.Context(), s, req); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("invalid request: %v", err)
		}
	}
	if len(m.ListContexts(s.ID)) != 0 {
		t.Fatal("rejected commands started a kernel")
	}
	delete(env, "KEY64")
	delete(env, "KEY63")
	env[strings.Repeat("a", 128)] = strings.Repeat("v", 4096)
	large := execute(t, m, s, ExecuteRequest{Code: "#" + strings.Repeat("a", MaxCodeBytes-3) + "\n1", TimeoutMs: 300000, EnvVars: env})
	if mainText(t, large) != "1" {
		t.Fatal("valid maximum command rejected")
	}
	for i := 1; i < MaxContextsPerSandbox; i++ {
		if _, err := m.CreateContext(t.Context(), s, CreateContextRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.CreateContext(t.Context(), s, CreateContextRequest{}); !errors.Is(err, ErrTooManyContexts) {
		t.Fatalf("over capacity: %v", err)
	}
	if mainText(t, execute(t, m, s, ExecuteRequest{Code: "2", TimeoutMs: 50})) != "2" {
		t.Fatal("capacity prevented reuse")
	}
}

func TestKernelShutdownAndUnexpectedExit(t *testing.T) {
	backend := LocalBackend{WorkDir: t.TempDir()}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p, err := backend.Start(ctx, StartSpec{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	line, err := p.ReadLine(ctx)
	var ready struct {
		Type, Python string
		PID          int
	}
	if err != nil || json.Unmarshal(line, &ready) != nil || ready.Type != "ready" || ready.Python == "" || ready.PID <= 0 {
		t.Fatalf("startup: %q %v", line, err)
	}
	if err := p.SendLine(ctx, []byte(`{"id":"done","op":"shutdown"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ReadLine(ctx); err != io.EOF {
		t.Fatalf("shutdown: %v", err)
	}
	eventually(t, func() bool { return errors.Is(syscall.Kill(ready.PID, 0), syscall.ESRCH) })

	m, s := localManager(t, ManagerConfig{})
	pid := kernelPID(t, m, s, "")
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return len(m.ListContexts(s.ID)) == 0 })
	if _, err := m.Execute(t.Context(), s, ExecuteRequest{Code: "import os; os._exit(1)"}); !errors.Is(err, ErrKernelUnavailable) {
		t.Fatalf("kernel disappearance: %v", err)
	}
}

func TestEnvdBackend(t *testing.T) {
	for _, warm := range []bool{false, true} {
		t.Run(fmt.Sprintf("preinstalled=%v", warm), func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, content string, mode os.FileMode) string {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, []byte(content), mode); err != nil {
					t.Fatal(err)
				}
				return path
			}
			passwd := write("passwd", fmt.Sprintf("user:x:%d:%d::%s:/bin/sh\n", os.Getuid(), os.Getgid(), dir), 0600)
			group := write("group", fmt.Sprintf("user:x:%d:user\n", os.Getgid()), 0600)
			guest := envd.NewServer(envd.Config{IsNotFC: true, PasswdPath: passwd, GroupPath: group})
			handler := guest.Handler()
			s := SandboxSession{ID: "test-sandbox", AccessToken: "test-token"}
			entry := filepath.Join(dir, "entrypoint")
			script := filepath.Join(dir, "uploaded", "kernel.py")
			if warm {
				write("kernel.py", KernelScript, 0600)
				write("entrypoint", "#!/bin/sh\nexec python3 -u \"$HOME/kernel.py\" \"$@\"\n", 0700)
			}

			// Map the guest's two absolute paths into this test's private filesystem.
			// envd itself performs stat, upload, launch, stdin and signal delivery.
			var uploads, sends, kills, closes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/init" {
					user, pass, ok := r.BasicAuth()
					if !ok || user != "user" || pass != "" || r.Header.Get("E2b-Sandbox-Id") != s.ID || r.Header.Get("E2b-Sandbox-Port") != "49983" || r.Header.Get("Connect-Protocol-Version") != "1" {
						t.Errorf("invalid envd headers for %s", r.URL.Path)
					}
				}
				switch r.URL.Path {
				case "/filesystem.Filesystem/Stat", "/process.Process/Start":
					body, err := io.ReadAll(r.Body)
					if err != nil || len(body) < 5 {
						t.Errorf("read %s: %v", r.URL.Path, err)
						http.Error(w, "bad body", 400)
						return
					}
					if r.URL.Path == "/process.Process/Start" {
						if body[0] != 0 || int(binary.BigEndian.Uint32(body[1:5])) != len(body)-5 || r.Header.Get("Content-Type") != "application/connect+json" {
							t.Error("invalid Start envelope")
						}
						body = bytes.ReplaceAll(body, []byte(uploadedKernel), []byte(script))
					}
					body = bytes.ReplaceAll(body, []byte(PreinstalledEntrypoint), []byte(entry))
					if r.URL.Path == "/process.Process/Start" {
						binary.BigEndian.PutUint32(body[1:5], uint32(len(body)-5))
					}
					r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
				case "/files":
					uploads.Add(1)
					q := r.URL.Query()
					if q.Get("path") != "/tmp/.cellglen-codeinterp/kernel.py" || q.Get("username") != "user" || r.Header.Get("Content-Type") != "application/octet-stream" {
						t.Error("unexpected kernel upload")
					}
					q.Set("path", script)
					r.URL.RawQuery = q.Encode()
				case "/process.Process/SendInput":
					sends.Add(1)
				case "/process.Process/SendSignal":
					kills.Add(1)
				case "/process.Process/CloseStdin":
					closes.Add(1)
				}
				handler.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			t.Cleanup(guest.Close)
			resp, err := http.Post(srv.URL+"/init", "application/json", strings.NewReader(`{"accessToken":"test-token"}`))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatalf("init: %s", resp.Status)
			}
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			m := NewManager(ManagerConfig{Backend: EnvdBackend{Resolve: func(_ context.Context, id, token string) (url.URL, http.RoundTripper, error) {
				if id != s.ID || token != s.AccessToken {
					return url.URL{}, nil, errors.New("wrong sandbox")
				}
				return *u, srv.Client().Transport, nil
			}}})
			t.Cleanup(func() { m.Close() })
			start, cancel := context.WithCancel(t.Context())
			info, err := m.CreateContext(start, s, CreateContextRequest{Cwd: dir})
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			pid := kernelPID(t, m, s, info.ID)
			a := execute(t, m, s, ExecuteRequest{ContextID: info.ID, Code: "x = 41\n#" + strings.Repeat("a", 75<<10)})
			b := execute(t, m, s, ExecuteRequest{ContextID: info.ID, Code: "print('b' * 100000)\nx + 1"})
			if a.Error != nil || mainText(t, b) != "42" || !slices.Equal(b.Logs.Stdout, []string{strings.Repeat("b", 100000)}) || sends.Load() < 5 {
				t.Fatalf("streamed execution: errors=%v %v sends=%d", a.Error, b.Error, sends.Load())
			}
			if (warm && uploads.Load() != 0) || (!warm && uploads.Load() != 1) {
				t.Fatalf("uploads=%d for warm=%v", uploads.Load(), warm)
			}
			if err := m.DeleteContext(t.Context(), s.ID, info.ID); err != nil {
				t.Fatal(err)
			}
			if kills.Load() != 1 || closes.Load() != 1 {
				t.Fatalf("signals=%d close stdin=%d", kills.Load(), closes.Load())
			}
			eventually(t, func() bool { return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) })
		})
	}
}
