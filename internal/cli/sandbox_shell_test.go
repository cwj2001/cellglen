package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/envd"
	"golang.org/x/sys/unix"
)

const testShellID = "shell-1"

func sandboxShellTestArgs(t *testing.T, sid string, handler http.HandlerFunc) []string {
	t.Helper()
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		user, _, ok := r.BasicAuth()
		if !ok || user != "ubuntu" || r.Header.Get("E2b-Sandbox-Id") != sid || r.Header.Get("E2b-Sandbox-Port") != "49983" ||
			r.Header.Get("X-Access-Token") != "test-shell-token" || r.Header.Get("X-API-KEY") != "" || r.Header.Get("Upgrade") != "" {
			t.Error("shell request used wrong data route or credentials")
			http.Error(w, "bad routing", http.StatusBadRequest)
			return
		}
		if !(r.Method == http.MethodPost && r.URL.Path == "/pty") && r.URL.Query().Get("shell_id") != testShellID {
			t.Error("shell request did not select the created PTY")
			http.Error(w, "missing shell", http.StatusBadRequest)
			return
		}
		handler(w, r)
	})
	p, err := loadProfile(h.config, "")
	if err != nil {
		t.Fatal(err)
	}
	path, err := saveHandle(p, map[string]any{"sandboxID": sid, "envdAccessToken": "test-shell-token"})
	if err != nil {
		t.Fatal(err)
	}
	return []string{"--config", h.config, "-o", "raw", "sandbox", "shell", sid, "--handle", path, "--user", "ubuntu"}
}

func checkShellSize(t *testing.T, r *http.Request, cols, rows uint32) {
	t.Helper()
	var size envd.PTYSize
	if err := json.NewDecoder(r.Body).Decode(&size); err != nil || size.Cols != cols || size.Rows != rows {
		t.Errorf("%s: size=%+v, want %dx%d; decode=%v", r.URL.Path, size, cols, rows, err)
	}
}

func createTestShell(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprintf(w, `{"shell_id":%q,"attached":false}`, testShellID)
}

func openCLITestTerminal(t *testing.T) (int, *os.File) {
	t.Helper()
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("test terminal unavailable: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(master) })
	if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	pts, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", pts), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	return master, slave
}

type shellTestWriter func([]byte) (int, error)

func (w shellTestWriter) Write(p []byte) (int, error) { return w(p) }

func awaitShellEvent[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-ctx.Done():
		t.Fatal("timed out waiting for shell event")
		var zero T
		return zero
	}
}

func TestSandboxShellChunkedIOResizeAndRestore(t *testing.T) {
	master, slave := openCLITestTerminal(t)
	fd := int(slave.Fd())
	initial, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Col: 92, Row: 28}); err != nil {
		t.Fatal(err)
	}
	input := make(chan []byte, 8)
	resized, end, deleted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	args := sandboxShellTestArgs(t, "sandbox-shell", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /pty":
			checkShellSize(t, r, 92, 28)
			createTestShell(w)
		case "GET /pty/attach":
			if r.URL.Query().Get("replay") != "true" {
				t.Error("attachment did not request replay")
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = io.WriteString(w, "ready\r\n")
			_ = http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
			case <-end:
				_, _ = io.WriteString(w, "done\r\n")
			}
		case "POST /pty/input":
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			input <- b
			w.WriteHeader(http.StatusNoContent)
		case "POST /pty/resize":
			checkShellSize(t, r, 120, 40)
			close(resized)
			w.WriteHeader(http.StatusNoContent)
		case "DELETE /pty":
			close(deleted)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected shell route: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var buf, diag bytes.Buffer
	observed := make(chan struct{})
	out := shellTestWriter(func(p []byte) (int, error) {
		n, err := buf.Write(p)
		if buf.Len() == len("ready\r\n") {
			close(observed)
		}
		return n, err
	})
	exited := make(chan int, 1)
	go func() { exited <- Run(ctx, args, slave, out, &diag) }()
	awaitShellEvent(t, ctx, observed) // The first chunk arrives while GET remains open.
	state, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || state.Lflag&(unix.ICANON|unix.ISIG|unix.ECHO) != 0 {
		t.Fatalf("local terminal was not raw: %+v, %v", state, err)
	}
	want := []byte{3, '\r', 0}
	if n, err := unix.Write(master, want); err != nil || n != len(want) {
		t.Fatalf("write test terminal: %d, %v", n, err)
	}
	var got []byte
	for len(got) < len(want) {
		got = append(got, awaitShellEvent(t, ctx, input)...)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("PTY input = %q, want exact raw bytes %q", got, want)
	}
	if err := unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Col: 120, Row: 40}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Kill(os.Getpid(), unix.SIGWINCH); err != nil {
		t.Fatal(err)
	}
	awaitShellEvent(t, ctx, resized)
	close(end)
	if code := awaitShellEvent(t, ctx, exited); code != 0 || buf.String() != "ready\r\ndone\r\n" {
		t.Fatalf("shell exit=%d, stdout=%q, stderr=%q", code, buf.String(), diag.String())
	}
	awaitShellEvent(t, ctx, deleted)
	state, err = unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || *state != *initial {
		t.Fatalf("terminal state not restored: %+v, want %+v (%v)", state, initial, err)
	}
}

func TestSandboxShellCancelStillDeletesWithIdleStdin(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close() // Keep stdin open and idle until after Run returns.
	started, disconnected, deleted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	args := sandboxShellTestArgs(t, "sandbox-cancel", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /pty":
			checkShellSize(t, r, 80, 24)
			createTestShell(w)
		case "GET /pty/attach":
			_, _ = io.WriteString(w, "ready")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			close(disconnected)
		case "DELETE /pty":
			close(deleted)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected shell route: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	limit, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	ctx, cancel := context.WithCancel(limit)
	defer cancel()
	var firstChunk sync.Once
	out := shellTestWriter(func(p []byte) (int, error) {
		firstChunk.Do(func() { close(started) })
		return len(p), nil
	})
	var diag bytes.Buffer
	exited := make(chan int, 1)
	go func() { exited <- Run(ctx, args, reader, out, &diag) }()
	awaitShellEvent(t, limit, started)
	cancel()
	if code := awaitShellEvent(t, limit, exited); code != 130 || !strings.Contains(diag.String(), "shell_interrupted") {
		t.Fatalf("interrupted shell exit=%d, stderr=%q", code, diag.String())
	}
	awaitShellEvent(t, limit, disconnected)
	awaitShellEvent(t, limit, deleted)
}

func TestSandboxShellDetachKeepsGuestPTY(t *testing.T) {
	args := sandboxShellTestArgs(t, "sandbox-detach", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/pty" || r.URL.Query().Has("shell_id") {
			t.Errorf("detached shell should only be created, got %s %s", r.Method, r.URL)
			http.NotFound(w, r)
			return
		}
		createTestShell(w)
	})
	var out, diag bytes.Buffer
	if code := Run(t.Context(), append(args, "--detach"), nil, &out, &diag); code != 0 || out.String() != testShellID+"\n" {
		t.Fatalf("detach exit=%d, stdout=%q, stderr=%q", code, out.String(), diag.String())
	}
}
