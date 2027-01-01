package main

import (
	"bytes"
	"encoding/base64"
	wirebinary "encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEnvdEntrypoint(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	binary := filepath.Join(dir, "cellglen")
	build := exec.Command("go", "build", "-o", binary, ".")
	build.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build %v: %s", e, b)
	}
	var starts, closes atomic.Int64
	var input atomic.Value
	var upload atomic.Value
	input.Store("")
	upload.Store("")
	frame := func(w io.Writer, flag byte, v any) {
		b, _ := json.Marshal(v)
		var h [5]byte
		h[0] = flag
		wirebinary.BigEndian.PutUint32(h[1:], uint32(len(b)))
		_, _ = w.Write(h[:])
		_, _ = w.Write(b)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "" || len(r.TLS.PeerCertificates) != 0 || r.Header.Get("E2b-Sandbox-Id") != "sandbox-one" || r.Header.Get("E2b-Sandbox-Port") != "49983" {
			t.Error("data authority separation failed")
		}
		if r.Header.Get("X-Access-Token") != "capability-secret" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/process.Process/Start", "/process.Process/Connect":
			var h [5]byte
			if _, e := io.ReadFull(r.Body, h[:]); e != nil || h[0] != 0 || wirebinary.BigEndian.Uint32(h[1:]) > 1<<20 {
				t.Error("invalid Connect request")
				w.WriteHeader(400)
				return
			}
			b := make([]byte, wirebinary.BigEndian.Uint32(h[1:]))
			_, _ = io.ReadFull(r.Body, b)
			if r.URL.Path == "/process.Process/Start" {
				starts.Add(1)
			}
			if bytes.Contains(b, []byte("lost")) {
				hijack := w.(http.Hijacker)
				c, _, _ := hijack.Hijack()
				c.Close()
				return
			}
			if r.URL.Path == "/process.Process/Start" && bytes.Contains(b, []byte("failed-sandbox")) {
				http.Error(w, "sandbox was not found", http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/connect+json")
			frame(w, 0, map[string]any{"event": map[string]any{"start": map[string]any{"pid": 123}}})
			frame(w, 0, map[string]any{"event": map[string]any{"data": map[string]any{"stdout": base64.StdEncoding.EncodeToString([]byte{0, 255, 65})}}})
			frame(w, 0, map[string]any{"event": map[string]any{"data": map[string]any{"stderr": base64.StdEncoding.EncodeToString([]byte("guest-error"))}}})
			frame(w, 0, map[string]any{"event": map[string]any{"end": map[string]any{"exitCode": 6, "exited": true}}})
			frame(w, 2, map[string]any{})
		case "/process.Process/SendInput":
			var m struct {
				Input struct {
					Stdin []byte `json:"stdin"`
				} `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&m)
			input.Store(string(m.Input.Stdin))
			_, _ = io.WriteString(w, "{}")
		case "/process.Process/CloseStdin":
			closes.Add(1)
			_, _ = io.WriteString(w, "{}")
		case "/process.Process/SendSignal":
			_, _ = io.WriteString(w, "{}")
		case "/files":
			if r.URL.Query().Get("username") != "user" {
				t.Error("file username missing")
			}
			if r.Method == "POST" {
				b, _ := io.ReadAll(r.Body)
				upload.Store(string(b))
				_, _ = io.WriteString(w, "[]")
			} else {
				_, _ = w.Write([]byte{0, 255, 65})
			}
		default:
			_, _ = io.WriteString(w, `{"entry":{"path":"/tmp/probe"}}`)
		}
	}))
	defer server.Close()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	ca := write("ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.TLS.Certificates[0].Certificate[0]}))
	configBytes, _ := json.Marshal(map[string]any{"version": 1, "currentProfile": "p", "profiles": map[string]any{"p": map[string]any{"clusterId": "cluster", "managementOrigin": server.URL, "dataOrigin": server.URL, "caFile": ca, "managementKeyFile": filepath.Join(dir, "absent-api-key")}}})
	config := write("config", configBytes)
	handleBytes, _ := json.Marshal(map[string]any{"version": 1, "clusterId": "cluster", "managementOrigin": server.URL, "dataOrigin": server.URL, "sandboxID": "sandbox-one", "envdAccessToken": "capability-secret"})
	handle := write("handle", handleBytes)
	inputFile := write("input", []byte{0, 255, 65})
	run := func(want int, mode string, args ...string) []byte {
		t.Helper()
		c := exec.Command(binary, append([]string{"--config", config, "-o", mode}, args...)...)
		c.Env = append(os.Environ(), "XDG_STATE_HOME="+filepath.Join(dir, "state"))
		var stdout, stderr bytes.Buffer
		c.Stdout = &stdout
		c.Stderr = &stderr
		e := c.Run()
		got := 0
		if e != nil {
			if x, ok := e.(*exec.ExitError); ok {
				got = x.ExitCode()
			} else {
				t.Fatal(e)
			}
		}
		if got != want {
			t.Fatalf("%v got %d want %d: %s %s", args, got, want, stdout.String(), stderr.String())
		}
		if strings.Contains(stdout.String(), "capability-secret") || strings.Contains(stderr.String(), "capability-secret") {
			t.Fatal("capability escaped")
		}
		return stdout.Bytes()
	}
	b := run(10, "jsonl", "exec", "run", "sandbox-one", "--handle", handle, "--", "/bin/sh", "-c", "exit 6")
	if !bytes.Contains(b, []byte(`"remoteExitCode":6`)) || !bytes.Contains(b, []byte(`"encoding":"base64"`)) {
		t.Fatal("missing remote exit or bytes", string(b))
	}
	if starts.Load() != 1 {
		t.Fatal("start replayed")
	}
	run(10, "jsonl", "exec", "attach", "sandbox-one", "--handle", handle, "--pid", "123")
	if starts.Load() != 1 {
		t.Fatal("attach restarted process")
	}
	run(0, "json", "exec", "stdin", "sandbox-one", "--handle", handle, "--pid", "123", "--input", inputFile)
	if input.Load().(string) != string([]byte{0, 255, 65}) || closes.Load() != 1 {
		t.Fatal("stdin bytes/EOF lost")
	}
	run(0, "json", "file", "put", "sandbox-one", "/tmp/probe", "--handle", handle, "--input", inputFile)
	if upload.Load().(string) != string([]byte{0, 255, 65}) {
		t.Fatal("upload bytes changed")
	}
	output := filepath.Join(dir, "download")
	run(0, "json", "file", "get", "sandbox-one", "/tmp/probe", "--handle", handle, "--out", output)
	download, e := os.ReadFile(output)
	if e != nil || !bytes.Equal(download, []byte{0, 255, 65}) {
		t.Fatal("download bytes changed")
	}
	run(2, "json", "file", "get", "sandbox-one", "/tmp/probe", "--handle", handle, "--out", output)
	run(6, "jsonl", "exec", "run", "sandbox-one", "--handle", handle, "--", "lost")
	if starts.Load() != 2 {
		t.Fatal("lost start replayed")
	}
	run(2, "json", "exec", "run", "sandbox-one", "--handle", handle, "--", "/bin/true")
	if starts.Load() != 2 {
		t.Fatal("buffered JSON mode dispatched")
	}
	raw := run(10, "raw", "exec", "run", "sandbox-one", "--handle", handle, "--input", inputFile, "--", "/bin/cat")
	if !bytes.Equal(raw, []byte{0, 255, 65}) || closes.Load() != 2 {
		t.Fatal("raw bytes or streamed stdin EOF lost")
	}
	badHandle := write("bad-handle", bytes.ReplaceAll(handleBytes, []byte("capability-secret"), []byte("wrong-capability")))
	run(3, "json", "file", "info", "sandbox-one", "/tmp/probe", "--handle", badHandle)
	run(2, "json", "file", "info", "sandbox-other", "/tmp/probe", "--handle", handle)

	badGateway := run(6, "jsonl", "exec", "run", "sandbox-one", "--handle", handle, "--", "failed-sandbox")
	var envelope map[string]any
	if err := json.Unmarshal(badGateway, &envelope); err != nil || envelope["status"] != "unknown" || envelope["httpStatus"] != float64(http.StatusBadGateway) {
		t.Fatalf("E2B process start 502 should still be an unknown outcome: %s", badGateway)
	}
}
