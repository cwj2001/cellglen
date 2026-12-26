package cli_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/cwj2001/cellglen/internal/cli"
)

type fixture struct {
	t                   *testing.T
	dir, config, handle string
}

func newFixture(t *testing.T, handler http.HandlerFunc) *fixture {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	f := &fixture{t: t, dir: dir}
	ca := f.write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.TLS.Certificates[0].Certificate[0]}))
	key := f.write("management", []byte("management-key"))
	profile, _ := json.Marshal(map[string]any{"version": 1, "currentProfile": "test", "profiles": map[string]any{"test": map[string]any{"clusterId": "cluster", "managementOrigin": server.URL, "dataOrigin": server.URL, "caFile": ca, "managementKeyFile": key}}})
	f.config = f.write("config.json", profile)
	h, _ := json.Marshal(map[string]any{"version": 1, "clusterId": "cluster", "managementOrigin": server.URL, "dataOrigin": server.URL, "sandboxID": "sandbox-one", "envdAccessToken": "capability"})
	f.handle = f.write("handle.json", h)
	return f
}
func (f *fixture) write(name string, b []byte) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if e := os.WriteFile(path, b, 0600); e != nil {
		f.t.Fatal(e)
	}
	return path
}
func (f *fixture) run(mode string, args ...string) (int, map[string]any) {
	f.t.Helper()
	var out, diag bytes.Buffer
	argv := append([]string{"--config", f.config, "-o", mode}, args...)
	exit := cli.Run(context.Background(), argv, bytes.NewReader(nil), &out, &diag)
	dec := json.NewDecoder(&out)
	var last map[string]any
	for {
		var m map[string]any
		e := dec.Decode(&m)
		if e == io.EOF {
			break
		}
		if e != nil {
			f.t.Fatalf("invalid output: %v (%s)", e, out.String())
		}
		last = m
	}
	if result, ok := last["result"].(map[string]any); ok {
		last = result
	}
	return exit, last
}
func frame(w io.Writer, flag byte, v any) {
	b, _ := json.Marshal(v)
	var h [5]byte
	h[0] = flag
	binary.BigEndian.PutUint32(h[1:], uint32(len(b)))
	_, _ = w.Write(h[:])
	_, _ = w.Write(b)
}
func processEvents(w http.ResponseWriter, exited bool, code int, status string) {
	w.Header().Set("Content-Type", "application/connect+json")
	frame(w, 0, map[string]any{"event": map[string]any{"start": map[string]any{"pid": 42}}})
	frame(w, 0, map[string]any{"event": map[string]any{"end": map[string]any{"exitCode": code, "exited": exited, "status": status}}})
}
func TestSignalTerminationIsFinal(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		processEvents(w, false, -1, "signal: terminated")
		frame(w, 2, map[string]any{})
	})
	exit, result := f.run("jsonl", "exec", "run", "sandbox-one", "--handle", f.handle, "--", "sleep", "60")
	if exit != 10 || result["status"] != "failed" || result["remoteExitCode"] != float64(-1) || result["remoteExited"] != false || result["remoteExitStatus"] != "signal: terminated" {
		t.Fatalf("signal termination lost: exit=%d result=%v", exit, result)
	}
}
func TestStreamFailureAfterGuestExit(t *testing.T) {
	for _, tail := range []string{"eof", "truncated", "error"} {
		t.Run(tail, func(t *testing.T) {
			f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
				processEvents(w, true, 0, "exit status 0")
				switch tail {
				case "truncated":
					_, _ = w.Write([]byte{2, 0, 0, 0, 20, '{'})
				case "error":
					frame(w, 2, map[string]any{"error": map[string]any{"code": "unavailable"}})
				}
			})
			exit, result := f.run("jsonl", "exec", "run", "sandbox-one", "--handle", f.handle, "--", "true")
			if exit != 8 || result["status"] != "failed" || result["remoteExitCode"] != float64(0) || result["streamError"] == nil {
				t.Fatalf("stream failure hidden: exit=%d result=%v", exit, result)
			}
		})
	}
}
func TestHandlePersistenceFailureKeepsCreateSuccess(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"sandboxID":"sandbox-one","envdAccessToken":"capability"}`)
	})
	dir := filepath.Join(f.dir, "state", "cellglen", "handles")
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	exit, result := f.run("json", "sandbox", "create", "--template", "base")
	if exit != 1 || result["status"] != "succeeded" || result["error"].(map[string]any)["code"] != "handle_persistence_failed" {
		t.Fatalf("persistence failure changed authoritative outcome: exit=%d result=%v", exit, result)
	}
}
func TestDescriptorRefusalRetainsOriginalIdentities(t *testing.T) {
	message := `runtime_version_unavailable: SDK descriptor unavailable; this does not prove execution failed or never started; sandboxID="sandbox-one" owner.nodeID="node-a" owner.incarnation="inc-a" owner.generation=1 operationID="sandbox-one" operationKey="create:sandbox-one"`
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 409, "message": message})
	})
	exit, result := f.run("json", "sandbox", "create", "--template", "base")
	encoded, _ := json.Marshal(result)
	if exit != 6 || !bytes.Contains(encoded, []byte(`"sandboxID":"sandbox-one"`)) || !bytes.Contains(encoded, []byte(`"incarnation":"inc-a"`)) || !bytes.Contains(encoded, []byte(`"operationKey":"create:sandbox-one"`)) {
		t.Fatalf("original identity lost: exit=%d result=%v", exit, result)
	}
	exit, inspected := f.run("json", "operation", "get", "--receipt", result["receipt"].(string))
	encoded, _ = json.Marshal(inspected)
	if exit != 0 || !bytes.Contains(encoded, []byte(`"operationKey":"create:sandbox-one"`)) || !bytes.Contains(encoded, []byte(`"incarnation":"inc-a"`)) {
		t.Fatalf("receipt inspection lost identity: exit=%d result=%v", exit, inspected)
	}
}
func TestUncleanPrivatePathsAreRefused(t *testing.T) {
	for _, component := range []string{"./", "/", "empty/../", "link/../"} {
		for _, operation := range []string{"input", "output", "config"} {
			t.Run(operation+component, func(t *testing.T) {
				f := newFixture(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "[]") })
				if e := os.MkdirAll(filepath.Join(f.dir, "other", "child"), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(filepath.Join(f.dir, "empty"), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(filepath.Join(f.dir, "other", "child"), filepath.Join(f.dir, "link")); e != nil {
					t.Fatal(e)
				}
				f.write("input", []byte("payload"))
				f.write("other/input", []byte("payload"))
				config, _ := os.ReadFile(f.config)
				f.write("other/config.json", config)
				path := f.dir + "/" + component
				var exit int
				switch operation {
				case "input":
					exit, _ = f.run("json", "exec", "stdin", "sandbox-one", "--handle", f.handle, "--pid", "42", "--input", path+"input")
				case "output":
					exit, _ = f.run("json", "file", "get", "sandbox-one", "/tmp/probe", "--handle", f.handle, "--out", path+"output")
				case "config":
					exit, _ = f.run("json", "--config", path+"config.json", "config", "check")
				}
				if exit != 2 {
					t.Fatalf("unclean %s path accepted: %q, exit=%d", operation, path, exit)
				}
			})
		}
	}
}
func TestStdinRefusalSeparatesUndeliveredFromPartial(t *testing.T) {
	for _, tc := range []struct {
		name               string
		size, status, want int
	}{{"first-send", 1, 401, 3}, {"first-close", 0, 403, 3}, {"conflict", 1, 409, 5}, {"partial", 32769, 401, 6}} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls++
				if tc.name == "partial" && calls == 1 {
					_, _ = io.WriteString(w, "{}")
					return
				}
				w.WriteHeader(tc.status)
			})
			input := f.write("stdin", bytes.Repeat([]byte("x"), tc.size))
			exit, result := f.run("json", "exec", "stdin", "sandbox-one", "--handle", f.handle, "--pid", "42", "--input", input)
			if exit != tc.want {
				t.Fatalf("wrong stdin refusal: exit=%d result=%v", exit, result)
			}
			if tc.name == "partial" {
				data, _ := result["data"].(map[string]any)
				if data["acknowledgedInputBytes"] != float64(32768) {
					t.Fatalf("partial delivery not distinguished: %v", result)
				}
			} else if result["httpStatus"] != float64(tc.status) || result["status"] != "failed" {
				t.Fatalf("definite refusal not retained: %v", result)
			}
		})
	}
}
func TestDataRefusalPersistsObservedOutcome(t *testing.T) {
	for _, status := range []int{401, 409} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			f := newFixture(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) })
			exit, result := f.run("json", "exec", "kill", "sandbox-one", "--handle", f.handle, "--pid", "42")
			want := 5
			if status == 401 {
				want = 3
			}
			if exit != want {
				t.Fatalf("refusal exit=%d result=%v", exit, result)
			}
			exit, observed := f.run("json", "operation", "get", "--receipt", result["receipt"].(string))
			encoded, _ := json.Marshal(observed)
			if exit != 0 || !bytes.Contains(encoded, []byte(`"status":"failed"`)) || !bytes.Contains(encoded, []byte(`"httpStatus":`+strconv.Itoa(status))) {
				t.Fatalf("definite refusal was not durable: %v", observed)
			}
		})
	}
}
func TestTypedRemoteSuspensionUnsupportedIsDefinite(t *testing.T) {
	for _, tc := range []struct {
		name, message string
		code          int
		create        bool
		want          int
	}{{"unsupported", "remote suspension is not supported", 501, false, 7}, {"generic", "service unavailable", 501, false, 6}, {"wrong-code", "remote suspension is not supported", 502, false, 6}, {"other-command", "remote suspension is not supported", 501, true, 6}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(501)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": tc.code, "message": tc.message})
			})
			args := []string{"sandbox", "suspend", "sandbox-one", "--level", "remote"}
			if tc.create {
				args = []string{"sandbox", "create", "--template", "base"}
			}
			exit, result := f.run("json", args...)
			if exit != tc.want {
				t.Fatalf("unsupported disposition lost: exit=%d result=%v", exit, result)
			}
			if tc.want == 7 && result["status"] != "failed" {
				t.Fatalf("definite refusal treated as unknown: %v", result)
			}
		})
	}
}
