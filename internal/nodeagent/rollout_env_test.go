package nodeagent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/envd"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestRestoredRolloutExecDefaultsThroughRelay(t *testing.T) {
	var calls atomic.Int32
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/exec" || r.Method != http.MethodPost {
			t.Errorf("unexpected guest route: %s %s", r.Method, r.URL.Path)
		}
		_, _ = io.Copy(w, r.Body)
	}))
	defer guest.Close()
	h, src, relay := newBudgetAgent(t, guest.URL, 1, true)
	ctx := t.Context()
	exec := func(t *testing.T, i core.Instance, body string, wantStatus int) envd.ExecRequest {
		t.Helper()
		target, tr, err := relay.DataTarget(ctx, i.ID, i.AccessToken, core.EnvdPort)
		mustOK(t, err)
		target.Path += "/exec"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), strings.NewReader(body))
		mustOK(t, err)
		req.Header.Set("Content-Type", "application/json")
		res, err := tr.RoundTrip(req)
		mustOK(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		mustOK(t, err)
		if res.StatusCode != wantStatus {
			t.Fatalf("exec status = %d, want %d: %s", res.StatusCode, wantStatus, raw)
		}
		var forwarded envd.ExecRequest
		if wantStatus == http.StatusOK {
			mustOK(t, json.Unmarshal(raw, &forwarded))
		}
		budgetIdle(t, h.agent)
		return forwarded
	}
	const simple = `{"process":{"cmd":"/bin/env"}}`
	if got := exec(t, src, simple, http.StatusOK); got.Process == nil || len(got.Process.Envs) != 0 {
		t.Fatal("non-rollout sandbox received injected env")
	}
	snap, err := h.agent.Capture(ctx, src.ID, "rollout")
	mustOK(t, err)
	mustOK(t, h.agent.Remove(ctx, src.ID)) // Reuse the stub guest's single host port.
	req := h.request()
	req.Deterministic = &DeterministicRolloutSpec{Seed: 42, FixedClockUnix: 100}
	restored, err := h.agent.RestoreSandbox(ctx, snap.ID, req)
	mustOK(t, err)
	for _, tc := range []struct {
		name, clear string
		wantClear   bool
		wantClock   bool
	}{
		{name: "caller override and other defaults", wantClock: true},
		{name: "camel-case clear", clear: `,"clearEnv":true`, wantClear: true},
		{name: "snake-case clear", clear: `,"clear_env":true`, wantClear: true},
		{name: "camel-case takes precedence", clear: `,"clearEnv":false,"clear_env":true`, wantClock: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const opts = `,"timeoutMs":150,"maxStdoutBytes":256,"maxStderrBytes":512}`
			const process = `{"process":{"cmd":"/bin/env","args":["--"],"cwd":"/tmp","envs":{"CELLGLEN_ROLLOUT_SEED":"","USER_VAR":"explicit"}`
			got := exec(t, restored, process+tc.clear+`}`+opts, http.StatusOK)
			want := map[string]string{"CELLGLEN_ROLLOUT_SEED": "", "USER_VAR": "explicit"}
			if tc.wantClock {
				want["CELLGLEN_FIXED_CLOCK_UNIX"] = "100"
				want["BASH_ENV"] = ""
				want["CELLGLEN_ROLLOUT_BRANCH"] = ""
			}
			if got.Process == nil || !maps.Equal(got.Process.Envs, want) || got.Process.ClearEnv != tc.wantClear ||
				got.Process.Cmd != "/bin/env" || len(got.Process.Args) != 1 || got.Process.Args[0] != "--" ||
				got.Process.Cwd == nil || *got.Process.Cwd != "/tmp" ||
				got.TimeoutMs != 150 || got.MaxStdoutBytes != 256 || got.MaxStderrBytes != 512 {
				t.Fatalf("wrong /exec request after rollout propagation: %+v, process %+v", got, got.Process)
			}
		})
	}
	before := calls.Load()
	exec(t, restored, simple+`{}`, http.StatusBadRequest)
	if calls.Load() != before {
		t.Fatal("malformed exec reached the guest")
	}
}

func TestRestoredRolloutBashThroughGuestTransport(t *testing.T) {
	bash, err := exec.LookPath("bash")
	mustOK(t, err)
	for _, branch := range []string{"", "7"} {
		name := "no_branch"
		if branch != "" {
			name = "new_branch"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			startup := filepath.Join(dir, "cellglen-rollout.sh")
			exports := "export CELLGLEN_ROLLOUT_SEED=42\nexport CELLGLEN_FIXED_CLOCK_UNIX=100\n"
			defaults := map[string]string{"CELLGLEN_ROLLOUT_SEED": "42", "CELLGLEN_FIXED_CLOCK_UNIX": "100"}
			if branch == "" {
				exports += "unset CELLGLEN_ROLLOUT_BRANCH\n"
			} else {
				exports += "export CELLGLEN_ROLLOUT_BRANCH=" + branch + "\n"
				defaults["CELLGLEN_ROLLOUT_BRANCH"] = branch
			}
			mustOK(t, os.WriteFile(startup, []byte(exports), 0600))
			custom := filepath.Join(dir, "caller.sh")
			mustOK(t, os.WriteFile(custom, []byte(`export USER_VAR="$USER_VAR-custom"`+"\n"), 0600))

			// An old guest's /init defaults still contain the captured branch.
			// Use the real process handlers and an old-style unguarded startup file.
			srv := envd.NewServer(envd.Config{DefaultUser: "root", DefaultEnvs: map[string]string{
				"BASH_ENV": startup, "IMAGE_CANARY": "guest",
				"CELLGLEN_ROLLOUT_SEED": "12", "CELLGLEN_FIXED_CLOCK_UNIX": "22", "CELLGLEN_ROLLOUT_BRANCH": "99",
			}})
			t.Cleanup(srv.Close)
			const token = "rollout-bash-fixture"
			initRes := httptest.NewRecorder()
			handler := srv.Handler()
			handler.ServeHTTP(initRes, httptest.NewRequest(http.MethodPost, "/init", strings.NewReader(`{"accessToken":"`+token+`"}`)))
			if initRes.Code != http.StatusNoContent {
				t.Fatalf("envd init: %d %s", initRes.Code, initRes.Body)
			}
			guest := httptest.NewServer(handler)
			t.Cleanup(guest.Close)
			tr := newGuestTransport(1)
			t.Cleanup(tr.CloseIdleConnections)

			const literal = "caller'$(printf interpolated)\n=value"
			type bashCase struct {
				name  string
				env   map[string]string
				clear bool
				want  string
			}
			cases := []bashCase{
				{name: "image defaults and unset stale branch", want: "42|100|unset|unset|guest|caller"},
				{name: "seed only masks stale branch", env: map[string]string{"CELLGLEN_ROLLOUT_SEED": literal}, want: literal + "|100|unset||guest|caller"},
				{name: "fixed clock only", env: map[string]string{"CELLGLEN_FIXED_CLOCK_UNIX": ""}, want: "42||unset||guest|caller"},
				{name: "rollout clock only", env: map[string]string{"CELLGLEN_ROLLOUT_CLOCK_UNIX": "234"}, want: "42|100|234||guest|caller"},
				{name: "explicit branch without default", env: map[string]string{"CELLGLEN_ROLLOUT_BRANCH": "5"}, want: "42|100|unset|5|guest|caller"},
				{name: "caller startup file", env: map[string]string{"BASH_ENV": custom, "CELLGLEN_ROLLOUT_SEED": "66"}, want: "66|100|unset||guest|caller-custom"},
				{name: "clear environment", env: map[string]string{"CELLGLEN_ROLLOUT_SEED": "66"}, clear: true, want: "66|unset|unset|unset|unset|caller"},
			}
			if branch != "" {
				cases = []bashCase{
					{name: "seed only keeps the new default branch", env: map[string]string{"CELLGLEN_ROLLOUT_SEED": "66"}, want: "66|100|unset|7|guest|caller"},
					{name: "empty branch is explicit", env: map[string]string{"CELLGLEN_ROLLOUT_BRANCH": ""}, want: "42|100|unset||guest|caller"},
				}
			}
			for _, tc := range cases {
				for _, protocol := range []string{"exec", "connect-json", "connect-proto"} {
					t.Run(tc.name+"/"+protocol, func(t *testing.T) {
						const script = `printf '%s|%s|%s|%s|%s|%s' "${CELLGLEN_ROLLOUT_SEED-unset}" "${CELLGLEN_FIXED_CLOCK_UNIX-unset}" "${CELLGLEN_ROLLOUT_CLOCK_UNIX-unset}" "${CELLGLEN_ROLLOUT_BRANCH-unset}" "${IMAGE_CANARY-unset}" "${USER_VAR-unset}"`
						env := map[string]string{"USER_VAR": "caller"}
						maps.Copy(env, tc.env)
						process := &envd.ProcessConfig{Cmd: bash, Args: []string{"-c", script}, Cwd: new("/"), Envs: env, ClearEnv: tc.clear}
						req := rolloutBashRequest(t, guest.URL, protocol, process)
						req.Header.Set("X-Access-Token", token)
						res, err := tr.roundTripFor("restored", req, defaults, false)
						mustOK(t, err)
						defer res.Body.Close()
						raw, err := io.ReadAll(res.Body)
						mustOK(t, err)
						if res.StatusCode != http.StatusOK {
							t.Fatalf("guest status %d: %q", res.StatusCode, raw)
						}
						if got := rolloutBashStdout(t, protocol, raw); got != tc.want {
							t.Fatalf("Bash saw %q, want %q", got, tc.want)
						}
					})
				}
			}
		})
	}
}

func rolloutBashRequest(t *testing.T, base, protocol string, process *envd.ProcessConfig) *http.Request {
	t.Helper()
	path, media := "/process.Process/Start", "application/connect+json"
	var payload []byte
	var err error
	switch protocol {
	case "exec":
		path, media = "/exec", "application/json"
		payload, err = json.Marshal(envd.ExecRequest{Process: process, TimeoutMs: 3000})
		mustOK(t, err)
	case "connect-json":
		payload, err = json.Marshal(envd.StartRequest{Process: process})
		mustOK(t, err)
	case "connect-proto":
		media = "application/connect+proto"
		str := func(b []byte, field protowire.Number, value string) []byte {
			return protowire.AppendString(protowire.AppendTag(b, field, protowire.BytesType), value)
		}
		msg := str(nil, 1, process.Cmd)
		for _, arg := range process.Args {
			msg = str(msg, 2, arg)
		}
		msg = str(msg, 4, *process.Cwd)
		// Split process across two fields; the later clearEnv must win.
		msg = append(protowire.AppendTag(msg, 5, protowire.VarintType), 1)
		payload = protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), msg)
		msg = nil
		for k, v := range process.Envs {
			entry := str(str(nil, 1, k), 2, v)
			msg = protowire.AppendBytes(protowire.AppendTag(msg, 3, protowire.BytesType), entry)
		}
		msg = append(protowire.AppendTag(msg, 5, protowire.VarintType), 0)
		if process.ClearEnv {
			msg[len(msg)-1] = 1
		}
		payload = protowire.AppendBytes(protowire.AppendTag(payload, 1, protowire.BytesType), msg)
	}
	body := bytes.NewReader(payload)
	if protocol != "exec" {
		frame := make([]byte, 5, len(payload)+5)
		binary.BigEndian.PutUint32(frame[1:], uint32(len(payload)))
		body = bytes.NewReader(append(frame, payload...))
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+path, body)
	mustOK(t, err)
	req.Header.Set("Content-Type", media)
	req.Header.Set("Connect-Timeout-Ms", "3000")
	return req
}

func rolloutBashStdout(t *testing.T, protocol string, raw []byte) string {
	t.Helper()
	if protocol == "exec" {
		var result envd.CommandOutputResult
		mustOK(t, json.Unmarshal(raw, &result))
		if result.TimedOut || result.ExitCode != 0 || len(result.Stderr) != 0 {
			t.Fatalf("guest exec failed: %s", raw)
		}
		return string(result.Stdout)
	}
	bytesField := func(b []byte) (protowire.Number, []byte) {
		t.Helper()
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 || typ != protowire.BytesType {
			t.Fatalf("invalid Connect protobuf event: %x", b)
		}
		value, n := protowire.ConsumeBytes(b[n:])
		if n < 0 {
			t.Fatalf("invalid Connect protobuf field: %x", b)
		}
		return num, value
	}
	var stdout strings.Builder
	for len(raw) >= 5 {
		flags, n := raw[0], int(binary.BigEndian.Uint32(raw[1:5]))
		raw = raw[5:]
		if n < 0 || n > len(raw) {
			t.Fatal("truncated Connect frame")
		}
		var frame []byte
		frame, raw = raw[:n], raw[n:]
		if flags == 2 {
			if string(frame) != "{}" || len(raw) != 0 {
				t.Fatalf("unexpected Connect end stream: %s", frame)
			}
			return stdout.String()
		}
		if flags != 0 {
			t.Fatalf("unexpected Connect flags %d", flags)
		}
		if protocol == "connect-json" {
			var response envd.ProcessStreamResponse
			mustOK(t, json.Unmarshal(frame, &response))
			if d := response.Event.Data; d != nil {
				if len(d.Stderr) != 0 {
					t.Fatalf("guest Bash stderr: %s", d.Stderr)
				}
				_, _ = stdout.Write(d.Stdout)
			}
		} else {
			_, event := bytesField(frame)
			if num, data := bytesField(event); num == 2 {
				field, output := bytesField(data)
				if field != 1 {
					t.Fatalf("unexpected guest Bash output field %d: %s", field, output)
				}
				_, _ = stdout.Write(output)
			}
		}
	}
	t.Fatal("missing Connect end stream")
	return ""
}

func TestExecRolloutRefusedBeforeReadingUpload(t *testing.T) {
	tr := newGuestTransport(1)
	defer tr.CloseIdleConnections()
	slot, err := tr.acquire("sandbox", false)
	mustOK(t, err)
	if slot == nil {
		t.Fatal("could not occupy the only forwarding permit")
	}
	defer tr.release("sandbox")
	reader := strings.NewReader(`not JSON`)
	body := &budgetTestBody{reads: reader, closed: make(chan struct{})}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://unused/exec", body)
	mustOK(t, err)
	res, err := tr.roundTripFor("sandbox", r, map[string]string{"CELLGLEN_ROLLOUT_BRANCH": "2"}, false)
	mustOK(t, err)
	defer res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected budget refusal before JSON parsing, got %d", res.StatusCode)
	}
	select {
	case <-body.closed:
	case <-time.After(time.Second):
		t.Fatal("budget refusal did not close its upload")
	}
	if reader.Len() != int(reader.Size()) || body.closes.Load() != 1 {
		t.Fatal("budget refusal read or did not exclusively settle the original upload")
	}
}

func TestExecRolloutBodySizeFramingAndOwnership(t *testing.T) {
	var calls atomic.Int32
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body strings.Builder
		n, err := io.Copy(&body, r.Body)
		if err != nil || r.ContentLength != n || len(r.TransferEncoding) != 0 {
			t.Errorf("rewritten upload has invalid framing: read=%d length=%d encodings=%v error=%v", n, r.ContentLength, r.TransferEncoding, err)
		}
		if strings.Contains(body.String(), `"clearEnv"`) == strings.Contains(body.String(), `"CELLGLEN_ROLLOUT_BRANCH":"2"`) {
			t.Error("guest did not receive a rollout default only on the inherited-environment request")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer guest.Close()
	tr := newGuestTransport(1)
	defer tr.CloseIdleConnections()
	const limit = envd.MaxExecRequestBytes
	const plain = `{"process":{"cmd":"/bin/env"}}`
	const clear = `{"process":{"cmd":"/bin/env","clearEnv":true}}`
	grow := `{"process":{"cmd":"` + strings.Repeat("x", limit-len(plain)+8) + `"}}`
	for _, tc := range []struct {
		name, payload string
		length, read  int
		status        int
	}{
		{"exact input limit", clear + strings.Repeat(" ", limit-len(clear)), limit, limit, http.StatusNoContent},
		{"oversize declared without reading", plain + strings.Repeat(" ", limit+1-len(plain)), limit + 1, 0, http.StatusBadRequest},
		{"oversize unknown length reads only to detection", plain + strings.Repeat(" ", 2*limit-len(plain)), -1, limit + 1, http.StatusBadRequest},
		{"merged payload exceeds guest limit", grow, len(grow), len(grow), http.StatusBadRequest},
		{"chunked upload reframed after rewrite", plain, -1, len(plain), http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := calls.Load()
			reader := strings.NewReader(tc.payload)
			body := &budgetTestBody{reads: reader}
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, guest.URL+"/exec", body)
			mustOK(t, err)
			r.ContentLength = int64(tc.length)
			r.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(tc.payload)), nil
			}
			if tc.length == -1 {
				r.TransferEncoding = []string{"chunked"}
			}
			res, err := tr.roundTripFor("sandbox", r, map[string]string{"CELLGLEN_ROLLOUT_BRANCH": "2"}, false)
			mustOK(t, err)
			mustOK(t, res.Body.Close())
			if res.StatusCode != tc.status || tr.active.Load() != 0 {
				t.Fatalf("status=%d, want %d; active=%d", res.StatusCode, tc.status, tr.active.Load())
			}
			if got := int(reader.Size()) - reader.Len(); got != tc.read || body.closes.Load() != 1 {
				t.Fatalf("original upload read=%d, want %d; closes=%d", got, tc.read, body.closes.Load())
			}
			if tc.status == http.StatusBadRequest && calls.Load() != before {
				t.Fatal("invalid upload reached the guest")
			}
			if tc.status == http.StatusNoContent && (calls.Load() != before+1 || r.GetBody != nil || r.Body == body) {
				t.Fatal("guest did not receive the rewritten upload exclusively")
			}
		})
	}
}
