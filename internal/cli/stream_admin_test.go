package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	adminDeclaration = `{"schemaVersion":1,"clusterId":"cluster-ops","scope":{"kind":"canary","selector":{"tier":"trial"}},"dataPlane":{"publicAppPorts":[]}}`
	adminUnscoped    = `{"schemaVersion":1,"clusterId":"cluster-ops","dataPlane":{"publicAppPorts":[]},"governance":{"burstPressure":{"softRatePerSec":0.0100}}}`
	adminQoS         = `{"schemaVersion":1,"clusterId":"cluster-ops","scope":{"kind":"cluster"},"governance":{"templateQoS":[{"templateId":"foo-dir","qos":{"driveRateLimit":{"opsPerSec":50}}},{"templateId":"bar.v1","qos":{"networkRateLimit":{"tx":{"bytesPerSec":1048576}}}}]}}`
	adminQoSClear    = `{"schemaVersion":1,"clusterId":"cluster-ops","scope":{"kind":"cluster"},"governance":{"templateQoS":[]}}`
	adminHistory     = `{"revisions":[{"revision":9,"parentRevision":2,"issuedAt":"2026-12-01T00:00:00Z","scope":{"kind":"canary","selector":{"stage":"trial","region":"west"}},"digest":"revision-digest\u001b[2J"}],"nodes":{"worker-z":{"revision":9,"status":"rejected_lkg","reason":"node_validation","appliedRevision":2},"worker-a":{"revision":9,"status":"applied","appliedRevision":9}}}`
	adminLeak        = "never-print-this-fixture"
)

func addAdminProfiles(t *testing.T, h *opsTestHarness) string {
	t.Helper()
	raw, err := os.ReadFile(h.config)
	if err != nil {
		t.Fatal(err)
	}
	var config profileFile
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	p := config.Profiles[config.Current]
	key := rand.Text()
	if err := os.WriteFile(p.ManagementKeyFile, []byte(key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	operator := p
	operator.ManagementKeyFile = ""
	config.Profiles["operator"] = operator
	p.OperatorTLS.CertFile, p.OperatorTLS.KeyFile = "", ""
	config.Profiles["management"] = p
	operator.OperatorTLS.CertFile, operator.OperatorTLS.KeyFile = "", ""
	config.Profiles["uncredentialed"] = operator
	raw, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return key
}

func runAdminCLI(t *testing.T, config, selected, mode, input string, args ...string) (int, string, string) {
	t.Helper()
	var out, diag bytes.Buffer
	a := append([]string{"--config", config, "--profile", selected, "-o", mode}, args...)
	code := Run(t.Context(), a, strings.NewReader(input), &out, &diag)
	return code, out.String(), diag.String()
}

func TestStreamAdminCLIRequestsAndOutput(t *testing.T) {
	type request struct {
		method, path, body, contentType string
		key                             string
		verifiedRole                    bool
	}
	seen := make(chan request, 16)
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error("reading request body failed")
		}
		seen <- request{r.Method, r.URL.RequestURI(), string(raw), r.Header.Get("Content-Type"), r.Header.Get("X-API-KEY"), len(r.TLS.VerifiedChains) != 0}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/admin/policy", "/internal/admin/policy/rollback":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"revision":9007199254740993,"effectiveDigest":"effective-digest","unexpected":"`+adminLeak+`"}`)
		case "/internal/admin/policy/revisions":
			_, _ = io.WriteString(w, adminHistory)
		case "/internal/admin/secrets/rewrap":
			_, _ = io.WriteString(w, `{"rewrapped":0,"value":"`+adminLeak+`"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	key := addAdminProfiles(t, h)
	file := filepath.Join(h.dir, "policy.json")
	if err := os.WriteFile(file, []byte(adminDeclaration+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, selected, mode, input, method, path, body string
		role                                            bool
		args, want                                      []string
	}{
		{"publish-file-with-management", "ops", "json", "", "POST", "/internal/admin/policy", adminDeclaration + "\n", false,
			[]string{"policy", "publish", "--file", file}, []string{`"command":"policy publish"`, `"httpStatus":201`, `"data":{"revision":9007199254740993,"effectiveDigest":"effective-digest"}`}},
		{"publish-stdin-with-operator", "operator", "table", adminDeclaration, "POST", "/internal/admin/policy", adminDeclaration, true,
			[]string{"policy", "publish", "--file", "-"}, []string{"REVISION", "EFFECTIVE DIGEST", "9007199254740993", "effective-digest"}},
		{"publish-template-qos", "management", "json", adminQoS, "POST", "/internal/admin/policy", adminQoS, false,
			[]string{"policy", "publish", "--file", "-"}, []string{`"httpStatus":201`}},
		{"publish-template-qos-clear", "management", "json", adminQoSClear, "POST", "/internal/admin/policy",
			`{"clusterId":"cluster-ops","governance":{"templateQoS":[]},"schemaVersion":1,"scope":{"kind":"canary","selector":{"tier":"trial"}}}`, false,
			[]string{"policy", "publish", "--file", "-", "--scope", "canary", "--selector", "tier=trial"}, []string{`"httpStatus":201`}},
		{"publish-node-override", "operator", "table", adminDeclaration, "POST", "/internal/admin/policy",
			`{"clusterId":"cluster-ops","dataPlane":{"publicAppPorts":[]},"schemaVersion":1,"scope":{"kind":"node","nodeId":"worker-a"}}`, true,
			[]string{"policy", "publish", "--file", "-", "--scope", "node", "--node-id", "worker-a"}, []string{"EFFECTIVE DIGEST"}},
		{"publish-canary-scope", "management", "json", adminUnscoped, "POST", "/internal/admin/policy",
			`{"clusterId":"cluster-ops","dataPlane":{"publicAppPorts":[]},"governance":{"burstPressure":{"softRatePerSec":0.0100}},"schemaVersion":1,"scope":{"kind":"canary","selector":{"region":"west","tier":"trial"}}}`, false,
			[]string{"policy", "publish", "--file", "-", "--scope", "canary", "--selector", "tier=trial", "--selector", "region=west"}, []string{`"httpStatus":201`}},
		{"publish-cluster-override", "management", "table", adminDeclaration, "POST", "/internal/admin/policy",
			`{"clusterId":"cluster-ops","dataPlane":{"publicAppPorts":[]},"schemaVersion":1,"scope":{"kind":"cluster"}}`, false,
			[]string{"policy", "publish", "--file", "-", "--scope", "cluster"}, []string{"EFFECTIVE DIGEST"}},
		{"rollback-with-operator", "operator", "json", "", "POST", "/internal/admin/policy/rollback", `{"targetRevision":9007199254740993}`, true,
			[]string{"policy", "rollback", "--revision", "9007199254740993"}, []string{`"command":"policy rollback"`, `"httpStatus":201`, `"effectiveDigest":"effective-digest"`}},
		{"revisions-json", "operator", "json", "", "GET", "/internal/admin/policy/revisions", "", true,
			[]string{"policy", "revisions"}, []string{`"httpStatus":200`, `"parentRevision":2`, `"scope":{"kind":"canary","selector":{"region":"west","stage":"trial"}}`, `"worker-z":{"revision":9,"status":"rejected_lkg","reason":"node_validation","appliedRevision":2}`}},
		{"revisions-table", "management", "table", "", "GET", "/internal/admin/policy/revisions", "", false,
			[]string{"policy", "revisions"}, []string{"PARENT REVISION", "2026-12-01T00:00:00Z", "canary", `"region"="west","stage"="trial"`, `revision-digest\x1b[2J`, "APPLIED REVISION", "worker-a", "rejected_lkg", "node_validation"}},
		{"rewrap-json", "ops", "json", adminLeak, "POST", "/internal/admin/secrets/rewrap", "", false,
			[]string{"secret", "rewrap"}, []string{`"command":"secret rewrap"`, `"httpStatus":200`, `"data":{"rewrapped":0}`}},
		{"rewrap-table", "management", "table", "", "POST", "/internal/admin/secrets/rewrap", "", false,
			[]string{"secret", "rewrap"}, []string{"REWRAPPED\n0\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, diag := runAdminCLI(t, h.config, tc.selected, tc.mode, tc.input, tc.args...)
			if strings.Contains(out+diag, key) || strings.Contains(out+diag, adminLeak) {
				t.Fatal("credential or private reply data leaked")
			}
			if strings.ContainsRune(out+diag, '\x1b') {
				t.Fatal("terminal control character leaked")
			}
			if code != 0 || diag != "" {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, out, diag)
			}
			select {
			case got := <-seen:
				if got.method != tc.method || got.path != tc.path || got.body != tc.body || (got.contentType == "application/json") != (tc.body != "") {
					t.Fatalf("unexpected request: %s %s content-type %q", got.method, got.path, got.contentType)
				}
				if got.verifiedRole != tc.role || (tc.role && got.key != "") || (!tc.role && got.key != key) {
					t.Fatal("request did not use the expected separated credential")
				}
			default:
				t.Fatal("no HTTPS request")
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in %q", want, out)
				}
			}
		})
	}
	if len(seen) != 0 {
		t.Fatal("extra HTTPS requests")
	}
}

func TestStreamAdminCLIRefusalsNeverReplayOrEcho(t *testing.T) {
	seen := make(chan struct{}, 16)
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		seen <- struct{}{}
		status := http.StatusUnauthorized
		switch r.URL.Path {
		case "/internal/admin/policy/rollback":
			status = http.StatusNotFound
			if len(r.TLS.VerifiedChains) == 0 {
				t.Error("rollback did not use operator TLS")
			}
		case "/internal/admin/policy/revisions":
			status = http.StatusTemporaryRedirect
			w.Header().Set("Location", "/not-followed")
		case "/internal/admin/secrets/rewrap":
			status = http.StatusServiceUnavailable
			if r.Header.Get("X-API-KEY") == "" || len(r.TLS.PeerCertificates) != 0 {
				t.Error("rewrap did not use only the API key")
			}
		case "/internal/admin/policy":
			if r.Header.Get("X-API-KEY") == "" || len(r.TLS.PeerCertificates) != 0 {
				t.Error("publish retried or used the wrong credential")
			}
			raw, _ := io.ReadAll(r.Body)
			if bytes.Contains(raw, []byte("malformed")) {
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"revision":0,"value":"`+adminLeak+`"}`)
				return
			}
		default:
			t.Error("redirect was followed")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"code":`+strconv.Itoa(status)+`,"message":"`+adminLeak+`","hint":"`+r.Header.Get("X-API-KEY")+`"}`)
	})
	key := addAdminProfiles(t, h)
	for _, tc := range []struct {
		args                  []string
		selected, mode, input string
		status, exit          int
	}{
		{[]string{"policy", "publish", "--file", "-"}, "ops", "json", adminDeclaration, 401, 3},
		{[]string{"policy", "rollback", "--revision", "1"}, "operator", "json", "", 404, 4},
		{[]string{"policy", "revisions"}, "ops", "json", "", 307, 5},
		{[]string{"secret", "rewrap"}, "ops", "table", "", 503, 8},
		{[]string{"policy", "publish", "--file", "-"}, "ops", "json", strings.Replace(adminDeclaration, "trial", "malformed", 1), 201, 8},
	} {
		code, out, diag := runAdminCLI(t, h.config, tc.selected, tc.mode, tc.input, tc.args...)
		if strings.Contains(out+diag, key) || strings.Contains(out+diag, adminLeak) {
			t.Fatal("remote error or malformed reply leaked private data")
		}
		want := "remote_refusal"
		if tc.status == http.StatusCreated {
			want = "invalid_response"
		}
		if code != tc.exit || !strings.Contains(out+diag, want) {
			t.Errorf("%v: exit=%d stdout=%q stderr=%q", tc.args, code, out, diag)
		}
		if tc.mode == "json" && !strings.Contains(out, `"httpStatus":`+strconv.Itoa(tc.status)) {
			t.Errorf("%v: missing HTTP status in %q", tc.args, out)
		}
		if len(seen) != 1 {
			t.Fatalf("%v: expected exactly one HTTPS request; got %d", tc.args, len(seen))
		}
		<-seen
	}
}

func TestStreamAdminCLIValidatesBeforeHTTPSAndHelpIsOffline(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("invalid argument or offline help sent HTTPS request")
		w.WriteHeader(http.StatusInternalServerError)
	})
	addAdminProfiles(t, h)
	for _, input := range []string{
		"null", adminUnscoped, adminDeclaration + `{}`, adminDeclaration + ` trailing`,
		strings.Replace(adminDeclaration, `"scope":`, `"scope":null,"scope":`, 1),
		strings.Replace(adminDeclaration, `"schemaVersion"`, `"SchemaVersion"`, 1),
		strings.Replace(adminDeclaration, `"publicAppPorts":[]`, `"storageBindings":[{"ID":"binding"}]`, 1),
		strings.Replace(adminQoS, `"templateId"`, `"TemplateId"`, 1),
		strings.Replace(adminQoS, `"qos"`, `"QoS"`, 1),
		strings.Replace(adminQoS, `"opsPerSec"`, `"OpsPerSec"`, 1),
		strings.Replace(adminDeclaration, `"publicAppPorts":[]`, `"secret":"`+adminLeak+`"`, 1),
		strings.Replace(adminDeclaration, `"schemaVersion":1`, `"schemaVersion":1,"parentRevision":1`, 1),
		strings.Replace(adminDeclaration, `"schemaVersion":1`, `"schemaVersion":1,"rollbackToRevision":1`, 1),
		strings.Replace(adminDeclaration, `"schemaVersion":1`, `"schemaVersion":1,"revision":0`, 1),
		strings.Replace(adminDeclaration, "cluster-ops", "other-cluster", 1),
		strings.Replace(adminDeclaration, `"kind":"canary"`, `"kind":"cluster"`, 1),
		adminDeclaration + strings.Repeat(" ", (2<<20)-len(adminDeclaration)+1),
	} {
		code, out, diag := runAdminCLI(t, h.config, "management", "json", input, "policy", "publish", "--file", "-")
		if code != 2 || !strings.Contains(out, `"code":"invalid_arguments"`) || strings.Contains(out+diag, adminLeak) {
			t.Fatalf("invalid declaration: exit=%d stdout=%q stderr=%q", code, out, diag)
		}
	}
	for _, target := range [][]string{
		{"--scope", "node"},
		{"--scope", "canary"},
		{"--scope", "cluster", "--scope", "cluster"},
		{"--scope", "cluster", "--node-id", "worker-a"},
		{"--scope", "node", "--node-id", "worker-a", "--node-id", "worker-b"},
		{"--scope", "node", "--node-id", "worker-a", "--selector", "tier=trial"},
		{"--scope", "canary", "--selector", "tier=trial", "--selector", "tier=stable"},
		{"--scope", "canary", "--selector", "tier=trial", "--selector", "Tier=stable"},
		{"--scope", "canary", "--selector", "tier"},
		{"--node-id", "worker-a"},
		{"--selector", "tier=trial"},
	} {
		args := append([]string{"policy", "publish", "--file", "-"}, target...)
		code, out, diag := runAdminCLI(t, h.config, "management", "json", adminDeclaration, args...)
		if code != 2 || !strings.Contains(out, `"code":"invalid_arguments"`) {
			t.Fatalf("%v: exit=%d stdout=%q stderr=%q", target, code, out, diag)
		}
	}
	oversize := filepath.Join(h.dir, "oversize.json")
	f, err := os.Create(oversize)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate((2 << 20) + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args           []string
		selected, mode string
	}{
		{[]string{"policy", "publish", "--file", oversize}, "management", "json"},
		{[]string{"policy", "rollback", "--revision", "0"}, "management", "json"},
		{[]string{"policy", "rollback", "--revision", "-2"}, "management", "json"},
		{[]string{"policy", "rollback", "--revision", "18446744073709551616"}, "management", "json"},
		{[]string{"policy", "revisions", "extra"}, "management", "json"},
		{[]string{"policy", "revisions"}, "management", "raw"},
		{[]string{"policy", "revisions"}, "uncredentialed", "json"},
		{[]string{"secret", "rewrap", "--secret", adminLeak}, "management", "json"},
		{[]string{"secret", "rewrap"}, "operator", "json"},
	} {
		code, out, diag := runAdminCLI(t, h.config, tc.selected, tc.mode, "", tc.args...)
		if code != 2 || strings.Contains(out+diag, adminLeak) {
			t.Fatalf("invalid invocation: exit=%d stdout=%q stderr=%q", code, out, diag)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"policy", "--help"}, "operator mTLS"},
		{[]string{"policy", "publish", "--help"}, "--file PATH|-"},
		{[]string{"policy", "rollback", "--help"}, "--revision N"},
		{[]string{"help", "policy", "revisions"}, "acknowledgment"},
		{[]string{"secret", "--help"}, "rewrap"},
		{[]string{"secret", "rewrap", "--help"}, "management API key"},
	} {
		code, out, diag := runAdminCLI(t, filepath.Join(h.dir, "absent.json"), "missing", "table", "", tc.args...)
		if code != 0 || diag != "" || !strings.Contains(out, tc.want) {
			t.Fatalf("%v: exit=%d stdout=%q stderr=%q", tc.args, code, out, diag)
		}
	}
}
