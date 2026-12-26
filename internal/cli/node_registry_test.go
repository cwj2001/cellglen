package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestNodeRegistryCLI(t *testing.T) {
	const fields = `"nodeId":"n.1","identity":"n.1","address":"https://n1:9443","incarnation":"boot.2"`
	const labels = `,"labels":{"rack":"r1","zone":"west"}`
	const taints = `,"taints":[{"key":"pool","value":"gpu","effect":"NoSchedule"},{"key":"pool","effect":"PreferNoSchedule"}]`
	const node = `{` + fields + labels + `,"revision":7,"updatedAt":"2026-12-21T00:00:00Z"}`
	const register = "register n.1 --address https://n1:9443 --identity n.1 --incarnation boot.2"
	for _, tc := range []struct {
		args, request, body string
		status              int
		response, table     string
	}{
		{"registry", "GET /internal/nodes/registry", "", 200, `{"revision":10,"nodes":[` + node + `]}`, "Registry revision: 10"},
		{register, "POST /internal/nodes/register", `{` + fields + `}`, 201, `{` + fields + `,"revision":6}`, "https://n1:9443"},
		{register + " --label zone=west --label rack=r1", "POST /internal/nodes/register", `{` + fields + labels + `}`, 201, node, "west"},
		{register + " --revision 7 --label zone=west --label rack=r1 --taint pool=gpu:NoSchedule --taint pool:PreferNoSchedule", "POST /internal/nodes/register", `{` + fields + labels + taints + `,"expectedRevision":7}`, 200, `{` + fields + labels + taints + `,"revision":8}`, "rack=r1,zone=west"},
		{"label n.1 --revision 6 --label rack=r1 --label zone=west", "PUT /internal/nodes/n.1/labels", `{"expectedRevision":6` + labels + `}`, 200, node, "rack=r1,zone=west"},
		{"label n.1 --revision 7 --clear", "PUT /internal/nodes/n.1/labels", `{"expectedRevision":7,"labels":{}}`, 200, `{` + fields + taints + `,"revision":8}`, "boot.2 - -"},
		{"taints n.1 --revision 7 --taint pool=gpu:NoSchedule --taint pool:PreferNoSchedule", "PUT /internal/nodes/n.1/taints", `{"expectedRevision":7` + taints + `}`, 200, `{` + fields + labels + taints + `,"revision":8}`, "rack=r1,zone=west pool=gpu:NoSchedule,pool:PreferNoSchedule"},
		{"taints n.1 --revision 8 --clear", "PUT /internal/nodes/n.1/taints", `{"expectedRevision":8,"taints":[]}`, 200, `{` + fields + labels + `,"revision":9}`, "rack=r1,zone=west -"},
		{"fence n.1 --incarnation boot.2", "POST /internal/nodes/n.1/fence", `{"incarnation":"boot.2"}`, 200, `{` + fields + `,"fencedIncarnation":"boot.2","revision":8}`, "boot.2 boot.2"},
		{"remove n.1 --revision 9223372036854775807", "DELETE /internal/nodes/n.1", `{"expectedRevision":9223372036854775807}`, 204, "", "Removed node n.1"},
		{"remove n.1 --revision 7 --force", "DELETE /internal/nodes/n.1?force=true", `{"expectedRevision":7}`, 204, "", "Removed node n.1"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
				if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "controller" || r.Header.Get("X-API-KEY") != "" {
					t.Error("registry requires controller-role mTLS without a management key")
				}
				if got := r.Method + " " + r.RequestURI; got != tc.request {
					t.Errorf("request = %s, want %s", got, tc.request)
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || tc.body == "" && len(body) != 0 {
					t.Errorf("unexpected body %q: %v", body, err)
				}
				if tc.body != "" {
					got, err := decodeResponse(body)
					want, _ := decodeResponse([]byte(tc.body))
					if err != nil || !reflect.DeepEqual(got, want) || r.Header.Get("Content-Type") != "application/json" {
						t.Errorf("registry request body = %q, want %s (err=%v)", body, tc.body, err)
					}
				}
				w.WriteHeader(tc.status)
				if tc.response != "" {
					io.WriteString(w, tc.response)
				}
			})
			args := strings.Fields("node " + tc.args)
			exit, env, diag := h.runJSON(args...)
			var want any
			if tc.status == 204 {
				want = map[string]any{"nodeId": "n.1", "status": "removed"}
			} else if err := json.Unmarshal([]byte(tc.response), &want); err != nil {
				t.Fatal(err)
			}
			if exit != 0 || env["command"] != "node "+args[1] || env["status"] != "succeeded" || env["httpStatus"] != float64(tc.status) || !reflect.DeepEqual(env["data"], want) {
				t.Fatalf("exit=%d env=%v diag=%s", exit, env, diag)
			}
			var out, stderr bytes.Buffer
			exit = Run(t.Context(), append(args, "--config", h.config, "--profile", "ops"), nil, &out, &stderr)
			table := strings.Join(strings.Fields(out.String()), " ")
			if exit != 0 || !strings.Contains(table, "n.1") || !strings.Contains(table, tc.table) {
				t.Fatalf("exit=%d table=%q diag=%q", exit, table, stderr.String())
			}
		})
	}
}

func TestNodeRegistryCLIRejectsInvalidArgumentsBeforeRequest(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("invalid arguments reached the registry: %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusBadRequest)
	})
	const register = "register n1 --address https://n1 --identity n1 --incarnation i1"
	for _, tc := range []struct{ args, hint string }{
		{strings.Replace(register, "--identity n1", "--identity other-cert", 1), "certificate identity must match node ID"},
		{register + " --revision 0", "--revision must be a positive node revision"},
		{register + " --revision 9223372036854775808", "--revision must be a positive node revision"},
		{register + " --revision -1", "invalid value for flag -revision"},
		{register + " --revision invalid", "invalid value for flag -revision"},
		{register + " --taint pool=gpu", "KEY[=VALUE]:EFFECT"},
		{register + " --taint pool=gpu:", "missing or unknown effect"},
		{register + " --taint pool=gpu:NoExecute", "missing or unknown effect"},
		{register + " --taint =gpu:NoSchedule", "invalid label key"},
		{register + " --taint pool=gpu=extra:NoSchedule", "invalid label value"},
		{register + " --taint pool=gpu:NoSchedule --taint pool=cpu:NoSchedule", "duplicate key and effect"},
		{register + " --clear", "flag provided but not defined"},
		{"label n1 --revision 1 --clear --label pool=gpu", "either --clear or --label"},
		{"label n1 --revision 1 --label pool=gpu --clear", "either --clear or --label"},
		{"label n1 --clear", "--revision must be a positive node revision"},
		{"label n1 --revision 1 --taint pool:NoSchedule", "flag provided but not defined"},
		{"taints n1 --clear", "--revision must be a positive node revision"},
		{"taints n1 --revision 1", "either --clear or --taint"},
		{"taints n1 --revision 1 --taint pool:NoSchedule --clear", "either --clear or --taint"},
		{"taints n1 --revision 1 --taint pool=cpu", "KEY[=VALUE]:EFFECT"},
		{"taints n1 --revision 1 --taint pool:NoSchedule --taint pool=gpu:NoSchedule", "duplicate key and effect"},
		{"taints n1 --revision 1 --label pool=gpu", "flag provided but not defined"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var diag bytes.Buffer
			args := append([]string{"--config", h.config, "node"}, strings.Fields(tc.args)...)
			exit := Run(t.Context(), args, nil, io.Discard, &diag)
			if exit != 2 || !strings.Contains(diag.String(), tc.hint) {
				t.Fatalf("exit=%d diag=%s, want exit 2 mentioning %q", exit, &diag, tc.hint)
			}
		})
	}
}

func TestNodeRegistryCLIHelp(t *testing.T) {
	for _, tc := range []struct {
		args, want string
	}{
		{"node register --help", "[--revision N] [--label KEY=VALUE]... [--taint KEY[=VALUE]:EFFECT]..."},
		{"node register --help-advanced", "NoSchedule and PreferNoSchedule"},
		{"node label --help", "--revision N (--label KEY=VALUE ... | --clear)"},
		{"node taints --help", "taints ID --revision N (--taint KEY[=VALUE]:EFFECT ... | --clear)"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var out, diag bytes.Buffer
			exit := Run(t.Context(), strings.Fields(tc.args), nil, &out, &diag)
			if exit != 0 || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("exit=%d out=%s diag=%s, want help mentioning %q", exit, &out, &diag, tc.want)
			}
		})
	}
}

func TestInvalidRegistryAndRolloutReplies(t *testing.T) {
	for _, tc := range []struct{ args, reply string }{
		{"node registry", `{"nodes":"wrong"}`},
		{"node fence n1 --incarnation i1", `{"nodeId":"n2","revision":8}`},
		{"node remove n1 --revision 7", `{"status":"pending"}`},
		{"sandbox batch --file -", `{"results":[null]}`},
		{"sandbox fork-step sb1 s1 --count 1", `{"branches":[]} {}`},
	} {
		t.Run(tc.args, func(t *testing.T) {
			h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, tc.reply)
			})
			args := append([]string{"--config", h.config}, strings.Fields(tc.args)...)
			var diag bytes.Buffer
			input := strings.NewReader(`{"items":[{"op":"delete","sandboxID":"sb"}]}`)
			exit := Run(t.Context(), args, input, io.Discard, &diag)
			if exit != 8 || !strings.Contains(diag.String(), "invalid_response") {
				t.Fatalf("exit=%d diag=%s", exit, diag.String())
			}
		})
	}
}

func TestRegistryAndRolloutRefusals(t *testing.T) {
	for _, tc := range []struct {
		args         string
		status, exit int
	}{
		{"node registry", 403, 3},
		{"node register n --address https://n --identity n --incarnation i", 400, 5},
		{"node register n --address https://n --identity n --incarnation i --revision 3", 409, 5},
		{"node label n --revision 3 --clear", 409, 5},
		{"node taints n --revision 3 --clear", 409, 5},
		{"node fence n --incarnation i", 404, 4},
		{"node remove n --revision 3", 503, 8},
		{"sandbox batch --file -", 401, 3},
		{"sandbox fork-step sb1 s1 --count 1", 404, 4},
	} {
		t.Run(tc.args, func(t *testing.T) {
			h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "sensitive upstream error", tc.status)
			})
			var out, diag bytes.Buffer
			args := append([]string{"--config", h.config}, strings.Fields(tc.args)...)
			input := strings.NewReader(`{"items":[{"op":"delete","sandboxID":"sb"}]}`)
			exit := Run(t.Context(), append(args, "-o", "json"), input, &out, &diag)
			var env envelope
			if err := json.Unmarshal(out.Bytes(), &env); err != nil || exit != tc.exit || env.HTTPStatus != tc.status || env.Status != "failed" || env.Error == nil || env.Error.Code != "remote_refusal" || strings.Contains(out.String()+diag.String(), "sensitive") {
				t.Fatalf("exit=%d out=%s diag=%s err=%v", exit, out.String(), diag.String(), err)
			}
			if tc.status == 409 {
				exit = Run(t.Context(), args, nil, io.Discard, &diag)
				if exit != 5 || !strings.Contains(diag.String(), "cellglen node registry") {
					t.Fatalf("missing revision recovery hint: %s", diag.String())
				}
			}
		})
	}
}
