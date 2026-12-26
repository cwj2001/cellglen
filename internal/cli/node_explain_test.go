package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNodeExplainEffectivePolicyAndCustody(t *testing.T) {
	var variant atomic.Int32
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || len(r.TLS.PeerCertificates) != 1 || r.Header.Get("X-API-KEY") != "" {
			t.Errorf("node explain must use a read-only controller-role request: %s %s", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/internal/nodes/node-1/policy":
			_, _ = io.WriteString(w, `{"id":"node-1","incarnation":"boot-a","revision":7,"state":"draining","maxInstances":24,"maxSnapshots":32,"tieredDemotion":{"token":"policy-private"}}`)
		case "/internal/nodes":
			switch variant.Load() {
			case 0:
				_, _ = io.WriteString(w, `[{"id":"unrelated","incarnation":"other","state":"ready"},{"id":"node-1","incarnation":"boot-a","state":"ready","leaseFresh":true,"policyApplied":false,"activeInstances":2,"fenced":true,"stream1":{"revision":9007199254740993,"lkgRevision":9007199254740993,"lkgStatus":"applied","token":"stream-private"},"stream2":{"revision":13,"lkgRevision":13,"lkgStatus":"rejected_lkg"},"conditions":[{"type":"KVMUnavailable","status":"Unknown","reason":"reasonPrivate","message":"message-private"},{"type":"HelperDegraded","status":"True","reason":"HelperProbeFailed"},{"type":"DiskPressure","status":"True","reason":"DiskLimitShrank"}]}]`)
			case 1:
				_, _ = io.WriteString(w, `[{"id":"node-1","incarnation":"boot-a","state":"draining","leaseFresh":true,"activeInstances":0}]`)
			default:
				_, _ = io.WriteString(w, `[{"id":"node-1","incarnation":"boot-b","state":"draining","leaseFresh":true,"activeInstances":0}]`)
			}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	run := func(args ...string) (int, string) {
		t.Helper()
		var out, diag bytes.Buffer
		code := Run(t.Context(), append([]string{"--config", h.config, "node", "explain", "node-1"}, args...), nil, &out, &diag)
		for _, private := range []string{"policy-private", "stream-private", "reasonPrivate", "message-private", "boot-a", "unrelated"} {
			if strings.Contains(out.String()+diag.String(), private) {
				t.Fatalf("node explain leaked %q", private)
			}
		}
		return code, out.String()
	}
	type explainResponse struct {
		Command string          `json:"command"`
		Data    nodeExplanation `json:"data"`
	}
	code, output := run("--json")
	var result explainResponse
	if code != 0 || json.Unmarshal([]byte(output), &result) != nil || result.Command != "node explain" ||
		result.Data.NodeID != "node-1" || result.Data.DesiredPolicy.Revision != 7 || result.Data.Observed.State != "ready" ||
		result.Data.Observed.Stream1.Revision != 9007199254740993 || result.Data.Observed.Stream1.LKGRevision != 9007199254740993 ||
		result.Data.Observed.Stream2.Revision != 13 || result.Data.Observed.Stream2.LKGStatus != "rejected_lkg" {
		t.Fatalf("node explanation lost an effective or desired observation: code=%d out=%s", code, output)
	}
	b := result.Data.Observed.CustodyBlockers
	for name, flag := range map[string]*bool{"fenced": b.Fenced, "draining": b.Draining, "helper": b.HelperDegraded, "kvm": b.KVMUnavailable, "disk": b.DiskLimitShrank} {
		if flag == nil || !*flag {
			t.Errorf("missing custody blocker %s: %s", name, output)
		}
	}
	code, output = run()
	if code != 0 || !strings.Contains(output, "Custody blockers") || !strings.Contains(output, "KVMUnavailable=Unknown") || !strings.Contains(output, "9007199254740993") {
		t.Fatalf("node explanation table: code=%d out=%s", code, output)
	}

	variant.Store(1)
	code, output = run("--json")
	result = explainResponse{}
	if code != 0 || json.Unmarshal([]byte(output), &result) != nil || result.Data.Observed.Stream1.RevisionStatus != "not-reported" ||
		result.Data.Observed.Stream2.LKGStatus != "not-reported" || result.Data.Observed.CustodyBlockers.KVMUnavailable != nil {
		t.Fatalf("missing observation was treated as healthy or as an effective policy revision: code=%d out=%s", code, output)
	}

	variant.Store(2)
	code, output = run("--json")
	if code != 5 || !strings.Contains(output, "node_observation_changed") {
		t.Fatalf("explain combined two incarnations: code=%d out=%s", code, output)
	}
}
