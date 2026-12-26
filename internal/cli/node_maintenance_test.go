package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestNodeMaintenanceVerbsKeepEvictionExplicit(t *testing.T) {
	previousInterval := drainWaitPollInterval
	drainWaitPollInterval = 5 * time.Millisecond
	t.Cleanup(func() { drainWaitPollInterval = previousInterval })

	var transitions, evictions, polls atomic.Int32
	var omitActive atomic.Bool
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /internal/nodes/node-1/policy":
			if len(r.TLS.PeerCertificates) != 1 || r.Header.Get("X-API-KEY") != "" {
				t.Error("desired policy must use operator mTLS")
			}
			_, _ = io.WriteString(w, `{"id":"node-1","incarnation":"boot-a","revision":7,"state":"ready","maxInstances":8,"maxSnapshots":32}`)
		case "POST /internal/nodes/node-1/drain":
			if len(r.TLS.PeerCertificates) != 1 || r.Header.Get("X-API-KEY") != "" {
				t.Error("policy drain must use operator mTLS")
			}
			transitions.Add(1)
			var body nodePolicyActionBody
			d := json.NewDecoder(r.Body)
			d.DisallowUnknownFields()
			if d.Decode(&body) != nil || body.Incarnation != "boot-a" || body.ExpectedRevision != 7 {
				t.Errorf("policy transition did not pin the observed owner and revision: %+v", body)
			}
			w.WriteHeader(http.StatusNoContent)
		case "POST /v2/nodes/node-1/drain":
			if len(r.TLS.PeerCertificates) != 0 || r.Header.Get("X-API-KEY") != "ops-management-secret" {
				t.Error("evacuation must use the management key")
			}
			var body activeDrainRequest
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Count != 1 || body.DryRun {
				t.Errorf("unexpected active drain request: %+v", body)
			}
			evictions.Add(1)
			_, _ = io.WriteString(w, `{"nodeId":"node-1","status":"completed","terminated":2,"remaining":0}`)
		case "GET /internal/nodes":
			if len(r.TLS.PeerCertificates) != 1 || r.Header.Get("X-API-KEY") != "" {
				t.Error("drain observation must use operator mTLS")
			}
			switch n := polls.Add(1); {
			case omitActive.Load() || n == 1:
				_, _ = io.WriteString(w, `[{"id":"node-1","incarnation":"boot-a","state":"draining","leaseFresh":true,"policyApplied":true}]`)
			case n == 2:
				_, _ = io.WriteString(w, `[{"id":"node-1","incarnation":"boot-a","state":"draining","leaseFresh":true,"activeInstances":0,"policyApplied":false}]`)
			default:
				_, _ = io.WriteString(w, `[{"id":"node-1","incarnation":"boot-a","state":"draining","leaseFresh":true,"activeInstances":0,"policyApplied":true}]`)
			}
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	exit, env, _ := h.runJSON("node", "cordon", "node-1", "--reason", "maintenance")
	if exit != 0 || env["command"] != "node cordon" || env["data"].(map[string]any)["state"] != "draining" || transitions.Load() != 1 || evictions.Load() != 0 || polls.Load() != 0 {
		t.Fatalf("cordon must change policy without evicting or waiting: exit=%d env=%v", exit, env)
	}

	exit, env, _ = h.runJSON("node", "evacuate", "node-1")
	if exit != 0 || env["command"] != "node evacuate" || env["data"].(map[string]any)["terminated"] != float64(2) || transitions.Load() != 1 || evictions.Load() != 1 || polls.Load() != 0 {
		t.Fatalf("evacuate did not dispatch active drain on the operator profile: exit=%d env=%v", exit, env)
	}

	exit, env, _ = h.runJSON("node", "quiesce", "node-1", "--wait-timeout", "2s")
	if exit != 0 || env["command"] != "node quiesce" || env["data"].(map[string]any)["drained"] != true || transitions.Load() != 2 || evictions.Load() != 1 || polls.Load() != 3 {
		t.Fatalf("quiesce did not wait for a policy ACK and an observed zero without evicting: exit=%d polls=%d env=%v", exit, polls.Load(), env)
	}

	omitActive.Store(true)
	exit, env, _ = h.runJSON("node", "quiesce", "node-1", "--wait-timeout", "60ms")
	if exit != 8 || env["error"].(map[string]any)["code"] != "drain_wait_timeout" || env["data"].(map[string]any)["drained"] != false {
		t.Fatalf("quiesce treated a missing active count as zero: exit=%d env=%v", exit, env)
	}
}
