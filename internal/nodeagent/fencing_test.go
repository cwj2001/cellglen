package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

type startupDisposition struct {
	clean, started bool
	stage          string
}

func (e startupDisposition) Error() string         { return "private startup diagnostic" }
func (e startupDisposition) CleanupComplete() bool { return e.clean }
func (e startupDisposition) NativeStarted() bool   { return e.started }
func (e startupDisposition) StartupStage() string  { return e.stage }

type startupProbe struct {
	worker.Engine
	err      error
	attempts atomic.Int32
}

func (e *startupProbe) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	e.attempts.Add(1)
	return core.LifecycleResult{}, e.err
}

type retainedRestoreProbe struct {
	worker.Engine
	attempts int
}

func (e *retainedRestoreProbe) Restore(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot) (core.LifecycleResult, error) {
	e.attempts++
	result, err := e.Engine.Restore(ctx, i, s, snap)
	if err != nil {
		return result, err
	}
	return result, startupDisposition{clean: false, started: true, stage: "envd health"}
}

func TestRetainedRestoreRemainsUnknownAndExplicitlyDeletable(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		source, err := s.Create(ctx, h.request())
		mustOK(t, err)
		snap, err := s.Capture(ctx, source.ID, "retained-restore")
		mustOK(t, err)
		probe := &retainedRestoreProbe{Engine: h.engine}
		h.agent.engine = probe
		q := h.request()
		restored, err := s.RestoreSandbox(ctx, snap.ID, q)
		requirePending(t, err)
		var disposition *Error
		if !errors.As(err, &disposition) || !disposition.Started || restored.ID != q.ID {
			t.Fatalf("retained execution identity lost: %+v %v", restored, err)
		}
		_, phase, err := h.agent.journal.instance(q.ID)
		mustOK(t, err)
		if phase != "starting" || len(h.agent.reservedPorts[q.ID]) == 0 {
			t.Fatal("retained restore lost binding or admission")
		}
		report, err := s.Reconcile(ctx, "")
		mustOK(t, err)
		if len(report.Unknown) != 1 || report.Unknown[0].Entity != q.ID || report.Unknown[0].Reason != "completion_witness_missing_or_invalid" {
			t.Fatalf("unwitnessed execution falsely reconciled: %+v", report)
		}
		_, err = s.RestoreSandbox(ctx, snap.ID, q)
		requirePending(t, err)
		if probe.attempts != 1 {
			t.Fatal("unknown restore replayed native execution")
		}
		mustOK(t, s.Remove(ctx, q.ID))
		_, phase, err = h.agent.journal.instance(q.ID)
		mustOK(t, err)
		if phase != "removed" || len(h.agent.reservedPorts[q.ID]) != 0 {
			t.Fatal("explicit delete did not settle retained binding/admission")
		}
		h.engine.mu.Lock()
		_, live := h.engine.live[q.ID]
		h.engine.mu.Unlock()
		if live {
			t.Fatal("explicit delete left retained guest running")
		}
		mustOK(t, s.Remove(ctx, source.ID))
		mustOK(t, s.RemoveSnapshot(ctx, snap.ID))
	})
}
func TestStartupDispositionPreservesPortResponsibility(t *testing.T) {
	for _, clean := range []bool{true, false} {
		t.Run(map[bool]string{true: "proved-clean", false: "unknown"}[clean], func(t *testing.T) {
			testServices(t, func(t *testing.T, h *harness, s Service) {
				probe := &startupProbe{Engine: h.engine, err: startupDisposition{clean: clean, started: false, stage: "envd health"}}
				h.agent.engine = probe
				q := h.request()
				_, e := s.Create(context.Background(), q)
				var nodeErr *Error
				if !errors.As(e, &nodeErr) || nodeErr.Cleaned != clean || nodeErr.Started {
					t.Fatal("typed startup disposition weakened")
				}
				if nodeErr.StartupStage != "envd health" || !strings.Contains(nodeErr.Error(), "envd health") || strings.Contains(nodeErr.Error(), "private startup diagnostic") {
					t.Fatal("safe startup stage was lost or private cause disclosed")
				}
				_, e = s.Create(context.Background(), q)
				if e == nil || probe.attempts.Load() != 1 {
					t.Fatal("refusal replay reran startup")
				}
				h.agent.engine = h.engine
				replacement, e := s.Create(context.Background(), h.request())
				mustOK(t, e)
				h.agent.mu.Lock()
				failed, _, err := h.agent.journal.instance(q.ID)
				reserved := len(h.agent.reservedPorts[q.ID])
				freeSet := make(map[int]bool, len(h.agent.freePorts))
				for _, p := range h.agent.freePorts {
					freeSet[p] = true
				}
				h.agent.mu.Unlock()
				mustOK(t, err)
				if clean {
					if reserved != 0 {
						t.Fatal("proved clean startup retained port")
					}
					for _, m := range failed.Ports {
						if !freeSet[m.HostPort] && !sameTestPorts(replacement, failed) {
							t.Fatal("proved clean startup did not return port to free pool")
						}
					}
				}
				if !clean && (reserved == 0 || sameTestPorts(replacement, failed)) {
					t.Fatal("unknown startup released port")
				}
			})
		})
	}
}
func TestManagedCancellationTombstoneFencesLateCreateAndCapture(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		q := h.request()
		mustOK(t, s.Remove(context.Background(), q.ID))
		_, e := s.Create(context.Background(), q)
		if e == nil {
			t.Fatal("late create escaped cancellation")
		}
		i, e := s.Create(context.Background(), h.request())
		mustOK(t, e)
		id, e := h.agent.newID(true)
		mustOK(t, e)
		mustOK(t, s.RemoveSnapshot(context.Background(), id))
		_, e = s.Capture(context.Background(), i.ID, id)
		if e == nil {
			t.Fatal("late capture escaped cancellation")
		}
		if e = s.Remove(context.Background(), "legacy-unbound"); !errors.Is(e, ErrNotFound) {
			t.Fatal("unidentified legacy name acquired ownership")
		}
	})
}

func TestReadOnlyDiscoveryAndExactMTLSOwnerFence(t *testing.T) {
	h := protocolHarness(t)
	ctx := context.Background()
	discovery := h.client.cfg
	discovery.Incarnation = ""
	client, e := NewClient(discovery)
	mustOK(t, e)
	defer client.Close()
	info, e := client.Info(ctx)
	mustOK(t, e)
	if info.Owner.Incarnation != h.agent.Incarnation() {
		t.Fatal("readonly discovery omitted actual lifetime")
	}
	_, e = client.Create(ctx, h.request())
	if !NotAccepted(e) {
		t.Fatal("unpinned discovery transport mutated node")
	}
	sid := h.request().ID
	request, _ := http.NewRequest(http.MethodGet, h.server.URL+"/v1/executions/"+sid+"/files", nil)
	headers(request, h.cfg.ID, "", h.cfg.ClusterID, 0)
	request.Header.Set("E2b-Sandbox-Id", sid)
	request.Header.Set("E2b-Sandbox-Port", "49983")
	request.Header.Set("X-Access-Token", randomID())
	response, e := client.http.Do(request)
	mustOK(t, e)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatal("readonly discovery identity reached data gate")
	}
	for _, change := range []func(*ClientConfig){
		func(c *ClientConfig) { c.NodeID = "wrong-node" },
		func(c *ClientConfig) { c.Incarnation = "stale-birth" },
		func(c *ClientConfig) { c.ClusterID = "wrong-cluster" },
		func(c *ClientConfig) { c.Generation = 7 },
		func(c *ClientConfig) { c.ControllerIdentity = "foreign-role"; c.TLS = h.ca.identity(t, "foreign-role") },
		func(c *ClientConfig) { c.TLS = newCA(t).identity(t, "controller") },
	} {
		cfg := h.client.cfg
		change(&cfg)
		denied, e := NewClient(cfg)
		mustOK(t, e)
		_, e = denied.Create(ctx, h.request())
		denied.Close()
		if e == nil {
			t.Fatal("untrusted owner or certificate reached native effect")
		}
	}
	plain := h.client.cfg
	plain.Address = "http://127.0.0.1:80"
	if _, e = NewClient(plain); e == nil {
		t.Fatal("plaintext transport accepted")
	}
	if h.engine.starts != 0 {
		t.Fatal("denied request changed native state")
	}
}

func TestStartupStageHTTPDisclosureIsBoundedAndCauseFree(t *testing.T) {
	for _, test := range []struct{ name, stage, expected string }{
		{"controlled", "host listener readiness", "host listener readiness"},
		{"network", "network", "network"},
		{"retired hooks", "retired lifecycle hooks", "retired lifecycle hooks"},
		{"longest controlled", "storage bootstrap transaction", "storage bootstrap transaction"},
		{"unknown label", "private startup diagnostic", ""},
		{"network prefix", "network secret-token", ""},
		{"injected characters", "network\nsecret-token", ""},
		{"oversized", strings.Repeat("a", 97), ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := protocolHarness(t)
			h.agent.engine = &startupProbe{Engine: h.engine, err: startupDisposition{clean: true, stage: test.stage}}
			create := h.request()
			create.OperationID = "stage-disclosure"
			payload, err := json.Marshal(command{Operation: "create", Key: "create:" + create.OperationID, Create: &create})
			mustOK(t, err)
			request, err := http.NewRequest(http.MethodPost, h.server.URL+"/v1/commands", bytes.NewReader(payload))
			mustOK(t, err)
			headers(request, h.cfg.ID, h.agent.Incarnation(), h.cfg.ClusterID, 1)
			request.Header.Set("Content-Type", "application/json")
			result, err := h.client.http.Do(request)
			mustOK(t, err)
			body, err := io.ReadAll(io.LimitReader(result.Body, 1<<20))
			result.Body.Close()
			mustOK(t, err)
			if result.StatusCode != http.StatusOK {
				t.Fatalf("unexpected node protocol status: %d", result.StatusCode)
			}
			if bytes.Contains(body, []byte("private startup diagnostic")) || bytes.Contains(body, []byte("secret-token")) {
				t.Fatal("native private cause or invalid stage crossed HTTPS transport")
			}
			var out response
			mustOK(t, json.Unmarshal(body, &out))
			if out.StartupStage != test.expected || out.Code != "execution_failed" || out.Pending || out.NativeStarted || !out.CleanupConfirmed {
				t.Fatalf("safe stage changed or startup disposition weakened: %+v", out)
			}
			nodeErr := remoteError(out).(*Error)
			wantMessage := "execution node: execution_failed"
			if test.expected != "" {
				wantMessage += " (startup stage: " + test.expected + ")"
			}
			if nodeErr.StartupStage != test.expected || nodeErr.Error() != wantMessage {
				t.Fatalf("remote error = %q (stage %q), want %q", nodeErr.Error(), nodeErr.StartupStage, wantMessage)
			}
		})
	}
}
