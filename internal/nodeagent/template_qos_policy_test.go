package nodeagent

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/qos"
)

func TestTemplateQoSRuntimeCommitsWithLKGAndSurvivesLocalReload(t *testing.T) {
	h := streamHarness(t)
	h.start()
	ctx := t.Context()
	a := h.agent
	const template = "bar.v1"
	revision := func(rev uint64, rate uint64) controlstreams.PolicyBundle {
		p := runtimeRevision(a, rev)
		p.Governance = &controlstreams.GovernancePolicy{TemplateQoS: []controlstreams.TemplateQoSPolicy{{
			TemplateID: template, QoS: qos.WorkloadQoS{DriveRateLimit: &qos.TokenBucketLimit{OpsPerSec: rate}},
		}}}
		return p
	}
	assertRate := func(a *Agent, want uint64) {
		t.Helper()
		got := a.templateQoS(template).DriveRateLimit
		if got == nil || got.OpsPerSec != want || a.templateQoS("missing") != (qos.WorkloadQoS{}) {
			t.Fatalf("incorrect per-template QoS: %+v, want %d ops/s", got, want)
		}
	}
	first := revision(1, 50)
	mustOK(t, a.applyStreamPolicy(first))
	// The local service passes typed values, unlike the remote command codec.
	// Changing a caller-owned value cannot enlarge the installed ceiling.
	first.Governance.TemplateQoS[0].QoS.DriveRateLimit.OpsPerSec = 900
	assertRate(a, 50)

	file := filepath.Join(a.cfg.LKGDir, policyFile)
	before, err := os.ReadFile(file)
	mustOK(t, err)
	if err := h.client.ApplyStreamPolicy(ctx, revision(2, 0)); err == nil {
		t.Fatal("accepted an empty template throttle")
	}
	block := filepath.Join(a.cfg.LKGDir, "."+policyFile+".tmp")
	mustOK(t, os.Mkdir(block, 0700))
	if err := a.applyStreamPolicy(revision(2, 25)); err == nil || err.Error() != "lkg_unavailable" {
		t.Fatalf("expected persistence to abort the prepared policy, got %v", err)
	}
	mustOK(t, os.Remove(block))
	after, err := os.ReadFile(file)
	mustOK(t, err)
	if !bytes.Equal(before, after) || a.streams.revision() != 1 {
		t.Fatal("failed update changed LKG or the applied stream cursor")
	}
	assertRate(a, 50)

	local := a.cfg
	local.MaxAsyncQueued = 17
	mustOK(t, a.ReloadLocalPolicy(local))
	if a.maxAsyncQueued() != 17 || a.streams.revision() != 1 {
		t.Fatal("local reload did not update local limits independently of the stream cursor")
	}
	assertRate(a, 50)
	h.stop()
	h.start()
	a = h.agent
	assertRate(a, 50)
	clear := revision(2, 25)
	clear.Governance.TemplateQoS = []controlstreams.TemplateQoSPolicy{}
	mustOK(t, h.client.ApplyStreamPolicy(ctx, clear))
	if a.templateQoS(template) != (qos.WorkloadQoS{}) {
		t.Fatal("explicit clear left the old runtime ceiling enabled")
	}
	h.stop()
	h.start()
	if h.agent.templateQoS(template) != (qos.WorkloadQoS{}) || h.agent.streams.revision() != 2 {
		t.Fatal("node restart reverted the clear")
	}
}

func TestStreamPolicyRPCSizeIncludesCommandEnvelope(t *testing.T) {
	p := controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: "cluster", Revision: 8,
		IssuedAt: time.Unix(1, 123456789).UTC(), Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: "node"},
		Governance: &controlstreams.GovernancePolicy{TemplateQoS: []controlstreams.TemplateQoSPolicy{}},
		DataPlane:  &controlstreams.DataPlanePolicy{AllowedWebSocketOrigins: []string{""}},
	}
	wire, err := json.Marshal(streamPolicyCommand(p))
	mustOK(t, err)
	p.DataPlane.AllowedWebSocketOrigins[0] = strings.Repeat("a", controlstreams.MaxBytes-len(wire))
	mustOK(t, ValidateStreamPolicyRPCSize(p))
	p.DataPlane.AllowedWebSocketOrigins[0] += "a"
	if err := ValidateStreamPolicyRPCSize(p); err == nil {
		t.Fatal("accepted a command one byte over the body limit")
	}
}
