package controlstreams

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/qos"
)

func TestTemplateQoSTypedValidation(t *testing.T) {
	good := TemplateQoSPolicy{TemplateID: "bar.v1", QoS: qos.WorkloadQoS{DriveRateLimit: &qos.TokenBucketLimit{OpsPerSec: 100}}}
	many := make([]TemplateQoSPolicy, 4097)
	for i := range many {
		many[i] = TemplateQoSPolicy{TemplateID: fmt.Sprintf("template-%d", i), QoS: good.QoS}
	}
	validate := func(list []TemplateQoSPolicy) error {
		return ValidatePolicy(PolicyBundle{SchemaVersion: 1, ClusterID: "cluster", Revision: 1,
			Scope: PolicyScope{Kind: ScopeCluster}, Governance: &GovernancePolicy{TemplateQoS: list}})
	}
	for _, tc := range []struct {
		name string
		list []TemplateQoSPolicy
	}{
		{"count", many},
		{"duplicate", []TemplateQoSPolicy{good, good}},
		{"path", []TemplateQoSPolicy{{TemplateID: "foo-dir/bar.v1", QoS: good.QoS}}},
		{"empty", []TemplateQoSPolicy{{TemplateID: "foo-dir"}}},
		{"zero nested", []TemplateQoSPolicy{{TemplateID: "foo-dir", QoS: qos.WorkloadQoS{NetworkConnLimit: &egress.ConnLimit{}}}}},
		{"burst without rate", []TemplateQoSPolicy{{TemplateID: "foo-dir", QoS: qos.WorkloadQoS{DriveRateLimit: &qos.TokenBucketLimit{OpsBurst: 50}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validate(tc.list); err == nil {
				t.Fatal("invalid typed policy accepted")
			}
		})
	}
	for _, valid := range [][]TemplateQoSPolicy{nil, {}, {good}, many[:4096]} {
		if err := validate(valid); err != nil {
			t.Fatalf("valid policy rejected: %v", err)
		}
	}
}

func TestTemplateQoSWireRejectsMalformedLimits(t *testing.T) {
	for _, list := range []string{
		`null`,
		`[{"templateId":"bar.v1","qos":null}]`,
		`[{"templateId":"bar.v1","qos":{"driveRateLimit":null}}]`,
		`[{"templateId":"bar.v1","qos":{"networkRateLimit":{"rx":null}}}]`,
		`[{"templateId":"bar.v1","qos":{"driveRateLimit":{"opsPerSec":null}}}]`,
		`[{"templateId":"bar.v1","qos":{"driveRateLimit":{"opsPerSec":100,"opsPerSec":50}}}]`,
		`[{"templateId":"bar.v1","qos":{"driveRateLimit":{"opsPerSec":100,"futureRate":50}}}]`,
	} {
		raw := []byte(`{"governance":{"templateQoS":` + list + `}}`)
		for _, strict := range []bool{true, false} {
			if _, err := DecodePolicy(raw, strict); err == nil {
				t.Errorf("accepted malformed QoS (strict=%t): %s", strict, list)
			}
		}
	}
}

func TestTemplateQoSCanonicalIngress(t *testing.T) {
	const entry = `{"templateId":"bar.v1","qos":{"driveRateLimit":{"opsPerSec":50}}}`
	for _, list := range []string{
		`"TemplateQoS":[` + entry + `]`,
		`"templateQoS":[{"TemplateID":"bar.v1","qos":{}}]`,
		`"templateQoS":[{"templateId":"bar.v1","QoS":{}}]`,
		`"templateQoS":[{"templateId":"bar.v1","qo\u017f":{}}]`,
		`"templateQoS":[{"templateId":"bar.v1","qos":{},"QOS":{}}]`,
		`"templateQoS":[],"templateQoS":[]`,
	} {
		if _, err := DecodePolicy([]byte(`{"governance":{`+list+`}}`), true); err == nil {
			t.Errorf("accepted noncanonical or duplicate fields: %s", list)
		}
	}
	raw := []byte(`{"scope":{"kind":"canary","selector":{"TemplateQoS":"blue"}},"governance":{"templateQoS":[` + entry + `]}}`)
	if _, err := DecodePolicy(raw, true); err != nil {
		t.Fatal(err)
	}
}

func TestTemplateQoSOverlayReplacesClearsAndDetachesLimits(t *testing.T) {
	h := make(Heads)
	for i, raw := range []string{
		`{"scope":{"kind":"cluster"},"governance":{"templateQoS":[{"templateId":"foo-dir","qos":{"driveRateLimit":{"opsPerSec":100}}}]}}`,
		`{"scope":{"kind":"canary","selector":{"stage":"beta"}},"governance":{"templateQoS":[{"templateId":"bar.v1","qos":{"networkRateLimit":{"rx":{"opsPerSec":50}},"networkConnLimit":{"maxConcurrentConns":32}}}]}}`,
		`{"scope":{"kind":"node","nodeId":"inherits"},"governance":{"maxInstances":4}}`,
		`{"scope":{"kind":"node","nodeId":"clears"},"governance":{"templateQoS":[]}}`,
	} {
		p, err := DecodePolicy([]byte(raw), true)
		if err != nil {
			t.Fatal(err)
		}
		p.SchemaVersion, p.ClusterID, p.Revision = 1, "cluster", uint64(i+1)
		if err := ValidatePolicy(p); err != nil {
			t.Fatal(err)
		}
		h.Put(p)
	}
	beta := map[string]string{"stage": "beta"}
	if cluster := h.Effective("inherits", nil).Governance.TemplateQoS; len(cluster) != 1 || cluster[0].TemplateID != "foo-dir" {
		t.Fatalf("nonmatching node did not inherit cluster limits: %+v", cluster)
	}
	first := h.Effective("inherits", beta).Governance.TemplateQoS
	if len(first) != 1 || first[0].TemplateID != "bar.v1" {
		t.Fatalf("canary did not replace the cluster list: %+v", first)
	}
	first[0].TemplateID = "changed"
	first[0].QoS.NetworkRateLimit.RX.OpsPerSec = 80
	first[0].QoS.NetworkConnLimit.MaxConcurrentConns = 48
	if got := h.Effective("inherits", beta).Governance.TemplateQoS[0]; got.TemplateID != "bar.v1" || got.QoS.NetworkRateLimit.RX.OpsPerSec != 50 || got.QoS.NetworkConnLimit.MaxConcurrentConns != 32 {
		t.Fatalf("caller mutation leaked into policy head: %+v", got)
	}
	for _, tc := range []struct {
		p       PolicyBundle
		cleared bool
	}{
		{h.Effective("clears", beta), true},
		{PolicyBundle{Governance: &GovernancePolicy{}}, false},
	} {
		wire, err := json.Marshal(tc.p)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodePolicy(wire, false)
		if err != nil || (got.Governance.TemplateQoS != nil) != tc.cleared || len(got.Governance.TemplateQoS) != 0 || bytes.Contains(wire, []byte(`"templateQoS":[]`)) != tc.cleared {
			t.Fatalf("lost clear/inherit distinction: %s (%v)", wire, err)
		}
	}
}
