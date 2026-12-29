//go:build linux

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/qos"
)

func postQoS(t *testing.T, f *controllerHTTPFixture, path, key, body string, status int) map[string]any {
	t.Helper()
	headers := map[string]string{"Content-Type": "application/json"}
	if key != "" {
		headers["Idempotency-Key"] = key
	}
	return f.request(f.public, http.MethodPost, path, body, headers, status)
}

func qosIntentBody(f *controllerHTTPFixture, key, fields string) string {
	return strings.Replace(asyncIntentBody(f, key), `"spec":{`, `"spec":{`+fields+`,`, 1)
}

func applyHTTPTemplateQoS(t *testing.T, f *controllerHTTPFixture, revision uint64, rate uint32) {
	t.Helper()
	node := f.app.router.nodes()[0]
	service := node.service.(interface {
		ApplyStreamPolicy(context.Context, controlstreams.PolicyBundle) error
	})
	if err := service.ApplyStreamPolicy(t.Context(), controlstreams.PolicyBundle{
		SchemaVersion: 1, ClusterID: f.app.cfg.ClusterID, Revision: revision, IssuedAt: time.Now().UTC(),
		Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: node.config.ID},
		Governance: &controlstreams.GovernancePolicy{TemplateQoS: []controlstreams.TemplateQoSPolicy{{
			TemplateID: f.app.cfg.TemplateID,
			QoS: qos.WorkloadQoS{
				DriveRateLimit:   &qos.TokenBucketLimit{OpsPerSec: 200},
				NetworkConnLimit: &egress.ConnLimit{NewConnsPerSecond: rate, NewConnsBurst: 4},
			},
		}}},
	}); err != nil {
		t.Fatal(err)
	}
}

func batchQoSResult(t *testing.T, result map[string]any) map[string]any {
	t.Helper()
	items, ok := result["results"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("expected one batch result: %v", result)
	}
	return items[0].(map[string]any)
}

func TestHTTPCreateQoSWideningDoesNotSpillOver(t *testing.T) {
	f, engine, boot := asyncHTTPFixture(t, "node-a", 4, 0, true, false)
	boot()
	applyHTTPTemplateQoS(t, f, 2, 10)
	f.app.templateMetadata = spawnAliasMetadata{}
	router := f.app.router
	node := router.nodes()[0]
	owner := core.ExecutionOwner{NodeID: "node-b", Incarnation: "birth-b", Generation: 1}
	other := &keyedCreateNode{e2bCompatMockService: &e2bCompatMockService{owner: owner, instances: make(map[string]core.Instance)}}
	alternate := &executionNode{
		config: node.config, info: node.info, heartbeat: node.heartbeat, service: other,
		seen: time.Now(), policyVersion: node.policyVersion, maxSnapshots: node.maxSnapshots, capabilityObserved: true,
	}
	alternate.config.ID, alternate.info.Owner = owner.NodeID, owner
	alternate.info.RouteTag = core.ExecutionRouteTag(owner.NodeID, owner.Incarnation, f.app.cfg.ClusterID)
	alternate.heartbeat.ID, alternate.heartbeat.Incarnation = owner.NodeID, owner.Incarnation
	alternate.info.Heartbeat = alternate.heartbeat
	if err := router.install(alternate); err != nil {
		t.Fatal(err)
	}
	if alternate.slot < 0 {
		t.Fatal("alternate must be eligible for fresh placement")
	}

	const widen = `"qos":{"networkConnLimit":{"newConnsPerSecond":11}}`
	const body = `{"templateID":"alias",` + widen + `}`
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"/sandboxes", body, 400},
		{"/v2/sandboxes?async=true", body, 400},
		{batchTestPath, `{"items":[{"op":"create","templateID":"alias",` + widen + `}]}`, 400},
		{"/v1/create-intents", qosIntentBody(f, "wide", widen), 400},
		{"/v1/create-intents?async=true", qosIntentBody(f, "wide-async", widen), 400},
	} {
		router.mu.Lock()
		router.next = uint64(node.slot)
		router.mu.Unlock()
		got := postQoS(t, f, tc.path, "", tc.body, tc.status)
		if tc.path == batchTestPath {
			if got["error_code"] != "qos_exceeds_policy" {
				t.Fatalf("batch lost QoS refusal: %v", got)
			}
			got = batchQoSResult(t, got)
			if got["status"] != float64(400) || got["sandboxID"] != nil || got["accessToken"] != nil {
				t.Fatalf("batch result was not an unaccepted item refusal: %v", got)
			}
		}
		if strings.HasPrefix(tc.path, "/v1/create-intents") {
			if got["acceptance"] != "unaccepted" || got["state"] != "not_accepted" || got["code"] != "qos_exceeds_policy" {
				t.Fatalf("intent refusal lost its evidence: %v", got)
			}
			requireIntentNoSandbox(t, got)
		}
		if got["error_code"] != "qos_exceeds_policy" {
			t.Fatalf("%s: QoS refusal lost its error code: %v", tc.path, got)
		}
	}
	if other.calls.Load() != 0 || len(engine.entered) != 0 {
		t.Fatalf("disallowed override executed: alternate=%d original=%d", other.calls.Load(), len(engine.entered))
	}
}

type unavailableHostQoSHTTPWorker struct{ *controllerStateEngine }

func (unavailableHostQoSHTTPWorker) HostQoS() (qos.WorkloadQoS, error) {
	return qos.WorkloadQoS{}, errors.New("host policy unreadable")
}

func TestHTTPCreateIntentQoSPolicyUnavailableIsProvenUnaccepted(t *testing.T) {
	cfg, state := newJournalHTTPNode(t, "test", 10)
	cfg.PortMin, cfg.PortMax = 41000, 41000
	f := newJournalHTTPFixture(t, cfg, unavailableHostQoSHTTPWorker{state}, true, httptest.NewServer)
	for _, suffix := range []string{"", "?async=true"} {
		body := qosIntentBody(f, "unavailable", `"qos":{"driveRateLimit":{"opsPerSec":100}}`)
		got := postQoS(t, f, "/v1/create-intents"+suffix, "", body, http.StatusServiceUnavailable)
		if got["acceptance"] != "unaccepted" || got["state"] != "not_accepted" || got["code"] != "qos_policy_unavailable" {
			t.Fatalf("policy failure lost the refusal disposition: %v", got)
		}
		requireIntentNoSandbox(t, got)
		lookup := f.request(f.public, http.MethodGet, "/v1/create-intents/"+got["descriptor"].(string), "", nil, http.StatusNotFound)
		if lookup["acceptance"] != "unaccepted" || lookup["state"] != "not_accepted" {
			t.Fatalf("policy failure left durable acceptance: %v", lookup)
		}
		requireIntentNoSandbox(t, lookup)
	}
}

func TestHTTPMixedBatchKeepsQoSRefusalPerItem(t *testing.T) {
	f, _, boot := asyncHTTPFixture(t, "node-a", 4, 0, true, false)
	boot()
	applyHTTPTemplateQoS(t, f, 2, 10)
	body := `{"items":[{"op":"create","templateID":"test","qos":{"driveRateLimit":{"opsPerSec":201}}},{"op":"create","templateID":"test"}]}`
	got := postQoS(t, f, batchTestPath, "", body, 200)
	items := got["results"].([]any)
	rejected, accepted := items[0].(map[string]any), items[1].(map[string]any)
	if rejected["status"] != float64(400) || rejected["error_code"] != qosExceedsPolicy || accepted["status"] != float64(201) || accepted["sandboxID"] == nil {
		t.Fatalf("lost partial batch outcome: %v", got)
	}
}

func TestHTTPCreateQoSTighteningAndAcceptedReplay(t *testing.T) {
	f, engine, boot := asyncHTTPFixture(t, "node-a", 4, 0, true, false)
	boot()
	applyHTTPTemplateQoS(t, f, 2, 10)
	node := f.app.router.nodes()[0]
	service := node.service
	lost := &lostCreateReply{Service: service, err: io.ErrUnexpectedEOF, before: func(q nodeagent.CreateRequest) {
		entry := f.app.idempotency.entries["ordinary"]
		if entry.sandboxID != q.ID || entry.operationID != q.OperationID {
			t.Error("create dispatched before binding its idempotency key")
		}
	}}
	node.service = lost
	// This override tightens rate without an explicit burst, so the node must
	// clamp the derived burst under 4 rather than reject it or alter the intent.
	const override = `"qos":{"networkConnLimit":{"newConnsPerSecond":5}}`
	const body = `{` + override + `}`
	postQoS(t, f, "/sandboxes", "ordinary", body, 502) // Lost after durable acceptance.
	node.service = service
	intent := qosIntentBody(f, "intent", override)
	created := postQoS(t, f, "/v1/create-intents", "", intent, 201)
	const batch = `{"items":[{"op":"create","templateID":"test",` + override + `}]}`
	item := batchQoSResult(t, postQoS(t, f, batchTestPath, "batch", batch, 200))
	for _, id := range []string{lost.first.ID, created["sandboxID"].(string), item["sandboxID"].(string)} {
		instance, err := f.app.owned(t.Context(), id)
		if err != nil || instance.QoS == nil || instance.QoS.DriveRateLimit != nil || instance.QoS.NetworkConnLimit == nil ||
			*instance.QoS.NetworkConnLimit != (egress.ConnLimit{NewConnsPerSecond: 5}) {
			t.Fatalf("%s: admitted override was lost or merged with the policy: QoS=%+v err=%v", id, instance.QoS, err)
		}
	}

	applyHTTPTemplateQoS(t, f, 3, 2)
	if got := postQoS(t, f, "/v2/sandboxes", "ordinary", body, 201); got["sandboxID"] != lost.first.ID {
		t.Fatalf("controller replay lost the operation after a policy change: %v", got)
	}
	if got := postQoS(t, f, "/v1/create-intents", "", intent, 201); got["descriptor"] != created["descriptor"] || got["sandboxID"] != created["sandboxID"] {
		t.Fatalf("intent replay lost acceptance after a policy change: %v", got)
	}
	if got := batchQoSResult(t, postQoS(t, f, batchTestPath, "batch", batch, 200)); got["sandboxID"] != item["sandboxID"] {
		t.Fatalf("batch replay lost acceptance after a policy change: %v", got)
	}
	postQoS(t, f, "/v1/create-intents", "", strings.Replace(intent, `"newConnsPerSecond":5`, `"newConnsPerSecond":1`, 1), 409)
	if got := postQoS(t, f, "/v2/sandboxes", "fresh", body, 400); got["error_code"] != "qos_exceeds_policy" || len(engine.entered) != 3 {
		t.Fatalf("changed policy did not distinguish new admission from accepted replay: %v, starts=%d", got, len(engine.entered))
	}
	// A proven fresh refusal does not bind the key. Explicit zero inherits.
	postQoS(t, f, "/v2/sandboxes", "fresh", `{"qos":{"networkConnLimit":{"newConnsPerSecond":0}}}`, 201)
}

func TestHTTPCreateQoSStrictJSON(t *testing.T) {
	f, engine, boot := asyncHTTPFixture(t, "node-a", 4, 0, false, false)
	boot()
	for _, fields := range []string{
		`"qos":null`,
		`"qos":[]`,
		`"QoS":{}`,
		`"qos":{},"qos":{}`,
		`"qos":{"networkRateLimit":null}`,
		`"qos":{"networkRateLimit":{"rx":null}}`,
		`"qos":{"networkRateLimit":{"rx":{"opsPerSec":10,"opsPerSec":20}}}`,
		`"qos":{"networkConnLimit":{"newConnsPerSecond":null}}`,
		`"qos":{"networkConnLimit":{"NewConnsPerSecond":1}}`,
		`"qos":{"driveRateLimit":{"opsPerSec":10,"typo":0}}`,
		`"qos":{"driveRateLimit":{"burstBytes":1}}`,
	} {
		postQoS(t, f, "/sandboxes", "", `{`+fields+`}`, 400)
		postQoS(t, f, "/v1/create-intents", "", qosIntentBody(f, "invalid", fields), 400)
		// A malformed override must block even a sibling operation before fanout.
		postQoS(t, f, batchTestPath, "", `{"items":[{"op":"create","templateID":"test"},{"op":"create","templateID":"test",`+fields+`}]}`, 400)
	}
	if len(engine.entered) != 0 {
		t.Fatal("invalid QoS reached native creation")
	}
}

func TestHTTPCreateQoSSnapshotRestoreRejectsOverridesBeforeDispatch(t *testing.T) {
	f, _, boot := asyncHTTPFixture(t, "node-a", 3, 0, false, false)
	boot()
	created := postQoS(t, f, "/sandboxes", "", `{}`, 201)
	node := f.app.router.nodes()[0]
	service := node.service
	snapshot, err := service.Capture(t.Context(), created["sandboxID"].(string), "")
	if err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf(`{"templateID":%q`, snapshot.ID)
	missingOwnerTag := core.ExecutionRouteTag("missing", "inc-missing", f.app.cfg.ClusterID)
	missing, err := core.NewExecutionID(missingOwnerTag, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, path := range []string{"/sandboxes", "/v2/sandboxes"} {
		// A QoS error wins even when placement could not resolve the owner.
		postQoS(t, f, path, "", fmt.Sprintf(`{"templateID":%q,"qos":{}}`, missing), 400)
		key := fmt.Sprintf("restore-%d", i)
		restore := &lostRestoreReply{Service: service}
		node.service = restore
		for _, override := range []string{`null`, `[]`, `{}`, `{"networkConnLimit":{"newConnsPerSecond":5}}`} {
			postQoS(t, f, path, key, prefix+`,"qos":`+override+`}`, 400)
		}
		if restore.calls != 0 {
			t.Fatalf("%s dispatched a restore with a QoS override", path)
		}
		node.service = service
		postQoS(t, f, path, key, prefix+`}`, 201) // Refused overrides did not bind the key.
	}
}
