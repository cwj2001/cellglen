package server

import (
	"bytes"
	"encoding/json"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestCreateEgressSelectors(t *testing.T) {
	for _, body := range []string{
		`{}`, `{"allow_internet_access":false}`, `{"allow_internet_access":true}`, `{"allowInternetAccess":false}`,
		`{"network":{}}`, `{"network":{"allowOut":["203.0.113.1","2001:db8::/32"],"denyOut":["0.0.0.0/0"]}}`,
		`{"allow_internet_access":false,"network":{"allowOut":["203.0.113.1"]}}`,
		`{"network":{"allowPublicTraffic":false,"allowOut":["198.18.47.2"]}}`,
		`{"network":{"allowOut":["example.com","*.cdn.example.com"],"denyOut":["blocked.cdn.example.com"]}}`,
		`{"egress":{"mode":"deny"}}`,
		`{"egress":{"mode":"allowlist","domains":[{"domain":"api.example.com","protocol":"tcp","ports":[[443,443]]}]}}`,
	} {
		var request createRequest
		if err := json.Unmarshal([]byte(body), &request); err != nil {
			t.Fatalf("supported selector %s: %v", body, err)
		}
	}
	for _, body := range []string{
		`{"allow_internet_access":null}`, `{"network":null}`, `{"network":{"allowOut":["*.com"]}}`,
		`{"network":{"allowOut":["*"]}}`, `{"network":{"allowOut":["localhost"]}}`,
		`{"network":{"allowOut":["https://203.0.113.1"]}}`, `{"network":{"allowOut":["https://example.com"]}}`,
		`{"network":{"allowOut":["example.com:443"]}}`,
		`{"network":{"allowOut":["203.0.113.0/33"]}}`,
		`{"network":{"allowPublicTraffic":true}}`, `{"network":{"egressProxy":{}}}`,
		`{"network":{"rules":[]}}`, `{"network":{"maskRequestHost":true}}`, `{"network":{"httpsPorts":[443]}}`,
		`{"network":{"allowOut":[],"allowOut":["203.0.113.1"]}}`,
		`{"allow_internet_access":false,"allow_internet_access":true}`, `{"Network":{}}`,
		`{"allowInternetAccess":false,"allow_internet_access":false}`, `{"allowInternetAccess":null}`,
		`{"egress":{"mode":"deny"},"allow_internet_access":false}`,
		`{"egress":{"mode":"deny","domains":[{"domain":"api.example.com","protocol":"tcp","ports":[[443,443]]}]}}`,
	} {
		var request createRequest
		if json.Unmarshal([]byte(body), &request) == nil {
			t.Fatalf("unsupported or ambiguous selector accepted: %s", body)
		}
	}
}
func TestPrivateTrafficAssertionRetainsDataAuthorization(t *testing.T) {
	f := newControllerHTTPFixture(t)
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","envVars":{"PRIVATE":"retained"},"network":{"allowPublicTraffic":false}}`, nil, 201)
	foreign := f.create(201)
	id := created["sandboxID"].(string)
	headers := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "49983", "X-Access-Token": created["envdAccessToken"].(string)}
	f.request(f.public, "POST", "/files?path=private-selector", "private", headers, 204)
	delete(headers, "X-Access-Token")
	f.request(f.public, "GET", "/files?path=private-selector", "", headers, 401)
	headers["X-Access-Token"] = foreign["envdAccessToken"].(string)
	f.request(f.public, "GET", "/files?path=private-selector", "", headers, 401)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	f.request(f.public, "DELETE", "/sandboxes/"+foreign["sandboxID"].(string), "", nil, 204)
}

func TestEffectiveEgressProjection(t *testing.T) {
	captured, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	projected := effectiveEgress(captured)
	if projected["digest"] != captured.Digest || projected["version"] != captured.Version {
		t.Fatal("effective identity lost")
	}
	for _, private := range []string{"request", "infrastructure", "protectedAllow", "domainProtectedAllow", "ceilingDigest", "domains", "domainDeny"} {
		if _, ok := projected[private]; ok {
			t.Fatalf("private or absent numeric policy field leaked: %s", private)
		}
	}

	// Domain-bearing captures expose canonical domains and domainDeny without leaking private fields.
	domCeiling := egress.Ceiling{
		Version:    1,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		Domains: []egress.DomainRule{
			{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
		ProtectedAllow: []egress.Rule{
			{CIDR: netip.MustParsePrefix("10.42.7.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
	}
	yes := true
	domCaptured, err := egress.Resolve(domCeiling, egress.Request{Internet: &yes, DenyDomains: []string{"blocked.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	domProjected := effectiveEgress(domCaptured)
	if _, ok := domProjected["domains"]; !ok {
		t.Fatal("domain capture omitted public domains projection")
	}
	if _, ok := domProjected["domainDeny"]; !ok {
		t.Fatal("domain capture omitted public domainDeny projection")
	}
	for _, private := range []string{"request", "infrastructure", "protectedAllow", "domainProtectedAllow", "ceilingDigest"} {
		if _, ok := domProjected[private]; ok {
			t.Fatalf("private domain policy declaration leaked: %s", private)
		}
	}
}

func TestCreateEgressDecodePrecedesUnavailablePlacement(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	router.byID["node-a"] = &executionNode{
		config:             core.NodeConfig{ID: "node-a", TemplateID: "base"},
		capabilityObserved: true,
	}
	gateway := &sandboxGateway{
		cfg:    Config{TemplateID: "base", DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60, ManagementBodyTimeoutSeconds: 2},
		router: router,
	}
	server := httptest.NewServer(gateway.managementInput(gateway.create))
	defer server.Close()
	for _, extra := range []string{
		`"network":{"allowOut":["*.com"]}`,
		`"network":{"allowOut":["https://example.com"]}`,
		`"network":{"allowPublicTraffic":true}`,
		`"network":{"allowPublicTraffic":null}`,
		`"network":{"allowPublicTraffic":"false"}`,
		`"network":{"AllowPublicTraffic":false}`,
		`"network":{"allowPublicTraffic":false,"allowPublicTraffic":false}`,
		`"network":{"allowPublicTraffic":false,"egressProxy":{}}`,
		`"network":{"egressProxy":{}}`,
		`"network":{"allowOut":["203.0.113.0/33"]}`,
	} {
		response, err := server.Client().Post(server.URL, "application/json", strings.NewReader(`{"templateID":"base","storageMode":"none",`+extra+`}`))
		if err != nil {
			t.Fatal(err)
		}
		var failure struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		err = json.NewDecoder(response.Body).Decode(&failure)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusBadRequest || failure.Code != 400 || failure.Message != "invalid creation request" {
			t.Fatalf("unsupported network input reached placement or a later policy check: extra=%s status=%d error=%v body=%+v", extra, response.StatusCode, err, failure)
		}
	}
	// These are valid N1 selectors. With zero available nodes they reach
	// placement and return capacity/unavailability, not an unsupported-input 400.
	for _, extra := range []string{
		`"allow_internet_access":true`,
		`"network":{"allowOut":["0.0.0.0/0"]}`,
		`"network":{"allowPublicTraffic":false,"allowOut":["198.18.47.2"]}`,
		`"network":{"allowOut":["example.com","*.cdn.example.com"]}`,
		`"egress":{"mode":"allowlist","domains":[{"domain":"api.example.com","protocol":"tcp","ports":[[443,443]]}]}`,
	} {
		response, err := server.Client().Post(server.URL, "application/json", strings.NewReader(`{"templateID":"base","storageMode":"none",`+extra+`}`))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("valid N1 selector was treated as unsupported before placement: extra=%s status=%d", extra, response.StatusCode)
		}
	}
}

func TestEffectiveDenyPolicyUsesArraysWithoutChangingCapturedDigest(t *testing.T) {
	captured, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	before, err := json.Marshal(captured)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(effectiveEgress(captured))
	if err != nil {
		t.Fatal(err)
	}
	var projected struct {
		Digest    string          `json:"digest"`
		Effective json.RawMessage `json:"effective"`
		DNS       json.RawMessage `json:"dns"`
	}
	if err := json.Unmarshal(raw, &projected); err != nil {
		t.Fatal(err)
	}
	if string(projected.Effective) != "[]" || string(projected.DNS) != "[]" {
		t.Fatalf("public deny descriptor must emit arrays, not null: %s", raw)
	}
	after, err := json.Marshal(captured)
	if err != nil {
		t.Fatal(err)
	}
	if projected.Digest != captured.Digest || !bytes.Equal(before, after) || egress.ValidateCaptured(captured) != nil {
		t.Fatal("response normalization changed canonical captured policy or digest")
	}
}

func TestDescriptorAllowsInternetAccessForDomainOnlyPolicy(t *testing.T) {
	domCeiling := egress.Ceiling{
		Version:    1,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		Domains: []egress.DomainRule{
			{Domain: "api.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
	}
	domCaptured, err := egress.Resolve(domCeiling, egress.Request{AllowDomains: []string{"api.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(domCaptured.Effective) != 0 || len(domCaptured.Domains) != 1 {
		t.Fatalf("expected domain-only capture, got %+v", domCaptured)
	}
	gw := &sandboxGateway{cfg: Config{ClusterID: "cluster-1"}}
	owner := core.ExecutionOwner{NodeID: "node-1", Incarnation: "inc-1", Generation: 1}
	origin := core.EnvdObservationOrigin{Owner: owner, SandboxID: "sbx-dom-1", OperationKey: "op-1"}
	inst := core.Instance{
		ID:              "sbx-dom-1",
		Owner:           owner,
		TemplateID:      "base",
		State:           "ready",
		Egress:          domCaptured,
		EnvdObservation: core.EnvdObservation{Version: "0.11.0", Origin: origin},
	}
	if !inst.AcceptEnvdObservation(origin) {
		t.Fatal("failed to accept valid test envd observation")
	}
	desc, ok := gw.descriptor(inst, true)
	if !ok || desc["allowInternetAccess"] != true {
		t.Fatalf("domain-only running descriptor did not set allowInternetAccess=true: ok=%v desc=%+v", ok, desc)
	}
	det := gw.details(inst)
	if det["allowInternetAccess"] != true {
		t.Fatalf("domain-only details did not set allowInternetAccess=true: %+v", det)
	}
	denyCaptured, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	inst.Egress = denyCaptured
	if detDeny := gw.details(inst); detDeny["allowInternetAccess"] != false {
		t.Fatalf("deny details set allowInternetAccess=true: %+v", detDeny)
	}
}
