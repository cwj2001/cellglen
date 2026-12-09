package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/cli"
	"github.com/cwj2001/cellglen/internal/egress"
)

func egressCLIRequest(intent bool, selector string) string {
	if intent {
		return `{
 "version":1,"clusterId":"cluster","owner":{"nodeId":"node-a","incarnation":"inc-a","generation":1},"key":"egress-choice",
 "spec":{"templateID":"base","storageBindingID":"dataset","timeout":30,` + selector + `}}
`
	}
	return `{
 "templateID":"base","storageMode":"none","timeout":30,` + selector + `}
`
}

var returnedEgress = json.RawMessage(`{"version":1,"digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","effective":[{"cidr":"203.0.113.0/24","protocol":"tcp","ports":[[443,443]]}],"dns":[],"ipv6":false}`)

func TestCreateAndIntentForwardOriginalEgressRequestJSON(t *testing.T) {
	selectors := []string{
		`"allow_internet_access":true`,
		`"allow_internet_access":false`,
		`"network":{"allowOut":["203.0.113.7/24","2001:db8::7/64"],"denyOut":["0.0.0.0/0"]}`,
		`"allow_internet_access":false,"network":{"allowOut":["203.0.113.7"]}`,
		`"network":{"allowPublicTraffic":false,"allowOut":["198.18.47.2"]}`,
		`"network":{"allowOut":["example.com","*.cdn.example.com"],"denyOut":["bad.cdn.example.com"]}`,
		`"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.7/24","protocol":"tcp","ports":[[8443,8443],[443,443]]}]}`,
		`"egress":{"mode":"allowlist","domains":[{"domain":"api.example.com","protocol":"tcp","ports":[[443,443]]}]}`,
		`"egress":{"mode":"deny"}`,
	}
	for _, intent := range []bool{false, true} {
		for index, selector := range selectors {
			t.Run(fmt.Sprintf("intent-%t-selector-%d", intent, index), func(t *testing.T) {
				requests := make(chan []byte, 2)
				f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					requests <- body
					descriptor := map[string]any{"sandboxID": "sandbox-one", "envdAccessToken": "capability", "egress": returnedEgress}
					if intent {
						if r.URL.Path != "/v1/create-intents" {
							t.Errorf("wrong intent route: %s", r.URL.Path)
						}
						w.WriteHeader(http.StatusCreated)
						_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "acceptance": "accepted", "state": "ready", "sandbox": descriptor})
					} else {
						if r.URL.Path != "/v2/sandboxes" {
							t.Errorf("wrong create route: %s", r.URL.Path)
						}
						w.WriteHeader(http.StatusCreated)
						_ = json.NewEncoder(w).Encode(descriptor)
					}
				})
				original := egressCLIRequest(intent, selector)
				request := f.write("create.json", []byte(original))
				command := "create"
				if intent {
					command = "create-intent"
				}
				exit, result := f.run("json", "sandbox", command, "--request-file", request)
				if exit != 0 {
					t.Fatalf("valid selectors rejected locally: exit=%d result=%v", exit, result)
				}
				if body := <-requests; string(body) != original {
					t.Fatalf("selector request was rewritten:\nwant=%s\ngot=%s", original, body)
				}
				data := result["data"].(map[string]any)
				if intent {
					data = data["sandbox"].(map[string]any)
				}
				var expected any
				if err := json.Unmarshal(returnedEgress, &expected); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(data["egress"], expected) {
					t.Fatalf("returned effective policy/digest dropped from CLI output: %v", result)
				}
				encoded, _ := json.Marshal(result)
				if bytes.Contains(encoded, []byte("capability")) || bytes.Contains(encoded, []byte("envdAccessToken")) {
					t.Fatal("egress output leaked the sandbox credential")
				}
			})
		}
	}
}

func TestInvalidEgressRequestFilesExitBeforeHTTP(t *testing.T) {
	tooMany := make([]string, egress.MaxRules+1)
	for index := range tooMany {
		tooMany[index] = "203.0.113.1"
	}
	destinations, _ := json.Marshal(tooMany)
	ports := make([][2]int, egress.MaxPortRanges+1)
	for index := range ports {
		ports[index] = [2]int{443, 443}
	}
	tooManyPorts, _ := json.Marshal(ports)
	rules := make([]json.RawMessage, egress.MaxRules+1)
	for index := range rules {
		rules[index] = json.RawMessage(`{"cidr":"203.0.113.1/32","protocol":"tcp","ports":[[443,443]]}`)
	}
	tooManyRules, _ := json.Marshal(rules)
	selectors := []string{
		`"egress":{"mode":"deny"},"allow_internet_access":true`,
		`"egress":{"mode":"deny"},"allow_internet_access":false`,
		`"egress":{"mode":"deny"},"network":{}`,
		`"network":{"allowOut":["*.com"]}`,
		`"network":{"allowOut":["https://example.com"]}`,
		`"egress":{"mode":"allowlist","domains":[{"domain":"*.com","protocol":"tcp","ports":[[443,443]]}]}`,
		`"network":{"allowPublicTraffic":true}`,
		`"network":{"allowOut":["203.0.113.0/33"]}`,
		`"network":{"allowOut":[],"allowOut":["203.0.113.1"]}`,
		`"allow_internet_access":null`, `"network":null`, `"egress":null`,
		`"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.1/32","protocol":"icmp","ports":[[443,443]]}]}`,
		`"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.1/32","protocol":"tcp","ports":[[0,443]]}]}`,
		`"network":{"allowOut":` + string(destinations) + `}`,
		`"egress":{"mode":"allowlist","rules":` + string(tooManyRules) + `}`,
		`"egress":{"mode":"allowlist","rules":[{"cidr":"203.0.113.1/32","protocol":"tcp","ports":` + string(tooManyPorts) + `}]}`,
	}
	for _, intent := range []bool{false, true} {
		for index, selector := range selectors {
			t.Run(fmt.Sprintf("intent-%t-invalid-%d", intent, index), func(t *testing.T) {
				var calls atomic.Int32
				f := newFixture(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) })
				request := f.write("invalid.json", []byte(egressCLIRequest(intent, selector)))
				command := "create"
				if intent {
					command = "create-intent"
				}
				exit, result := f.run("json", "sandbox", command, "--request-file", request)
				if exit != 2 || calls.Load() != 0 {
					t.Fatalf("invalid selectors reached HTTP: exit=%d calls=%d result=%v", exit, calls.Load(), result)
				}
			})
		}
	}
}

func TestCreateTableOutputRetainsEffectiveEgress(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"sandboxID": "sandbox-one", "envdAccessToken": "capability", "egress": returnedEgress})
	})
	request := f.write("create.json", []byte(egressCLIRequest(false, `"egress":{"mode":"deny"}`)))
	var out, diag bytes.Buffer
	exit := cli.Run(context.Background(), []string{"--config", f.config, "-o", "table", "sandbox", "create", "--request-file", request}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), `"egress"`) || !strings.Contains(out.String(), `"digest"`) || !strings.Contains(out.String(), `"effective"`) {
		t.Fatalf("effective egress absent in table output: exit=%d output=%s", exit, out.String())
	}
	if strings.Contains(out.String(), "capability") {
		t.Fatal("table output leaked the sandbox capability")
	}
}

func TestCreateTemplateFlagPreservesNativeSelection(t *testing.T) {
	requests := make(chan []byte, 1)
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		requests <- raw
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"sandboxID": "sandbox-one", "envdAccessToken": "capability", "egress": returnedEgress})
	})
	native := `{"mode":"allowlist","rules":[{"cidr":"203.0.113.7/24","protocol":"tcp","ports":[[8443,8443],[443,443]]}]}`
	request := f.write("selector-only.json", []byte(`{"egress":`+native+`}`))
	exit, result := f.run("json", "sandbox", "create", "--template", "base", "--request-file", request)
	if exit != 0 {
		t.Fatalf("template completion dropped valid native selector: exit=%d result=%v", exit, result)
	}
	if raw := <-requests; string(raw) != `{"templateID":"base","egress":`+native+`}` {
		t.Fatalf("native selector normalized or lost when adding the explicit template: %s", raw)
	}
}
