package deploymentcheck_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/server"
)

func replaceOnce(t *testing.T, text, before, after string) string {
	t.Helper()
	if !strings.Contains(text, before) {
		t.Fatalf("fixture does not contain %q", before)
	}
	return strings.Replace(text, before, after, 1)
}

func TestStrictConfigurationInputs(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*testing.T, string) []byte
	}{
		{"root null", func(_ *testing.T, _ string) []byte { return []byte("null") }},
		{"root array", func(_ *testing.T, _ string) []byte { return []byte("[]") }},
		{"root scalar", func(_ *testing.T, _ string) []byte { return []byte("true") }},
		{"unknown field", func(_ *testing.T, raw string) []byte {
			return []byte(raw[:len(raw)-1] + `,"private-canary-input":true}`)
		}},
		{"wrong field case", func(t *testing.T, raw string) []byte { return []byte(replaceOnce(t, raw, `"listen":`, `"Listen":`)) }},
		{"duplicate field", func(_ *testing.T, raw string) []byte { return []byte(raw[:len(raw)-1] + `,"listen":"0.0.0.0:8443"}`) }},
		{"escaped duplicate field", func(_ *testing.T, raw string) []byte {
			return []byte(raw[:len(raw)-1] + `,"li\u0073ten":"0.0.0.0:8443"}`)
		}},
		{"escaped duplicate templateAliases field", func(_ *testing.T, raw string) []byte {
			return []byte(raw[:len(raw)-1] + `,"templateAliases":null,"templateAlias\u0065s":{"base":"test"}}`)
		}},
		{"escaped duplicate templateAliases key", func(_ *testing.T, raw string) []byte {
			return []byte(raw[:len(raw)-1] + `,"templateAliases":{"base":"one","b\u0061se":"two"}}`)
		}},
		{"nested duplicate field", func(t *testing.T, raw string) []byte {
			return []byte(replaceOnce(t, raw, `"cpuCount":1`, `"cpuCount":1,"cpuCount":2`))
		}},
		{"nested unknown field", func(t *testing.T, raw string) []byte {
			return []byte(replaceOnce(t, raw, `"cpuCount":1`, `"cpuCount":1,"private-canary-nested":2`))
		}},
		{"duplicate execution tuning field", func(_ *testing.T, raw string) []byte {
			return []byte(raw[:len(raw)-1] + `,"tieredDemotion":{"sweepInterval":"1h","sweepInterval":"1m"}}`)
		}},
		{"null pool size", func(_ *testing.T, raw string) []byte {
			return []byte(raw[:len(raw)-1] + `,"postgresMaxOpenConns":null}`)
		}},
		{"null required scalar", func(t *testing.T, raw string) []byte {
			return []byte(replaceOnce(t, raw, `"maxInstances":1`, `"maxInstances":null`))
		}},
		{"wrong primitive type", func(t *testing.T, raw string) []byte {
			return []byte(replaceOnce(t, raw, `"maxInstances":1`, `"maxInstances":"one"`))
		}},
		{"integer overflow", func(t *testing.T, raw string) []byte {
			return []byte(replaceOnce(t, raw, `"maxInstances":1`, `"maxInstances":999999999999999999999999999999999`))
		}},
		{"trailing object", func(_ *testing.T, raw string) []byte { return []byte(raw + " {}") }},
		{"trailing garbage", func(_ *testing.T, raw string) []byte { return []byte(raw + " private-canary-tail") }},
		{"invalid UTF8", func(_ *testing.T, raw string) []byte { return append([]byte(raw), 0xff) }},
		{"over byte bound", func(_ *testing.T, raw string) []byte {
			return append([]byte(raw), bytes.Repeat([]byte(" "), (1<<20)+1-len(raw))...)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := fixtureOptions(t, fixture(t))
			path := opts.Controller
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, test.change(t, string(raw)), 0600); err != nil {
				t.Fatal(err)
			}
			result := deploymentcheck.Check(opts)
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			if result.OK {
				t.Fatalf("invalid configuration was accepted: result=%s", encoded)
			}
			if len(result.Problems) != 1 || result.Problems[0].Code != "invalid_input" {
				t.Fatalf("structural rejection was not classified: %+v", result)
			}
			if strings.Contains(string(encoded), "private-canary") || strings.Contains(string(encoded), path) {
				t.Fatal("rejection disclosed private input or path")
			}
		})
	}
}

func TestRemoteControllerExecutionTuningPresence(t *testing.T) {
	for _, topology := range []string{"static", "registry"} {
		t.Run(topology, func(t *testing.T) {
			f := fixture(t)
			if topology == "registry" {
				f.controller.Nodes = nil
				f.controller.NodeRegistry = &server.NodeRegistryConfig{Enabled: true}
				f.nodes, f.gateway = nil, nil
			}
			opts := fixtureOptions(t, f)
			if res := deploymentcheck.Check(opts); !res.OK {
				t.Fatalf("remote baseline rejected: %+v", res)
			}
			data, err := os.ReadFile(opts.Controller)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct{ field, value, code string }{
				{"standbyPool", "null", "invalid_fields"},
				{"tieredDemotion", "null", "invalid_fields"},
				{"balloonReclaim", "null", "invalid_fields"},
				{"enableRangeUffdRestore", "false", "invalid_fields"},
				{"enableRangeUffdRestore", "null", "invalid_input"},
			} {
				t.Run(tc.field+"="+tc.value, func(t *testing.T) {
					raw := append([]byte(`{"`+tc.field+`":`+tc.value+`,`), data[1:]...)
					if err := os.WriteFile(opts.Controller, raw, 0600); err != nil {
						t.Fatal(err)
					}
					res := deploymentcheck.Check(opts)
					if want := (deploymentcheck.Problem{Role: "controller", Code: tc.code}); res.OK || len(res.Problems) != 1 || res.Problems[0] != want {
						t.Fatalf("wanted %v, got %+v", want, res)
					}
				})
			}
		})
	}
}

func TestCompleteBodyByteBoundary(t *testing.T) {
	opts := fixtureOptions(t, fixture(t))
	raw, err := os.ReadFile(opts.Controller)
	if err != nil {
		t.Fatal(err)
	}
	data := append(raw, bytes.Repeat([]byte(" "), (1<<20)-len(raw))...)
	if err := os.WriteFile(opts.Controller, data, 0600); err != nil {
		t.Fatal(err)
	}
	if result := deploymentcheck.Check(opts); !result.OK {
		t.Fatalf("exact input bound was rejected: %+v", result)
	}
	data = append(data, ' ')
	if err := os.WriteFile(opts.Controller, data, 0600); err != nil {
		t.Fatal(err)
	}
	if result := deploymentcheck.Check(opts); result.OK {
		t.Fatal("complete body overflow was accepted after valid JSON prefix")
	}
}

func TestPrivateInvocationErrors(t *testing.T) {
	tooManyNodes := make([]string, 65)
	for i := range tooManyNodes {
		tooManyNodes[i] = "/private-canary-node"
	}
	for _, opts := range []deploymentcheck.Options{
		{Controller: "/private-canary"},
		{Nodes: []string{"/private-canary-node"}},
		{Controller: "/private-canary", Nodes: tooManyNodes},
		{Controller: "/private-canary", Nodes: []string{"/private-canary-node"}, Local: true},
		{Controller: "/private-canary", Gateway: "/private-canary-gateway", Local: true},
		{Controller: "/private-canary-missing", Local: true},
		{Controller: "/private-canary-missing", Nodes: []string{"/private-canary-node-missing"}, Gateway: "/private-canary-gateway-missing"},
	} {
		result := deploymentcheck.Check(opts)
		encoded, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if result.OK || len(result.Problems) == 0 || strings.Contains(string(encoded), "private-canary") {
			t.Fatalf("invalid invocation was accepted or disclosed input: %s", encoded)
		}
	}
}
