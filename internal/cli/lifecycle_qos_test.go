package cli_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func sandboxQoSRequestJSON(command, fields string) string {
	if command == "create" {
		return "{\n  " + `"templateID":"base","storageMode":"none","timeout":30` + fields + "\n}\n"
	}
	return `{
  "version":1,"clusterId":"cluster","owner":{"nodeId":"node-a","incarnation":"inc-a","generation":1},"key":"qos-choice",
  "spec":{"templateID":"base","storageMode":"none","timeout":30` + fields + "}\n}\n"
}

func TestSandboxLifecycleRequestFileQoS(t *testing.T) {
	const override = `{"driveRateLimit":{"opsPerSec":0},"networkRateLimit":{"rx":{"bytesPerSec":1048576}},"networkConnLimit":{"newConnsPerSecond":5}}`
	type request struct{ method, path, body string }
	requests := make(chan request, 1)
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		select {
		case requests <- request{r.Method, r.URL.Path, string(body)}:
		default:
			t.Error("unexpected extra request")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
		}
		if r.URL.Path == "/v2/sandboxes" {
			_, _ = io.WriteString(w, `{"sandboxID":"sandbox-one","envdAccessToken":"capability"}`)
		} else {
			_, _ = io.WriteString(w, `{"version":1,"acceptance":"accepted","state":"ready","sandbox":{"sandboxID":"sandbox-one","envdAccessToken":"capability"}}`)
		}
	})
	run := func(t *testing.T, command, path string, flags ...string) request {
		t.Helper()
		args := append([]string{"sandbox", command, "--request-file", path}, flags...)
		if exit, result := f.run("json", args...); exit != 0 || result["status"] != "succeeded" {
			t.Fatalf("%s failed: exit=%d result=%v", command, exit, result)
		}
		select {
		case req := <-requests:
			return req
		default:
			t.Fatal("request never reached controller")
			return request{}
		}
	}

	var lookupPath string
	for _, tc := range []struct{ name, qos string }{
		{"absent", ""},
		{"override", override},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fields string
			if tc.qos != "" {
				fields = `,"qos":` + tc.qos
			}
			createBody := sandboxQoSRequestJSON("create", fields)
			createFile := f.write("create.json", []byte(createBody))
			if req := run(t, "create", createFile); req != (request{http.MethodPost, "/v2/sandboxes", createBody}) {
				t.Fatalf("create did not forward the original request: %+v", req)
			}
			merged := run(t, "create", createFile, "--auto-pause")
			var body map[string]json.RawMessage
			if merged.method != http.MethodPost || merged.path != "/v2/sandboxes" || json.Unmarshal([]byte(merged.body), &body) != nil ||
				string(body["autoPause"]) != "true" || string(body["qos"]) != tc.qos {
				t.Fatalf("applying --auto-pause changed the QoS declaration: %+v", merged)
			}

			intentBody := sandboxQoSRequestJSON("create-intent", fields)
			intentFile := f.write("intent.json", []byte(intentBody))
			if req := run(t, "create-intent", intentFile); req != (request{http.MethodPost, "/v1/create-intents", intentBody}) {
				t.Fatalf("create-intent did not forward the original request: %+v", req)
			}
			req := run(t, "intent-get", intentFile)
			if req.method != http.MethodGet || req.body != "" || !strings.HasPrefix(req.path, "/v1/create-intents/") ||
				req.path == "/v1/create-intents/" || (lookupPath != "" && req.path != lookupPath) {
				t.Fatalf("unexpected lookup for the same intent identity: %+v (previous path %q)", req, lookupPath)
			}
			lookupPath = req.path
		})
	}
}

func TestSandboxRequestFilesRejectInvalidQoS(t *testing.T) {
	var calls atomic.Int32
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	})
	for _, tc := range []struct{ name, fields string }{
		{"null", `,"qos":null`},
		{"array", `,"qos":[]`},
		{"wrong-case", `,"QoS":{}`},
		{"nested-wrong-case", `,"qos":{"networkConnLimit":{"NewConnsPerSecond":5}}`},
		{"nested-unknown", `,"qos":{"driveRateLimit":{"opsPerSec":10,"unknown":1}}`},
		{"nested-duplicate", `,"qos":{"networkRateLimit":{"rx":{"opsPerSec":10,"opsPerSec":20}}}`},
		{"nested-null", `,"qos":{"networkRateLimit":{"rx":null}}`},
		{"null-rate", `,"qos":{"networkConnLimit":{"newConnsPerSecond":null}}`},
		{"burst-without-rate", `,"qos":{"driveRateLimit":{"opsPerSec":0,"opsBurst":1}}`},
		{"below-minimum-rate", `,"qos":{"networkRateLimit":{"tx":{"bytesPerSec":1}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, command := range []string{"create", "create-intent", "intent-get"} {
				path := f.write("invalid-qos.json", []byte(sandboxQoSRequestJSON(command, tc.fields)))
				before := calls.Load()
				exit, result := f.run("json", "sandbox", command, "--request-file", path)
				if exit != 2 || calls.Load() != before {
					t.Errorf("%s did not reject invalid QoS before HTTP: exit=%d result=%v", command, exit, result)
				}
			}
		})
	}
}
