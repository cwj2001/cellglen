package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"github.com/cwj2001/cellglen/internal/core"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPrivateVersionCodecRefusesForeignAndPartialFactsBeforeReady(t *testing.T) {
	for _, test := range []struct {
		name     string
		change   func(map[string]json.RawMessage)
		terminal bool
	}{
		{"ports-format2-with-observation", func(v map[string]json.RawMessage) { v["format"] = json.RawMessage(`2`) }, false},
		{"future-format", func(v map[string]json.RawMessage) { v["format"] = json.RawMessage(`4`) }, false},
		{"terminal-ports-format2-with-observation", func(v map[string]json.RawMessage) { v["format"] = json.RawMessage(`2`) }, true},
		{"explicit-null-format", func(v map[string]json.RawMessage) { v["format"] = json.RawMessage(`null`) }, false},
		{"fact-with-legacy-format", func(v map[string]json.RawMessage) { delete(v, "format") }, false},
		{"null-fact", func(v map[string]json.RawMessage) { v["envdObservation"] = json.RawMessage(`null`) }, false},
		{"empty-fact", func(v map[string]json.RawMessage) { v["envdObservation"] = json.RawMessage(`{}`) }, false},
		{"partial-fact", func(v map[string]json.RawMessage) { v["envdObservation"] = json.RawMessage(`{"version":"0.10.0"}`) }, false},
		{"wrong-subject", func(v map[string]json.RawMessage) {
			v["envdObservation"] = json.RawMessage(`{"version":"0.10.0","origin":{"owner":{"nodeId":"node-a","incarnation":"other","generation":1},"sandboxID":"other-sandbox","operationKey":"create:other"}}`)
		}, false},
		{"unknown-port-profile", func(v map[string]json.RawMessage) { v["ports"] = json.RawMessage(`{"envd":49983,"app":8080}`) }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := recoveryHarness(t)
			h.engine.version = "0.10.0-original"
			q := h.request()
			_, err := h.client.Create(context.Background(), q)
			mustOK(t, err)
			var original []byte
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&original))
			h.stop()
			var fields map[string]json.RawMessage
			mustOK(t, json.Unmarshal(original, &fields))
			test.change(fields)
			foreign, err := json.Marshal(fields)
			mustOK(t, err)
			db, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite"))
			mustOK(t, err)
			phase := "ready"
			if test.terminal {
				phase = "removed"
			}
			_, err = db.Exec("UPDATE bindings SET payload=?,phase=? WHERE id=?", foreign, phase, q.ID)
			mustOK(t, err)
			mustOK(t, db.Close())
			agent, err := New(h.cfg, h.engine, h.resources)
			if err == nil {
				agent.Close()
				t.Fatal("unsupported or malformed private fact reached Ready")
			}
			db, err = sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "agent.sqlite"))
			mustOK(t, err)
			var retained []byte
			mustOK(t, db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&retained))
			mustOK(t, db.Close())
			if !bytes.Equal(retained, foreign) || h.engine.starts != 1 {
				t.Fatal("refusal rewrote unsupported evidence or repeated an accepted native operation")
			}
		})
	}
}

func TestObservedDescriptorRequiresWitnessAndWholeCurrentPortBinding(t *testing.T) {
	for _, corruption := range []string{"missing-witness", "application-port"} {
		t.Run(corruption, func(t *testing.T) {
			h := portSetHarness(t, 6)
			h.engine.version = "0.10.0-whole-ports"
			q := h.request()
			created, err := h.client.Create(context.Background(), q)
			mustOK(t, err)
			requireEnvdVersion(t, created, h.engine.version)
			var before []byte
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&before))
			retained := before
			if corruption == "missing-witness" {
				witness := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(created.EnvdObservation.Origin.OperationKey))+".json")
				mustOK(t, os.Remove(witness))
			} else {
				current := instanceWire(created)
				current.Ports = slices.Clone(current.Ports)
				current.Ports[0].HostPort++
				retained = fixtureJSON(t, current)
				_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", retained, q.ID)
				mustOK(t, err)
			}
			current, err := h.client.Instance(context.Background(), q.ID)
			mustOK(t, err)
			requireEnvdVersion(t, current, "")
			var after []byte
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&after))
			if !bytes.Equal(after, retained) || allocationRows(t, h.agent) != 3 || h.engine.starts != 1 || h.agent.instanceCount != 1 {
				t.Fatal("descriptor refusal rewrote source facts, narrowed custody or reexecuted Native")
			}
			_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", before, q.ID)
			mustOK(t, err)
			mustOK(t, h.client.Remove(context.Background(), q.ID))
		})
	}
}

func TestCurrentResponseCodecKeepsStrictNestedInstanceValidation(t *testing.T) {
	original := []byte(`{"format":3,"id":"subject","owner":{"nodeId":"node-a","incarnation":"birth","generation":1},"metadata":{"key":"original"},"envdObservation":{"version":"0.10.0","origin":{"owner":{"nodeId":"node-a","incarnation":"birth","generation":1},"sandboxID":"subject","operationKey":"create:subject"}}}`)
	for _, field := range []string{"instance", "instances"} {
		t.Run(field, func(t *testing.T) {
			wrap := func(instance []byte) []byte {
				if field == "instances" {
					instance = append(append([]byte("["), instance...), ']')
				}
				body := append([]byte(`{"format":3,"`+field+`":`), instance...)
				return append(body, '}')
			}
			var valid response
			mustOK(t, json.Unmarshal(wrap(original), &valid))
			for name, instance := range map[string][]byte{
				"duplicate-metadata":         bytes.Replace(original, []byte(`"key":"original"`), []byte(`"key":"original","key":"changed"`), 1),
				"duplicate-escaped-metadata": bytes.Replace(original, []byte(`"key":"original"`), []byte(`"key":"original","\u006bey":"changed"`), 1),
				"duplicate-owner":            bytes.Replace(original, []byte(`"nodeId":"node-a"`), []byte(`"nodeId":"node-a","nodeId":"changed"`), 1),
				"duplicate-origin":           bytes.Replace(original, []byte(`"operationKey":"create:subject"`), []byte(`"operationKey":"create:subject","operationKey":"create:changed"`), 1),
				"unknown-instance-field":     append([]byte(`{"unknown":true,`), original[1:]...),
				"future-instance":            bytes.Replace(original, []byte(`"format":3`), []byte(`"format":4`), 1),
				"mixed-instance":             []byte(`{"format":2,"id":"subject","ports":[]}`),
				"scalar-instance":            []byte(`1`),
				"array-instance":             []byte(`[]`),
			} {
				t.Run(name, func(t *testing.T) {
					var value response
					if json.Unmarshal(wrap(instance), &value) == nil {
						t.Fatal("response accepted malformed or ambiguous nested instance evidence")
					}
				})
			}
		})
	}
}

func TestCurrentResponseCodecKeepsRootAndOtherSubtreeValidation(t *testing.T) {
	for name, body := range map[string]string{
		"duplicate-instance":        `{"format":3,"instance":null,"instance":null}`,
		"duplicate-instances":       `{"format":3,"instances":[],"instances":[]}`,
		"duplicate-response-owner":  `{"format":3,"owner":{"nodeId":"first","nodeId":"second"}}`,
		"duplicate-info-owner":      `{"format":3,"info":{"owner":{"nodeId":"first","nodeId":"second"}}}`,
		"duplicate-snapshot":        `{"format":3,"snapshots":[{"id":"first","id":"second"}]}`,
		"object-instances":          `{"format":3,"instances":{}}`,
		"scalar-instances":          `{"format":3,"instances":1}`,
		"null-array-element":        `{"format":3,"instances":[null]}`,
		"unknown-response-field":    `{"format":3,"unknown":true}`,
		"future-response":           `{"format":4,"instances":[]}`,
		"invalid-string-escape":     `{"format":3,"instances":[{"format":3,"metadata":{"key":"bad\q"}}]}`,
		"invalid-unicode-escape":    `{"format":3,"instances":[{"format":3,"metadata":{"key":"bad\u12G4"}}]}`,
		"unterminated-string":       `{"format":3,"instances":[{"format":3,"metadata":{"key":"unfinished`,
		"extra-colon-before-string": `{"format":3,"instances":[{"format":3,"metadata":{"key"::"bad"}}]}`,
		"extra-comma-before-string": `{"format":3,"instances":[{"format":3,"metadata":{"key":,"bad"}}]}`,
		"trailing-string":           `{"format":3,"instances":[]} "extra"`,
	} {
		t.Run(name, func(t *testing.T) {
			var value response
			if json.Unmarshal([]byte(body), &value) == nil {
				t.Fatal("response accepted malformed, ambiguous or unsupported evidence")
			}
		})
	}
	// Null pointer/slice fields and empty pages were already valid wire shapes;
	// delegating instance validation must neither invent records nor reject them.
	for _, body := range []string{`{"format":3,"instance":null}`, `{"format":3,"instances":null}`, `{"format":3,"instances":[]}`} {
		var value response
		mustOK(t, json.Unmarshal([]byte(body), &value))
		if value.Instance != nil || len(value.Instances) != 0 {
			t.Fatal("empty response shape manufactured an instance")
		}
	}
}

func TestPrivateResponseCodecPreservesLongEscapedStringValues(t *testing.T) {
	expected := strings.Repeat("quote\" backslash\\ newline\n control\x01 unicode☺ ", 512)
	instance := instanceWire(core.Instance{
		ID:       "subject",
		Metadata: map[string]string{"metadata": expected},
		EnvVars:  map[string]string{"PRIVATE": expected},
		Owner:    core.ExecutionOwner{NodeID: "node-a", Incarnation: "birth", Generation: 1},
	})
	body, err := json.Marshal(response{Instance: &instance, Instances: []instanceDTO{instance}})
	mustOK(t, err)
	var decoded response
	mustOK(t, json.Unmarshal(body, &decoded))
	if decoded.Instance == nil || len(decoded.Instances) != 1 ||
		decoded.Instance.Metadata["metadata"] != expected || decoded.Instance.EnvVars["PRIVATE"] != expected ||
		decoded.Instances[0].Metadata["metadata"] != expected || decoded.Instances[0].EnvVars["PRIVATE"] != expected {
		t.Fatal("current response changed escaped private values")
	}
}
