package cli_test

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
)

func TestSandboxCreateStorageModeFlags(t *testing.T) {
	var mu sync.Mutex
	var gotBodies []map[string]any

	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read create body: %v", err)
			w.WriteHeader(500)
			return
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("decode create body %q: %v", string(raw), err)
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		gotBodies = append(gotBodies, body)
		mu.Unlock()
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"sandboxID":"sb-storage-test","envdAccessToken":"tok"}`)
	})

	// 1. Explicit --storage-mode none sends storageMode:"none" without storageBindingID.
	exit, res := f.run("json", "sandbox", "create", "--template", "base", "--storage-mode", "none")
	if exit != 0 || res["status"] != "succeeded" {
		t.Fatalf("--storage-mode none failed: exit=%d res=%v", exit, res)
	}
	if got := gotBodies[0]; got["templateID"] != "base" || got["storageMode"] != "none" || got["storageBindingID"] != nil {
		t.Fatalf("unexpected --storage-mode none body: %v", got)
	}

	// 2. Explicit --storage-mode binding --storage-binding dataset-a sends both.
	exit, res = f.run("json", "sandbox", "create", "--template", "base", "--storage-mode", "binding", "--storage-binding", "dataset-a")
	if exit != 0 || res["status"] != "succeeded" {
		t.Fatalf("--storage-mode binding failed: exit=%d res=%v", exit, res)
	}
	if got := gotBodies[1]; got["templateID"] != "base" || got["storageMode"] != "binding" || got["storageBindingID"] != "dataset-a" {
		t.Fatalf("unexpected --storage-mode binding body: %v", got)
	}

	// 3. Omitting --storage-mode must NOT silently default to "none".
	exit, res = f.run("json", "sandbox", "create", "--template", "base")
	if exit != 0 || res["status"] != "succeeded" {
		t.Fatalf("omitted storage-mode failed: exit=%d res=%v", exit, res)
	}
	if got := gotBodies[2]; got["templateID"] != "base" || got["storageMode"] != nil || got["storageBindingID"] != nil {
		t.Fatalf("omitted storage-mode silently defaulted: %v", got)
	}

	// 4. --request-file combined with matching --storage-mode preserves original request fields.
	reqFile := f.write("create-none.json", []byte(`{"templateID":"base","storageMode":"none","timeout":120}`))
	exit, res = f.run("json", "sandbox", "create", "--request-file", reqFile, "--storage-mode", "none")
	if exit != 0 || res["status"] != "succeeded" {
		t.Fatalf("matching request-file + --storage-mode failed: exit=%d res=%v", exit, res)
	}
	if got := gotBodies[3]; got["storageMode"] != "none" || got["timeout"] != float64(120) {
		t.Fatalf("request-file fields lost: %v", got)
	}

	// 5. Invalid or conflicting flag combinations fail locally with exit 2 without contacting server.
	beforeCalls := len(gotBodies)
	for _, args := range [][]string{
		{"sandbox", "create", "--template", "base", "--storage-mode", "invalid"},
		{"sandbox", "create", "--template", "base", "--storage-mode", "none", "--storage-binding", "dataset-a"},
		{"sandbox", "create", "--template", "base", "--storage-mode", "binding"},
		{"sandbox", "create", "--template", "base", "--storage-mode", "binding", "--storage-binding", "../bad"},
		{"sandbox", "create", "--request-file", reqFile, "--storage-mode", "binding", "--storage-binding", "dataset-a"},
	} {
		exit, _ = f.run("json", args...)
		if exit != 2 {
			t.Fatalf("invalid create args %v returned exit=%d want 2", args, exit)
		}
	}
	if len(gotBodies) != beforeCalls {
		t.Fatalf("invalid create flags dispatched %d server requests", len(gotBodies)-beforeCalls)
	}
}
