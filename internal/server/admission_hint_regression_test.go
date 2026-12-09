package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
)

// Publish a real authenticated node observation, not a fabricated acceptance
// flag. The HTTP fixture uses the same mTLS Service and durable node journal.
func publishAdmissionHint(t *testing.T, f *controllerHTTPFixture, index int) bool {
	t.Helper()
	node := f.app.router.byID[f.heartbeats[index].ID]
	info, err := node.service.Info(context.Background())
	if err != nil {
		t.Fatal("node admission observation unavailable")
	}
	f.heartbeats[index] = info.Heartbeat
	f.heartbeat(index)
	return info.Heartbeat.Accepting
}

func requireAdmissionRunningCount(t *testing.T, f *controllerHTTPFixture, want int) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, f.server.URL+"/v2/sandboxes", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-API-KEY", f.key)
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal("management catalog unavailable")
	}
	defer response.Body.Close()
	var rows []map[string]any
	if json.NewDecoder(response.Body).Decode(&rows) != nil || response.StatusCode != 200 || len(rows) != want || response.Header.Get("X-Total-Running") != strconv.Itoa(want) {
		t.Fatalf("running count differs: status=%d rows=%d want=%d", response.StatusCode, len(rows), want)
	}
}

func TestAdmissionHintDoesNotRetainFreedSlot(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
	first := f.create(201)["sandboxID"].(string)
	if publishAdmissionHint(t, f, 0) {
		t.Fatal("full node advertised an available slot")
	}
	f.request(f.public, http.MethodDelete, "/sandboxes/"+first, "", nil, 204)
	// No heartbeat, sleep or client-side retry occurs between confirmed removal
	// and this distinct create. A negative capacity hint is not durable policy.
	second := f.create(201)["sandboxID"].(string)
	if second == first {
		t.Fatal("distinct creation reused the removed execution identity")
	}
	requireAdmissionRunningCount(t, f, 1)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+second, "", nil, 204)
}

func TestAdmissionHintProbeDoesNotOverbookFullNode(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
	id := f.create(201)["sandboxID"].(string)
	if publishAdmissionHint(t, f, 0) {
		t.Fatal("full node advertised an available slot")
	}
	f.create(503)
	requireAdmissionRunningCount(t, f, 1)
	f.request(f.public, http.MethodDelete, "/sandboxes/"+id, "", nil, 204)
}

func TestAdmissionHintProbeCannotBypassDrain(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
	f.state(0, "drain")
	if publishAdmissionHint(t, f, 0) {
		t.Fatal("drained node advertised admission")
	}
	f.create(503)
	requireAdmissionRunningCount(t, f, 0)
}
