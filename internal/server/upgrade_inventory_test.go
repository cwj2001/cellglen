package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"
)

func TestUpgradeInventoryPagesPendingStartsWithoutCredentials(t *testing.T) {
	f, _, _ := asyncHTTPFixture(t, "node-a", 3, 4, true, false)
	holdAsyncSlot(t, f)
	var ids []string
	for range 2 {
		ids = append(ids, acceptedSandbox(t, submitAsync(f, "/v2/sandboxes?async=true", "", "", `{}`)))
	}
	slices.Sort(ids)
	query := url.Values{"limit": {"1"}, "state": {"queued,starting"}}
	for i, id := range ids {
		req, err := http.NewRequestWithContext(t.Context(), "GET", f.server.URL+"/v2/sandboxes?"+query.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-API-KEY", f.key)
		resp, err := f.public.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var page []map[string]any
		err = json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || len(page) != 1 || len(page[0]) != 2 || page[0]["sandboxID"] != id || page[0]["state"] != "queued" {
			t.Fatalf("pending page %d: got %v status=%d err=%v", i, page, resp.StatusCode, err)
		}
		next := resp.Header.Get("X-Next-Token")
		if (i == 0) != (next != "") {
			t.Fatalf("unexpected continuation on page %d: %q", i, next)
		}
		query.Set("nextToken", next)
	}
	f.request(f.public, "GET", "/v2/sandboxes?state=running,queued", "", nil, 400)
	f.request(f.public, "GET", "/v2/sandboxes?state=starting&metadata=foo%3Dbar", "", nil, 400)
}

func TestUpgradeInventoryIncludesNodeBlockersAndFailsClosedOnOfflineCatalog(t *testing.T) {
	f := cleanupController(t, newControllerCA(t), nil)
	row := cleanupRegister(t, f, "node-a", "old-boot", "https://127.0.0.1:1", 0)
	cleanupFence(t, f, row)
	d := f.app.router
	d.mu.Lock()
	n := d.byID[row.NodeID]
	n.conditions = []NodeCondition{{Type: NodeConditionHelperDegraded, Status: ConditionTrue, LastTransitionTime: time.Now()}}
	n.policyUnknown = true
	d.mu.Unlock()
	data := cleanupRequest(t, f.admin, "GET", f.server.URL+"/internal/nodes", "", nil, 200)
	var report []struct {
		FencedIncarnation string          `json:"fencedIncarnation"`
		PendingPolicy     bool            `json:"pendingPolicy"`
		Conditions        []NodeCondition `json:"conditions"`
	}
	if err := json.Unmarshal(data, &report); err != nil || len(report) != 1 || report[0].FencedIncarnation != row.Incarnation || !report[0].PendingPolicy ||
		len(report[0].Conditions) != 1 || report[0].Conditions[0].Type != NodeConditionHelperDegraded {
		t.Fatalf("operator view lost blockers: %s (%v)", data, err)
	}
	cleanupRequest(t, f.public, "GET", f.server.URL+"/v2/sandboxes?state=queued,starting", "", map[string]string{"X-API-KEY": f.key}, 503)
}
