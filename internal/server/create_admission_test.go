package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestCreateRejectsRetiredLifecycleMetadataBeforeTemplateLookup(t *testing.T) {
	for _, path := range []string{"/sandboxes", "/v2/sandboxes"} {
		t.Run(path, func(t *testing.T) {
			s, node := keyedCreateServer(t)
			const body = `{"templateID":"missing","metadata":{"cellglen.lifecycleHooks":""}}`
			w := keyedCreate(t.Context(), s, path, "replace", body)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "cellglen.lifecycleHooks") || node.calls.Load() != 0 {
				t.Fatalf("retired metadata was not rejected before lookup or dispatch: %d %s", w.Code, w.Body)
			}
			requireKeyedCreate(t, keyedCreate(t.Context(), s, path, "replace", `{}`))
		})
	}
}

func TestCreateValidatesFixedClockMetadataBeforeRouting(t *testing.T) {
	s, node := keyedCreateServer(t)
	for _, clock := range []string{"", "later", "-1", "9223372037", "9223372036854775808"} {
		body := fmt.Sprintf(`{"templateID":"missing","metadata":{"cellglen.io/fixed-clock-unix":%q}}`, clock)
		if w := keyedCreate(t.Context(), s, "/v2/sandboxes", "clock", body); w.Code != http.StatusBadRequest || node.calls.Load() != 0 {
			t.Fatalf("metadata clock %q reached routing: %d %s", clock, w.Code, w.Body)
		}
	}
	for _, clock := range []string{"0", "9223372036"} {
		body := fmt.Sprintf(`{"metadata":{"cellglen.io/fixed-clock-unix":%q}}`, clock)
		requireKeyedCreate(t, keyedCreate(t.Context(), s, "/v2/sandboxes", "clock-"+clock, body))
	}
}

func TestCreateAndSnapshotRestoreRejectRolloutClockBeforeRouting(t *testing.T) {
	s, node := keyedCreateServer(t)
	missingSnapshot, err := core.NewExecutionID(s.router.nodes()[0].info.RouteTag, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ operation, template string }{{"create", "missing"}, {"restore", missingSnapshot}} {
		t.Run(tc.operation, func(t *testing.T) {
			for _, clock := range []int64{-1, 9223372037} {
				body := fmt.Sprintf(`{"templateID":%q,"deterministic":{"fixedClockUnix":%d}}`, tc.template, clock)
				w := keyedCreate(t.Context(), s, "/v2/sandboxes", "invalid-"+tc.operation, body)
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "fixedClockUnix") || node.calls.Load() != 0 {
					t.Fatalf("clock %d was not rejected ahead of routing: %d %s", clock, w.Code, w.Body)
				}
			}
		})
	}
}
