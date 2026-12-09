package worker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func versionHTTPWorker(t *testing.T, handler http.HandlerFunc) (*Worker, core.Instance) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(address.Port())
	if err != nil {
		t.Fatal(err)
	}
	return &Worker{client: server.Client()}, core.Instance{ID: "version-response", StorageMode: "none", Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: port}}, AccessToken: strings.Repeat("a", 64)}
}

// These are owned HTTP-consumer fixtures, not native lifecycle qualification.
// Only the final authenticated health response supplies optional metadata.
func TestHealthVersionMetadataDoesNotChangeHTTPReadiness(t *testing.T) {
	for _, tc := range []struct {
		name    string
		values  []string
		status  int
		version string
		failed  bool
	}{
		{name: "observed", values: []string{"0.10.9-owned.fixture+build.42"}, status: 204, version: "0.10.9-owned.fixture+build.42"},
		{name: "missing", status: 204},
		{name: "empty", values: []string{""}, status: 204},
		{name: "duplicate-identical", values: []string{"0.10.9", "0.10.9"}, status: 204},
		{name: "duplicate-conflicting", values: []string{"0.10.9", "0.11.0"}, status: 204},
		{name: "comma-joined", values: []string{"0.10.9, 0.11.0"}, status: 204},
		{name: "malformed", values: []string{"private-invalid-version"}, status: 204},
		{name: "overlong", values: []string{"0.10.9-" + strings.Repeat("a", 256)}, status: 204},
		{name: "health-refused-despite-version", values: []string{"0.10.9"}, status: 503, failed: true},
		{name: "unauthorized-despite-version", values: []string{"0.10.9"}, status: 401, failed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			worker, instance := versionHTTPWorker(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != "/health" || r.Header.Get("X-Access-Token") != strings.Repeat("a", 64) {
					t.Error("observation changed the existing authenticated health request")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				for _, value := range tc.values {
					w.Header().Add("X-Envd-Version", value)
				}
				w.WriteHeader(tc.status)
			})
			response, err := worker.expectResponse(context.Background(), instance, http.MethodGet, "/health", instance.AccessToken, nil, http.StatusNoContent)
			if (err != nil) != tc.failed || response.envdVersion != tc.version {
				t.Fatalf("version=%q error=%v", response.envdVersion, err)
			}
			if requests.Load() != 1 {
				t.Fatal("metadata handling added a probe or retried health")
			}
		})
	}
}

func TestVersionObservationAfterRealHTTPIdentityRotationAndThaw(t *testing.T) {
	oldToken := strings.Repeat("b", 64)
	currentToken := oldToken
	frozen := true
	var mu sync.Mutex
	var healthRequests, rotations, thaws atomic.Int32
	worker, instance := versionHTTPWorker(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("X-Access-Token") != currentToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/identity/rotate":
			if r.Method != http.MethodPost {
				t.Error("rotation method changed")
			}
			var identity struct {
				AccessToken string `json:"accessToken"`
			}
			if json.NewDecoder(r.Body).Decode(&identity) != nil || identity.AccessToken != strings.Repeat("a", 64) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			currentToken = identity.AccessToken
			rotations.Add(1)
			// A version on rotation is not the final readiness observation.
			w.Header().Set("X-Envd-Version", "0.1.0-rotation-only")
			w.WriteHeader(http.StatusNoContent)
		case "/unfreeze":
			if r.Method != http.MethodPost {
				t.Error("thaw method changed")
			}
			frozen = false
			thaws.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case "/health":
			healthRequests.Add(1)
			if frozen {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("X-Envd-Version", "0.12.3-restored.fixture")
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("observation attempted init, relaunch or an unexpected probe")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ctx := context.Background()
	rotation, err := worker.expectResponse(ctx, instance, http.MethodPost, "/identity/rotate", oldToken, map[string]string{"accessToken": instance.AccessToken}, http.StatusNoContent)
	if err != nil || rotation.envdVersion != "" {
		t.Fatalf("rotation failed or supplied an inapplicable version: %v", err)
	}
	if err = worker.expect(ctx, instance, http.MethodGet, "/files?path=%2Fetc%2Fhostname", oldToken, nil, http.StatusUnauthorized); err != nil {
		t.Fatal(err)
	}
	if err = worker.expect(ctx, instance, http.MethodPost, "/identity/rotate", oldToken, map[string]string{"accessToken": oldToken}, http.StatusUnauthorized); err != nil {
		t.Fatal(err)
	}
	if err = worker.Unfreeze(ctx, instance); err != nil {
		t.Fatal(err)
	}
	health, err := worker.expectResponse(ctx, instance, http.MethodGet, "/health", instance.AccessToken, nil, http.StatusNoContent)
	if err != nil || health.envdVersion != "0.12.3-restored.fixture" || healthRequests.Load() != 1 || rotations.Load() != 1 || thaws.Load() != 1 {
		t.Fatalf("restored observation lost current identity/readiness: version=%q error=%v", health.envdVersion, err)
	}
}

func TestHealthVersionCannotHideCallerCancellation(t *testing.T) {
	started, closed := make(chan struct{}), make(chan struct{})
	worker, instance := versionHTTPWorker(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Envd-Version", "0.13.2-cancel.fixture")
		close(started)
		<-r.Context().Done()
		close(closed)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		response, err := worker.expectResponse(ctx, instance, http.MethodGet, "/health", instance.AccessToken, nil, http.StatusNoContent)
		if response.envdVersion != "" {
			t.Error("cancelled response leaked a successful observation")
		}
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("health did not reach owned peer")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("health lost caller cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("health ignored caller cancellation")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("cancelled health left response open")
	}
}

func TestVersionHeaderCannotAuthorizeRefusedRotationOrThaw(t *testing.T) {
	worker, instance := versionHTTPWorker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Access-Token") != strings.Repeat("a", 64) {
			t.Error("mutation lost its authenticated method")
		}
		if r.URL.Path != "/identity/rotate" && r.URL.Path != "/unfreeze" {
			t.Error("unexpected mutation")
		}
		w.Header().Set("X-Envd-Version", "0.14.1-refusal.fixture")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	ctx := context.Background()
	if err := worker.expect(ctx, instance, http.MethodPost, "/identity/rotate", instance.AccessToken, map[string]string{"accessToken": strings.Repeat("b", 64)}, http.StatusNoContent); err == nil {
		t.Fatal("valid version overrode rotation refusal")
	}
	if err := worker.Unfreeze(ctx, instance); err == nil {
		t.Fatal("valid version overrode thaw refusal")
	}
}
