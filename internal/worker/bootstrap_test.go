package worker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func checkEntropySeed(t *testing.T, encoded string) {
	t.Helper()
	seed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(seed) != 32 {
		t.Error("expected a base64-encoded 32-byte host entropy seed")
	}
}

func TestInitializeFreshSendsEntropySeed(t *testing.T) {
	w, i := loopbackEnvd(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/init" {
			t.Errorf("unexpected fresh request: %s %s", r.Method, r.URL.Path)
		}
		var req struct {
			EntropySeedBase64 string `json:"entropySeedBase64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("invalid init payload: %v", err)
		}
		checkEntropySeed(t, req.EntropySeedBase64)
		w.Header().Set("X-Envd-Process-Env-Mode", "explicit-v1")
		w.WriteHeader(http.StatusNoContent)
	}), nil)
	fcMust(t, w.initializeFresh(t.Context(), i))
}

func TestInitializeFreshWorkloadPidsMaxAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name     string
		limit    int
		headers  []string
		accepted bool
	}{
		{"unset with older guest", 0, nil, true},
		{"minimum applied", 32, []string{"applied-v1"}, true},
		{"maximum applied", 1048576, []string{"applied-v1"}, true},
		{"configured with older guest", 32, nil, false},
		{"unknown acknowledgement", 32, []string{"applied-v2"}, false},
		{"duplicate acknowledgement", 32, []string{"applied-v1", "applied-v1"}, false},
		{"comma-joined acknowledgements", 32, []string{"applied-v1, applied-v1"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, i := loopbackEnvd(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/init" {
					t.Errorf("unexpected fresh request: %s %s", r.Method, r.URL.Path)
				}
				var req struct {
					WorkloadPidsMax json.RawMessage `json:"workloadPidsMax"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("invalid init payload: %v", err)
				}
				var want string
				if tc.limit > 0 {
					want = strconv.Itoa(tc.limit)
				}
				if got := string(req.WorkloadPidsMax); got != want {
					t.Errorf("init workloadPidsMax=%q, want %q", got, want)
				}
				w.Header().Set("X-Envd-Process-Env-Mode", "explicit-v1")
				for _, value := range tc.headers {
					w.Header().Add("X-Envd-Workload-Pids-Max", value)
				}
				w.WriteHeader(http.StatusNoContent)
			}), nil)
			w.config.WorkloadPidsMax = tc.limit
			err := w.initializeFresh(t.Context(), i)
			if (err == nil) != tc.accepted {
				t.Fatalf("initializeFresh error=%v, want success=%v", err, tc.accepted)
			}
		})
	}
}

type runtimeSyncWire struct {
	TimestampUnixNano int64  `json:"timestampUnixNano"`
	EntropySeedBase64 string `json:"entropySeedBase64"`
	RotateIdentity    *bool  `json:"rotateIdentity,omitempty"`
}

func checkRuntimeSyncRequest(t *testing.T, r *http.Request, wantRotate bool) runtimeSyncWire {
	t.Helper()
	req := decodeRuntimeSyncRequest(t, r, wantRotate)
	checkEntropySeed(t, req.EntropySeedBase64)
	return req
}

func decodeRuntimeSyncRequest(t *testing.T, r *http.Request, wantRotate bool) runtimeSyncWire {
	t.Helper()
	var req runtimeSyncWire
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		t.Errorf("invalid runtime sync JSON: %v", err)
		return req
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Error("trailing runtime sync JSON")
	}
	if req.RotateIdentity == nil || *req.RotateIdentity != wantRotate {
		t.Errorf("expected explicit rotateIdentity=%t", wantRotate)
	}
	return req
}

func TestSyncGuestRuntime(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rotate  bool
		status  int
		wantErr bool
	}{
		{"wake", false, 204, false},
		{"clone", true, 204, false},
		{"legacy", true, 404, false},
		{"unexpected success", false, 200, true},
		{"redirect", true, 307, true},
		{"bad request", false, 400, true},
		{"unauthorized", true, 401, true},
		{"server error", false, 500, true},
		{"unavailable", true, 503, true},
		{"transport failure", false, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := handshakeInstance(12345)
			ack := strings.NewReader(strings.Repeat("x", 4097))
			start := time.Now().UnixNano()
			w := &Worker{client: &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPost || r.URL.Path != "/bootstrap/runtime-sync-v1" || r.Header.Get("Content-Type") != "application/json" {
					t.Fatalf("unexpected runtime sync request: %s %s", r.Method, r.URL.Path)
				}
				if user, pass, ok := r.BasicAuth(); !ok || user != "root" || pass != "" || r.Header.Get("X-Access-Token") != i.AccessToken {
					t.Error("runtime sync did not use the active guest token and root Basic auth")
				}
				req := checkRuntimeSyncRequest(t, r, tc.rotate)
				if req.TimestampUnixNano < start || req.TimestampUnixNano > time.Now().UnixNano() {
					t.Errorf("runtime sync timestamp is not current Unix nanoseconds: %d", req.TimestampUnixNano)
				}
				if tc.status == 0 {
					return nil, io.ErrUnexpectedEOF
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": {"/other"}}, Body: io.NopCloser(ack)}, nil
			})}}
			err := w.syncGuestRuntime(t.Context(), i, tc.rotate)
			if (err != nil) != tc.wantErr {
				t.Fatalf("syncGuestRuntime error = %v, wantErr = %t", err, tc.wantErr)
			}
			if !tc.wantErr && ack.Len() != 1 {
				t.Errorf("expected a bounded 4096-byte drain, %d bytes left", ack.Len())
			}
		})
	}
}

func TestRestoredRolloutShellEnvironment(t *testing.T) {
	i := core.Instance{
		Metadata: map[string]string{"cellglen.io/rollout-seed": "17"},
		EnvVars:  map[string]string{"CELLGLEN_ROLLOUT_SEED": "17", "CELLGLEN_FIXED_CLOCK_UNIX": "0", "CELLGLEN_ROLLOUT_BRANCH": "2"},
	}
	for _, want := range []string{"17:0:2", "17:0:"} {
		exports, err := rolloutExports(i)
		fcMust(t, err)
		path := filepath.Join(t.TempDir(), "rollout.sh")
		fcMust(t, os.WriteFile(path, []byte(exports), 0600))
		cmd := exec.CommandContext(t.Context(), "bash", "-c", `printf '%s:%s:%s' "$CELLGLEN_ROLLOUT_SEED" "$CELLGLEN_FIXED_CLOCK_UNIX" "$CELLGLEN_ROLLOUT_BRANCH"`)
		cmd.Env = []string{"BASH_ENV=" + path, "CELLGLEN_ROLLOUT_BRANCH=99"}
		out, err := cmd.Output()
		fcMust(t, err)
		if string(out) != want {
			t.Fatalf("guest saw %q, want %q", out, want)
		}
		delete(i.EnvVars, "CELLGLEN_ROLLOUT_BRANCH")
	}
	i.EnvVars["CELLGLEN_ROLLOUT_SEED"] = "17; exit 1"
	if _, err := rolloutExports(i); err == nil {
		t.Fatal("accepted non-numeric guest exports")
	}
}

func TestFixedRolloutClockRange(t *testing.T) {
	for _, clock := range []string{"-1", "9223372037"} {
		t.Run(clock, func(t *testing.T) {
			w, i := loopbackEnvd(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				t.Error("an unrepresentable Unix timestamp reached the guest")
				w.WriteHeader(http.StatusNoContent)
			}), nil)
			i.Metadata = map[string]string{"cellglen.io/fixed-clock-unix": clock}
			if err := w.syncFreshGuestClock(t.Context(), i); err == nil {
				t.Error("fresh startup accepted an unrepresentable fixed clock")
			}
			if err := w.syncGuestRuntime(t.Context(), i, true); err == nil {
				t.Error("restore accepted an unrepresentable fixed clock")
			}
		})
	}
}

// The host's actual initialization interface must reject unknown/ambiguous
// identity capabilities and require storage capability only when applicable.
func TestInitializationRequiresApplicableExactCapabilities(t *testing.T) {
	cases := []struct {
		name                     string
		storageMode              string
		environment, transaction []string
		status                   int
		accepted                 bool
	}{
		{"missing", "", []string{"explicit-v1"}, nil, 204, false},
		{"wrong", "", []string{"explicit-v1"}, []string{"transaction-v0"}, 204, false},
		{"ambiguous", "", []string{"explicit-v1"}, []string{"transaction-v1", "transaction-v1"}, 204, false},
		{"missing-explicit", "", nil, []string{"transaction-v1"}, 204, false},
		{"duplicate-explicit", "", []string{"explicit-v1", "explicit-v1"}, []string{"transaction-v1"}, 204, false},
		{"unauthorized-with-caps", "", []string{"explicit-v1"}, []string{"transaction-v1"}, 401, false},
		{"both", "", []string{"explicit-v1"}, []string{"transaction-v1"}, 204, true},
		{"none-needs-no-storage-capability", "none", []string{"explicit-v1"}, nil, 204, true},
		{"none-still-needs-identity-capability", "none", nil, nil, 204, false},
		{"none-rejects-ambiguous-identity-capability", "none", []string{"explicit-v1", "explicit-v1"}, nil, 204, false},
		{"none-initialization-refusal", "none", []string{"explicit-v1"}, nil, 503, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.Method != http.MethodPost || r.URL.Path != "/init" {
					t.Error("unexpected operation before capability handshake")
				}
				var initialization struct {
					AccessToken    string            `json:"accessToken"`
					DefaultUser    string            `json:"defaultUser"`
					DefaultWorkdir string            `json:"defaultWorkdir"`
					EnvVars        map[string]string `json:"envVars"`
					Timestamp      string            `json:"timestamp"`
				}
				if json.NewDecoder(r.Body).Decode(&initialization) != nil || initialization.AccessToken != strings.Repeat("a", 64) || initialization.DefaultUser != "user" || initialization.DefaultWorkdir != "/home/user" || initialization.Timestamp == "" {
					t.Error("initialization lost token, UID/DAC user or file working directory")
				}
				for _, value := range tc.environment {
					w.Header().Add("X-Envd-Process-Env-Mode", value)
				}
				for _, value := range tc.transaction {
					w.Header().Add("X-Envd-Storage-Bootstrap", value)
				}
				w.WriteHeader(tc.status)
			}))
			defer server.Close()
			_, rawPort, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(rawPort)
			if err != nil {
				t.Fatal(err)
			}
			worker := &Worker{client: server.Client()}
			err = worker.initializeFresh(context.Background(), core.Instance{StorageMode: tc.storageMode, Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: port}}, AccessToken: strings.Repeat("a", 64)})
			if (err == nil) != tc.accepted || requests != 1 {
				t.Fatalf("accepted=%v requests=%d", err == nil, requests)
			}
		})
	}
}

func TestTransactionRejectsEndlessNonSuccessBeforeBodyDecode(t *testing.T) {
	cancelled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(cancelled)
		if r.URL.Path != "/bootstrap/storage-v1" {
			t.Error("unexpected transaction path")
		}
		io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 2<<20))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	_, rawPort, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	worker := &Worker{client: server.Client()}
	start := time.Now()
	err = worker.transactionStorage(context.Background(), core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: port}}, AccessToken: strings.Repeat("a", 64)}, core.Storage{Endpoint: "https://storage.example", Bucket: "dataset-data", Region: "us-east-1", Addresses: []string{"192.0.2.1"}}, []byte("access:secret\n"))
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("non-success transaction waited for or accepted its body")
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("non-success response was not closed")
	}
}

func TestTransactionCallerCancellationClosesRequest(t *testing.T) {
	started, closed := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 2<<20))
		close(started)
		<-r.Context().Done()
		close(closed)
	}))
	defer server.Close()
	_, rawPort, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	worker := &Worker{client: server.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- worker.transactionStorage(ctx, core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: port}}, AccessToken: strings.Repeat("a", 64)}, core.Storage{Endpoint: "https://storage.example", Bucket: "dataset-data", Region: "us-east-1", Addresses: []string{"192.0.2.1"}}, []byte("access:secret\n"))
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("transaction did not reach peer")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled transaction succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("transaction ignored caller cancellation")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("cancelled transaction left request open")
	}
}

// A real HTTP transport may still own the request's backing bytes when an
// early response makes Do return. Run this consumer regression with -race;
// no request buffer may be manually cleared at that return boundary.
func TestTransactionEarlyRefusalWhileBodyIsActive(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte(strings.Repeat("x", (1<<20)-1)), 0600); err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{http.StatusUnauthorized, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path != "/bootstrap/storage-v1" || r.Header.Get("X-Access-Token") != "current-token" || r.Header.Get("Authorization") != "Basic cm9vdDo=" || r.ContentLength < 1<<20 {
					t.Error("early refusal did not exercise the real large authenticated request")
				}
				w.Header().Set("Connection", "close")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
			}))
			defer server.Close()
			_, rawPort, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(rawPort)
			if err != nil {
				t.Fatal(err)
			}
			client := server.Client()
			client.Transport = &http.Transport{Proxy: nil, DisableKeepAlives: true}
			client.Timeout = 10 * time.Second
			defer client.CloseIdleConnections()
			worker := &Worker{client: client}
			for range 16 {
				err := worker.transactionStorage(context.Background(), core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: port}}, AccessToken: "current-token"}, core.Storage{Endpoint: "https://storage.example", Bucket: "dataset-data", Region: "us-east-1", Addresses: []string{"192.0.2.1"}, CAFile: ca}, []byte("access:secret\n"))
				if err == nil {
					t.Fatal("early refusal was accepted")
				}
			}
			if requests.Load() != 16 {
				t.Fatal("large requests did not reach peer")
			}
		})
	}
}
