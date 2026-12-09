package worker

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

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
