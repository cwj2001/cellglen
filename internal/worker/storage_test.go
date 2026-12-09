package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestCredentialSymlinkAndMalformedSecretsFailClosed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "credentials.json")
	link := filepath.Join(dir, "link.json")
	if err := os.WriteFile(p, []byte(`{"accessKey":"AK","secretKey":"secret\nsecond"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredentials(core.Storage{CredentialsFile: p}); err == nil {
		t.Fatal("newline in s3fs credential must be rejected")
	}
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredentials(core.Storage{CredentialsFile: link}); err == nil {
		t.Fatal("credential symlink must be rejected")
	}
	if err := os.WriteFile(p, []byte(`{"accessKey":"AK","secretKey":"safe"} {}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredentials(core.Storage{CredentialsFile: p}); err == nil {
		t.Fatal("trailing credential data must be rejected")
	}
}

func TestStorageOriginsAndEgressFailClosed(t *testing.T) {
	base := core.Storage{Endpoint: "https://storage.example:443", Bucket: "dataset-data", Region: "us-east-1", Addresses: []string{"192.0.2.10"}, CredentialsFile: "/private/credentials.json", ReadinessSHA256: strings.Repeat("0", 64)}
	if err := ValidateStorage(base); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"http://storage.example", "https://user:pass@storage.example", "https://storage.example/?secret=x", "https://storage.example/prefix", "https://[::1]:443", "https://storage.example:0"} {
		t.Run(endpoint, func(t *testing.T) {
			s := base
			s.Endpoint = endpoint
			if ValidateStorage(s) == nil {
				t.Fatal("unsafe origin accepted")
			}
		})
	}
	for _, address := range []string{"host", "0.0.0.0", "192.0.2.0/24", "public", "storage.example", "::1"} {
		t.Run(address, func(t *testing.T) {
			s := base
			s.Addresses = []string{address}
			if ValidateStorage(s) == nil {
				t.Fatal("broad/non-IP egress accepted")
			}
		})
	}
}

func TestStorageRequiresExactReadinessSHA256(t *testing.T) {
	base := core.Storage{Endpoint: "https://storage.example", Bucket: "dataset-data", Region: "us-east-1", Addresses: []string{"192.0.2.10"}, CredentialsFile: "/private/credentials.json"}
	for _, hash := range []string{"", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("g", 64), strings.Repeat("a", 63) + "\n", " " + strings.Repeat("a", 63)} {
		base.ReadinessSHA256 = hash
		if ValidateStorage(base) == nil {
			t.Fatal("missing or malformed readiness hash accepted")
		}
	}
	for _, hash := range []string{strings.Repeat("a", 64), strings.Repeat("A", 64)} {
		base.ReadinessSHA256 = hash
		if err := ValidateStorage(base); err != nil {
			t.Fatalf("valid hexadecimal readiness hash refused: %v", err)
		}
	}
}

// A streaming peer that never reaches EOF must still be rejected after 4097
// bytes, and cancellation/Close must release its response body immediately.
func TestStorageMarkerConsumesAuthenticatedHTTPFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		hash   string
		want   string
	}{
		{name: "valid", status: http.StatusOK, body: "dedicated-health-object"},
		{name: "maximum", status: http.StatusOK, body: strings.Repeat("x", core.MaxReadinessBytes)},
		{name: "missing", status: http.StatusNotFound, body: "private-body", want: "storage readiness object unavailable"},
		{name: "unauthorized", status: http.StatusUnauthorized, want: "storage readiness object unavailable"},
		{name: "redirect", status: http.StatusTemporaryRedirect, want: "storage readiness object unavailable"},
		{name: "empty", status: http.StatusOK, want: "storage readiness object must contain 1..4096 bytes"},
		{name: "oversized", status: http.StatusOK, body: strings.Repeat("x", core.MaxReadinessBytes+1), want: "storage readiness object must contain 1..4096 bytes"},
		{name: "wrong-hash", status: http.StatusOK, body: "private-body", hash: strings.Repeat("0", 64), want: "storage readiness object hash mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				requests.Add(1)
				if request.Method != http.MethodGet || request.URL.Path != "/files" || request.URL.Query().Get("path") != core.ReadinessPath || request.Header.Get("X-Access-Token") != "currently-installed-token" {
					t.Error("marker read did not use the authenticated reserved file")
					response.WriteHeader(http.StatusUnauthorized)
					return
				}
				if tc.status == http.StatusTemporaryRedirect {
					response.Header().Set("Location", "/must-not-follow")
				}
				response.WriteHeader(tc.status)
				_, _ = response.Write([]byte(tc.body))
			}))
			defer server.Close()
			address, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(address.Port())
			if err != nil {
				t.Fatal(err)
			}
			client := server.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			worker := &Worker{client: client}
			hash := tc.hash
			if hash == "" {
				sum := sha256.Sum256([]byte(tc.body))
				hash = hex.EncodeToString(sum[:])
			}
			err = worker.readStorageMarker(context.Background(), core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: port}}}, core.Storage{ReadinessSHA256: hash}, "currently-installed-token")
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || err.Error() != tc.want {
				t.Fatalf("marker verdict = %v; want %s", err, tc.want)
			}
			if count := requests.Load(); count != 1 {
				t.Fatalf("marker made %d requests; redirects must not be followed", count)
			}
		})
	}
}

func TestStorageMarkerRejectsOversizedOpenHTTPStream(t *testing.T) {
	streamClosed := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/files" || request.URL.Query().Get("path") != core.ReadinessPath || request.Header.Get("X-Access-Token") != "currently-installed-token" {
			response.WriteHeader(http.StatusUnauthorized)
			return
		}
		if _, err := response.Write(bytes.Repeat([]byte("x"), core.MaxReadinessBytes+1)); err != nil {
			return
		}
		response.(http.Flusher).Flush()
		<-request.Context().Done()
		close(streamClosed)
	}))
	defer server.Close()
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(address.Port())
	if err != nil {
		t.Fatal(err)
	}
	worker := &Worker{client: server.Client()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- worker.readStorageMarker(ctx, core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: port}}}, core.Storage{ReadinessSHA256: strings.Repeat("0", 64)}, "currently-installed-token")
	}()
	select {
	case err := <-done:
		if err == nil || err.Error() != "storage readiness object must contain 1..4096 bytes" {
			t.Fatalf("oversized stream must fail closed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("marker reader waited for unbounded guest stream")
	}
	select {
	case <-streamClosed:
	case <-time.After(time.Second):
		t.Fatal("marker reader did not close oversized HTTP body")
	}
}

// The peer sends an oversized body but never EOF. A bounded HTTP credential
// reader must reject the first 8195 bytes immediately and close the stream;
// buffering the complete guest file would hang until the request timeout.
func TestCapturedCredentialsRejectOversizedOpenHTTPStream(t *testing.T) {
	streamClosed := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/files" || request.URL.Query().Get("path") != "/run/platform-storage/passwd" || request.Header.Get("X-Access-Token") != "captured-current-token" {
			response.WriteHeader(http.StatusUnauthorized)
			return
		}
		response.Header().Set("Content-Type", "application/octet-stream")
		if _, err := response.Write(bytes.Repeat([]byte("x"), 8195)); err != nil {
			return
		}
		response.(http.Flusher).Flush()
		<-request.Context().Done()
		close(streamClosed)
	}))
	defer server.Close()
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(address.Port())
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	worker := &Worker{client: client}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		data, err := worker.readCapturedCredentials(ctx, core.Instance{Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: port}}}, "captured-current-token")
		if len(data) != 0 {
			done <- errors.New("oversized guest data escaped the bounded reader")
			return
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || err.Error() != "captured credential file exceeds size limit" {
			t.Fatalf("oversized stream must fail closed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("credential reader waited for unbounded guest stream")
	}
	select {
	case <-streamClosed:
	case <-time.After(time.Second):
		t.Fatal("credential reader did not close oversized HTTP body")
	}
}
