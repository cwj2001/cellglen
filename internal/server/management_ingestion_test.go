package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The actual authenticated creation handler must reject before touching its
// deliberately absent execution router. No engine/native adapter is involved.
func TestManagementIngestionAllowance(t *testing.T) {
	gateway := &sandboxGateway{cfg: Config{ManagementBodyTimeoutSeconds: 1}, apiKeyHash: sha256.Sum256([]byte("test-key"))}
	s := httptest.NewServer(gateway.api(gateway.create))
	defer s.Close()
	conn, err := net.Dial("tcp", s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	started := time.Now()
	// A complete JSON value without the final HTTP chunk must not be accepted.
	fmt.Fprint(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nX-API-KEY: test-key\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n")
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("server did not bound withheld EOF: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 400 || !response.Close || !strings.Contains(string(body), "invalid creation request") || time.Since(started) > 2500*time.Millisecond {
		t.Fatalf("invalid preacceptance response: status=%d close=%v body=%q err=%v elapsed=%s", response.StatusCode, response.Close, body, err, time.Since(started))
	}
}

func TestManagementIngestionPreservesPublicRejections(t *testing.T) {
	gateway := &sandboxGateway{cfg: Config{ManagementBodyTimeoutSeconds: 1}, apiKeyHash: sha256.Sum256([]byte("test-key"))}
	s := httptest.NewServer(gateway.api(gateway.create))
	defer s.Close()
	for _, tc := range []struct {
		body, key string
		status    int
	}{
		{`{}`, "wrong", 401},
		{`!`, "test-key", 400},
		{`{} {}`, "test-key", 400},
		{`{"unknown":true}`, "test-key", 400},
		{`{"metadata":{"value":"` + strings.Repeat("x", 64<<10) + `"}}`, "test-key", 400},
	} {
		request, _ := http.NewRequest("POST", s.URL, strings.NewReader(tc.body))
		request.Header.Set("X-API-KEY", tc.key)
		response, err := s.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != tc.status || strings.Contains(string(body), tc.key) {
			t.Fatalf("rejection changed: status=%d body=%q err=%v", response.StatusCode, body, err)
		}
	}
}

func TestManagementIngestionAllowanceHTTP2(t *testing.T) {
	gateway := &sandboxGateway{cfg: Config{ManagementBodyTimeoutSeconds: 1}, apiKeyHash: sha256.Sum256([]byte("test-key"))}
	server := httptest.NewUnstartedServer(gateway.api(gateway.create))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	request, _ := http.NewRequestWithContext(ctx, "POST", server.URL, reader)
	request.Header.Set("X-API-KEY", "test-key")
	go func() { io.WriteString(writer, `{}`) }()
	result, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(result.Body)
	result.Body.Close()
	if err != nil || result.StatusCode != 400 || result.ProtoMajor != 2 || ctx.Err() != nil || !strings.Contains(string(body), "invalid creation request") {
		t.Fatalf("H2 handler accepted/unbounded incomplete input: status=%d proto=%s body=%q err=%v ctx=%v", result.StatusCode, result.Proto, body, err, ctx.Err())
	}
}

func TestManagementAllowanceConfigDefaultsAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.json")
	for _, tc := range []struct {
		input string
		want  int
	}{
		{`{}`, 10},
		{`{"managementBodyTimeoutSeconds":0}`, 10},
		{`{"managementBodyTimeoutSeconds":7}`, 7},
		{`{"managementBodyTimeoutSeconds":-1}`, 0},
		{`{"managementBodyTimeoutSeconds":9223372037}`, 0},
	} {
		if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if tc.want == 0 {
			if err == nil {
				t.Fatalf("invalid allowance loaded: %s", tc.input)
			}
		} else if err != nil || cfg.ManagementBodyTimeoutSeconds != tc.want {
			t.Fatalf("%s: allowance %d, %v; want %d", tc.input, cfg.ManagementBodyTimeoutSeconds, err, tc.want)
		}
	}
	if _, err := New(context.Background(), Config{ManagementBodyTimeoutSeconds: -1}); err == nil || !strings.Contains(err.Error(), "managementBodyTimeoutSeconds") {
		t.Fatal("constructor did not reject invalid input allowance before effects")
	}
}
