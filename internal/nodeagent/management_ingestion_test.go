package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestCommandIngestionRealTransport(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, err)
			defer resources.Close()
			h := newHarnessConfig(t, resources, 24000, 24001)
			h.cfg.ManagementBodyTimeoutSeconds = 1
			h.agent, err = New(h.cfg, h.engine, resources)
			mustOK(t, err)
			tc, err := tlsMaterial(h.cfg.TLS, h.cfg.ID)
			mustOK(t, err)
			h.server = httptest.NewUnstartedServer(h.agent.Handler())
			h.server.EnableHTTP2 = h2
			h.server.TLS = tc
			h.server.StartTLS()
			transport, err := transport(h.controller, "controller", h.cfg.ID)
			mustOK(t, err)
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			before, admission := diagnosticChanges(t, h), diagnosticAdmission(t, h.agent)
			request := func(ctx context.Context, body io.Reader, auth bool) *http.Request {
				r, _ := http.NewRequestWithContext(ctx, "POST", h.server.URL+"/v1/commands", body)
				r.Header.Set(HeaderNodeID, h.cfg.ID)
				r.Header.Set(HeaderClusterID, h.cfg.ClusterID)
				r.Header.Set(HeaderGeneration, "0")
				if !auth {
					r.Header.Set(HeaderNodeID, "foreign-node")
				}
				return r
			}
			for _, tc := range []struct {
				name, body     string
				withheld, auth bool
				status         int
			}{
				{"incomplete", `{"format":3,"operation":`, true, true, 200},
				{"withheldEOF", `{"format":3,"operation":"info"}`, true, true, 200},
				{"malformedRemainder", `!`, true, true, 200},
				{"trailingRemainder", `{} {}`, true, true, 200},
				{"oversizeRemainder", `{"format":3,"operation":"` + strings.Repeat("x", 2<<20), true, true, 200},
				{"unknownField", `{"format":3,"unknown":true}`, false, true, 200},
				{"unauthorized", `{"format":3,"operation":"info"}`, false, false, 403},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
					defer cancel()
					var body io.Reader = strings.NewReader(tc.body)
					if tc.withheld {
						reader, writer := io.Pipe()
						defer reader.Close()
						defer writer.Close()
						body = reader
						go func() { io.WriteString(writer, tc.body) }()
					}
					result, err := client.Do(request(ctx, body, tc.auth))
					mustOK(t, err)
					raw, err := io.ReadAll(result.Body)
					result.Body.Close()
					mustOK(t, err)
					if result.StatusCode != tc.status || ctx.Err() != nil || h2 && result.ProtoMajor != 2 {
						t.Fatalf("refusal not bounded: status=%d proto=%s ctx=%v", result.StatusCode, result.Proto, ctx.Err())
					}
					if tc.auth {
						var out response
						mustOK(t, json.Unmarshal(raw, &out))
						if out.Code != "invalid_request" || !out.CleanupConfirmed || out.NativeStarted || out.Pending {
							t.Fatalf("preacceptance semantics changed: %+v", out)
						}
					}
					if diagnosticChanges(t, h) != before || !bytes.Equal(diagnosticAdmission(t, h.agent), admission) || h.engine.starts != 0 {
						t.Fatal("rejected ingestion changed journal/resources or dispatched engine")
					}
				})
			}
			// A valid authenticated info request remains usable after refusals.
			result, err := client.Do(request(context.Background(), strings.NewReader(`{"format":3,"operation":"info"}`), true))
			mustOK(t, err)
			defer result.Body.Close()
			var out response
			mustOK(t, json.NewDecoder(result.Body).Decode(&out))
			if out.Code != "" || result.StatusCode != 200 {
				t.Fatalf("valid sibling refused: %+v", out)
			}
		})
	}
}

// Interception fixtures buffer the reply, not the real transport's read control.
type managementDeadlineRecorder struct {
	*httptest.ResponseRecorder
	writer http.ResponseWriter
}

func (w *managementDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	return http.NewResponseController(w.writer).SetReadDeadline(deadline)
}

// Exercise the production authenticated relay for command, file, and declared
// application data, with response completion beyond the management allowance.
func TestManagementAllowanceDoesNotLimitDataResponses(t *testing.T) {
	var listeners [2]net.Listener
	for range 20 {
		first, err := net.Listen("tcp", "127.0.0.1:0")
		mustOK(t, err)
		port := first.Addr().(*net.TCPAddr).Port
		if port == 65535 {
			first.Close()
			continue
		}
		second, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port+1)))
		if err != nil {
			first.Close()
			continue
		}
		listeners = [2]net.Listener{first, second}
		break
	}
	if listeners[0] == nil {
		t.Fatal("cannot allocate owned adjacent relay listeners")
	}
	guest := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		select {
		case <-time.After(1200 * time.Millisecond):
			io.WriteString(w, "last\n")
		case <-r.Context().Done():
		}
	})
	for _, listener := range listeners {
		server := &http.Server{Handler: guest}
		go server.Serve(listener)
		defer server.Close()
	}
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	port := listeners[0].Addr().(*net.TCPAddr).Port
	h := newHarnessConfig(t, resources, port, port+1)
	h.cfg.ManagementBodyTimeoutSeconds = 1
	h.cfg.HTTPPorts = []int{8080}
	h.start()
	instance, err := h.client.Create(context.Background(), h.request())
	mustOK(t, err)
	for _, tc := range []struct {
		port         int
		method, path string
	}{
		{core.EnvdPort, "POST", "/process.Process/Start"},
		{core.EnvdPort, "GET", "/files"},
		{8080, "POST", "/application"},
	} {
		target, transport, err := h.client.DataTarget(context.Background(), instance.ID, instance.AccessToken, tc.port)
		mustOK(t, err)
		target.Path += tc.path
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		request, _ := http.NewRequestWithContext(ctx, tc.method, target.String(), strings.NewReader("input"))
		result, err := transport.RoundTrip(request)
		mustOK(t, err)
		body, err := io.ReadAll(result.Body)
		result.Body.Close()
		cancel()
		mustOK(t, err)
		if result.StatusCode != 200 || string(body) != "first\nlast\n" {
			t.Fatalf("long data response lost: port=%d path=%s status=%d body=%q", tc.port, tc.path, result.StatusCode, body)
		}
	}
	mustOK(t, h.client.Remove(context.Background(), instance.ID))
}

func TestNetworkManagementAllowanceConfigDefaultsAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.json")
	for _, tc := range []struct {
		input string
		want  int
	}{
		{`{}`, 10},
		{`{"listen":"127.0.0.1:0"}`, 10},
		{`{"listen":"127.0.0.1:0","managementBodyTimeoutSeconds":0}`, 10},
		{`{"listen":"127.0.0.1:0","managementBodyTimeoutSeconds":7}`, 7},
		{`{"managementBodyTimeoutSeconds":-1}`, 0},
		{`{"listen":"127.0.0.1:0","managementBodyTimeoutSeconds":9223372037}`, 0},
	} {
		mustOK(t, os.WriteFile(path, []byte(tc.input), 0600))
		cfg, err := Load(path)
		if tc.want == 0 {
			if err == nil {
				t.Fatalf("invalid allowance loaded: %s", tc.input)
			}
		} else if err != nil || cfg.ManagementBodyTimeoutSeconds != tc.want {
			t.Fatalf("%s: allowance %d, %v; want %d", tc.input, cfg.ManagementBodyTimeoutSeconds, err, tc.want)
		}
	}
	const invalid = -1
	if _, err := New(Config{ManagementBodyTimeoutSeconds: invalid}, nil, nil); err == nil || !strings.Contains(err.Error(), "managementBodyTimeoutSeconds") {
		t.Fatal("network constructor did not reject invalid allowance before effects")
	}
	agent := &Agent{cfg: Config{ManagementBodyTimeoutSeconds: invalid}}
	if err := agent.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "managementBodyTimeoutSeconds") {
		t.Fatal("HTTP startup did not reject invalid allowance before effects")
	}
}
