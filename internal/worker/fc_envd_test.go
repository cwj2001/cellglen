package worker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestFirecrackerShellConnect(t *testing.T) {
	for _, code := range []int{0, 73, 74} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				user, password, ok := r.BasicAuth()
				if r.URL.Path != "/process.Process/Start" || r.Header.Get("X-Access-Token") != "current-token" || !ok || user != "root" || password != "" {
					t.Error("incorrect envd shell authority")
				}
				var h [5]byte
				if _, e := io.ReadFull(r.Body, h[:]); e != nil {
					t.Error(e)
					return
				}
				body := make([]byte, binary.BigEndian.Uint32(h[1:]))
				if _, e := io.ReadFull(r.Body, body); e != nil {
					t.Error(e)
					return
				}
				var process struct {
					Process struct {
						Cmd      string   `json:"cmd"`
						Args     []string `json:"args"`
						ClearEnv bool     `json:"clearEnv"`
					} `json:"process"`
				}
				if json.Unmarshal(body, &process) != nil || process.Process.Cmd != "/bin/sh" || !process.Process.ClearEnv || len(process.Process.Args) != 3 {
					t.Error("invalid envd shell request")
				}
				w.Header().Set("Content-Type", "application/connect+json")
				exitError := ""
				if code != 0 {
					exitError = "exit status " + strconv.Itoa(code)
				}
				endEvent, _ := json.Marshal(map[string]any{"event": map[string]any{"end": map[string]any{"exitCode": code, "exited": true, "error": exitError}}})
				for _, event := range []string{`{"event":{"start":{"pid":123}}}`, string(endEvent)} {
					binary.BigEndian.PutUint32(h[1:], uint32(len(event)))
					w.Write(h[:])
					io.WriteString(w, event)
				}
			}))
			defer server.Close()
			tr := firecracker.NewSlotPeerHTTPTransport()
			defer tr.CloseIdleConnections()
			tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != testSlotOneEnvd {
					return nil, errors.New("shell request did not target the slot peer")
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, network, server.Listener.Addr().String())
			}
			i := core.Instance{ID: "shell", Ports: []core.PortMapping{{GuestPort: core.EnvdPort}}}
			f := newTestPeerEngine(&Worker{client: &http.Client{Transport: tr}}, i.ID)
			e := f.shell(t.Context(), i, "current-token", "true")
			if code == 0 && e != nil {
				t.Fatal(e)
			}
			if code != 0 {
				var exit fcProcessExit
				if !errors.As(e, &exit) || int(exit) != code {
					t.Fatalf("exit %d: %v", code, e)
				}
			}
		})
	}
}
