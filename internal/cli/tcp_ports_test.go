package cli_test

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"
)

func TestSandboxCreatePreservesTCPPorts(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			TCPPorts []uint16 `json:"tcpPorts"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || !slices.Equal(req.TCPPorts, []uint16{8080}) {
			t.Error("create lost tcpPorts while applying flags")
		}
		w.WriteHeader(201)
		io.WriteString(w, `{"sandboxID":"sb-tcp","envdAccessToken":"tok"}`)
	})
	file := f.write("create.json", []byte(`{"templateID":"base","tcpPorts":[8080]}`))
	if exit, res := f.run("json", "sandbox", "create", "--request-file", file, "--storage-mode", "none"); exit != 0 {
		t.Fatalf("create: %v", res)
	}
}
