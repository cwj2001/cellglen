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
			TCPPorts   []uint16 `json:"tcpPorts"`
			HTTPPorts  []int    `json:"httpPorts"`
			SharedDirs []struct {
				Name      string `json:"name"`
				GuestPath string `json:"guestPath"`
				ReadOnly  bool   `json:"readOnly"`
			} `json:"sharedDirs"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || !slices.Equal(req.TCPPorts, []uint16{8080}) {
			t.Error("create lost tcpPorts while applying flags")
		}
		if req.HTTPPorts == nil || len(req.HTTPPorts) != 0 {
			t.Error("create discarded an explicit HTTP deny-all")
		}
		if len(req.SharedDirs) != 1 || req.SharedDirs[0].Name != "data" || req.SharedDirs[0].GuestPath != "/mnt/data" || !req.SharedDirs[0].ReadOnly {
			t.Error("create changed the read-only directory grant")
		}
		w.WriteHeader(201)
		io.WriteString(w, `{"sandboxID":"sb-tcp","envdAccessToken":"tok"}`)
	})
	file := f.write("create.json", []byte(`{"templateID":"base","tcpPorts":[8080],"httpPorts":[],"sharedDirs":[{"name":"data","guestPath":"/mnt/data","readOnly":true}]}`))
	if exit, res := f.run("json", "sandbox", "create", "--request-file", file, "--storage-mode", "none"); exit != 0 {
		t.Fatalf("create: %v", res)
	}
}
