package worker

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/envd"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestDirectInitNoNIC(t *testing.T) {
	i := handshakeInstance(12345)
	var err error
	i.Egress, err = egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	fcMust(t, err)
	tr := firecracker.NewSlotPeerHTTPTransport()
	f := handshakeEngine(t, &Worker{client: &http.Client{Transport: tr, Timeout: 3 * time.Second}}, i)
	useDirectTemplate(t, f, true)
	f.jailStateDir = t.TempDir()
	f.configureGuestTransport(tr)
	defer f.EvictVsock(i.ID)
	path, err := firecracker.HostVsockUDSPath(f.jailStateDir, i.ID)
	fcMust(t, err)
	fcMust(t, os.MkdirAll(filepath.Dir(path), 0700))
	dir, err := os.Open(filepath.Dir(path))
	fcMust(t, err)
	defer dir.Close()
	ln, err := net.Listen("unix", fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path)))
	fcMust(t, err)
	var requests atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var init struct {
			GuestNetwork json.RawMessage
			AccessToken  string
		}
		if r.Method != "POST" || r.URL.Path != "/init" || json.NewDecoder(r.Body).Decode(&init) != nil || init.GuestNetwork != nil || init.AccessToken != i.AccessToken {
			t.Errorf("unexpected no-NIC request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		w.Header().Set("X-Envd-Version", envd.DefaultVersion)
		w.Header().Set("X-Envd-Init-Ready", "ready-v1")
		w.Header().Set("X-Envd-Process-Env-Mode", "explicit-v1")
		w.WriteHeader(204)
	})}
	go srv.Serve(fcVsockListener{ln})
	defer srv.Close()
	result, err := f.Provision(t.Context(), i, core.Storage{})
	if err != nil || requests.Load() != 1 || result.EnvdVersion != envd.DefaultVersion {
		t.Fatalf("requests=%d result=%+v err=%v", requests.Load(), result, err)
	}
}
