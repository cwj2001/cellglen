package worker

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/envd"
)

func TestBootstrapRestoredGuestLiveEnvd(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		fork, inline, legacy bool
	}{
		{"fork", true, true, false},
		{"continuation", false, false, false},
		{"legacy", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newHandshakeGuest(t)
			root := g.cfg.NetworkRootDir
			g.cfg.CgroupRoot = filepath.Join(root, "cgroups")
			g.cfg.BrokerCADir = filepath.Join(root, "run/broker")
			g.cfg.SystemCABundlePath = filepath.Join(root, "etc/system-ca.pem")
			var synced atomic.Int32
			g.cfg.RuntimeSync = func(timestamp int64, seed []byte, rotate bool) error {
				if timestamp != 1725000000000000000 || len(seed) != 32 || rotate != tc.fork {
					t.Errorf("runtime sync timestamp=%d seed length=%d rotate=%t", timestamp, len(seed), rotate)
				}
				synced.Add(1)
				return nil
			}
			g.reset()
			handler := g.active.Load().Handler()
			var posts, probes atomic.Int32
			w, i := versionHTTPWorker(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /health":
					probes.Add(1)
				case "POST /bootstrap/restore-v1":
					posts.Add(1)
					if r.Header.Get("X-Access-Token") != handshakeToken {
						t.Error("bootstrap was not authenticated with the pre-restore token")
					}
				default:
					t.Errorf("extra guest RPC: %s %s", r.Method, r.URL.Path)
				}
				if tc.legacy {
					g.ServeHTTP(w, r) // the legacy route allowlist has no restore endpoint
					return
				}
				handler.ServeHTTP(w, r)
			})
			local := func(method, path, token, body string, status int) {
				t.Helper()
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Header.Set("X-Access-Token", token)
				res := httptest.NewRecorder()
				handler.ServeHTTP(res, r)
				if res.Code != status {
					t.Fatalf("%s %s: received %d want %d", method, path, res.Code, status)
				}
			}
			local("POST", "/init", "", `{"accessToken":"`+handshakeToken+`"}`, 204)
			local("POST", "/freeze", handshakeToken, "", 204)
			health, err := waitHealthWith(t.Context(), w, i)
			fcMust(t, err)
			if health.restoreBootstrapCap != "restore-v1" || health.guestNetworkCap != "native-v1" || health.envdVersion != envd.DefaultVersion {
				t.Fatalf("wrong health capabilities: %+v", health)
			}
			i.Metadata = map[string]string{"cellglen.io/rollout-seed": "51", "cellglen.io/fixed-clock-unix": "1725000000"}
			i.EnvVars = map[string]string{"CELLGLEN_ROLLOUT_SEED": "51", "CELLGLEN_FIXED_CLOCK_UNIX": "1725000000"}
			i.Egress = guestCapture(t, false, false, 1)
			snap := core.Snapshot{AccessToken: handshakeToken}
			var cont *suspensionWitness
			if tc.fork {
				i.AccessToken = strings.Repeat("b", 64)
				snap.Egress.CredentialRoutes = []string{"stale"}
				fcMust(t, os.Mkdir(g.cfg.BrokerCADir, 0700))
				fcMust(t, os.WriteFile(filepath.Join(g.cfg.BrokerCADir, "ca.pem"), []byte("stale"), 0600))
			} else {
				cont = &suspensionWitness{}
				snap.AccessToken = strings.Repeat("c", 64)
			}
			f := &Firecracker{w: w}
			applied, version, err := f.bootstrapRestoredGuest(t.Context(), w, i, guestSlot(i.Egress, 2), snap, cont, false, true, tc.inline)
			fcMust(t, err)
			if probes.Load() != 1 || posts.Load() != 1 {
				t.Fatalf("probes=%d posts=%d", probes.Load(), posts.Load())
			}
			if tc.legacy {
				if applied || version != "" || synced.Load() != 0 {
					t.Fatal("legacy 404 did not select fallback")
				}
				local("GET", "/envs", handshakeToken, "", 200)
				return
			}
			if !applied || version != envd.DefaultVersion || synced.Load() != 1 {
				t.Fatalf("applied=%v version=%q runtime syncs=%d", applied, version, synced.Load())
			}
			if tc.fork {
				local("GET", "/envs", handshakeToken, "", 401)
				if _, err := os.Stat(filepath.Join(g.cfg.BrokerCADir, "ca.pem")); !os.IsNotExist(err) {
					t.Fatal("credential-stripped fork did not remove captured CA")
				}
			}
			local("GET", "/envs", i.AccessToken, "", 200)
			if !strings.Contains(string(fcBytes(t, filepath.Join(root, "etc/resolv.conf"))), "nameserver 192.0.2.1\n") {
				t.Fatal("stale slot DNS survived restore")
			}
			want := "export CELLGLEN_ROLLOUT_SEED=51\nexport CELLGLEN_FIXED_CLOCK_UNIX=1725000000\nunset CELLGLEN_ROLLOUT_BRANCH\n"
			fcAssertImage(t, filepath.Join(root, "run/cellglen-rollout.sh"), []byte(want), 0644)
			frozen := "1"
			if tc.inline {
				frozen = "0"
			}
			if got := string(fcBytes(t, filepath.Join(g.cfg.CgroupRoot, "user/cgroup.freeze"))); got != frozen {
				t.Fatalf("cgroup.freeze=%s, want %s", got, frozen)
			}
		})
	}
}

func TestRestoreBootstrapAcknowledgementAndRedirects(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		header []string
		fail   bool
	}{
		{"absent", 204, nil, false},
		{"ambiguous", 204, []string{"applied-v1", "applied-v1"}, true},
		{"incorrect", 204, []string{"restore-v1"}, true},
		{"unauthorized", 401, nil, true},
		{"failure", 500, nil, true},
		{"redirect", 307, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			w, i := versionHTTPWorker(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/bootstrap/restore-v1" {
					t.Error("followed a redirect with guest credentials")
				}
				for _, value := range tc.header {
					w.Header().Add(restoreBootstrapHeader, value)
				}
				w.Header().Set("Location", "/redirected")
				w.WriteHeader(tc.status)
			})
			applied, version, err := new(Firecracker).bootstrapRestoredGuest(t.Context(), w, i, fcNetwork{}, core.Snapshot{}, &suspensionWitness{}, true, true, true)
			if calls.Load() != 1 || applied || version != "" || (err != nil) != tc.fail {
				t.Fatalf("requests=%d applied=%t version=%q err=%v", calls.Load(), applied, version, err)
			}
		})
	}
}

type restoreTestBroker struct {
	BrokerProvider
	t *testing.T
}

func (b restoreTestBroker) BrokerRestoreFor(id string, routes []string) (BrokerInitData, error) {
	if id != "version-response" || !slices.Equal(routes, []string{"openai"}) {
		b.t.Fatal("wrong broker restore identity")
	}
	return BrokerInitData{CAPEM: "public certificate", EnvVars: map[string]string{"API_KEY": "placeholder"}}, nil
}

func TestRestoreBootstrapBrokerAndHealthDowngrade(t *testing.T) {
	w, i := versionHTTPWorker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Header().Add(restoreBootstrapHeader, "restore-v1")
			w.Header().Add(restoreBootstrapHeader, "restore-v1")
		} else {
			var payload restoreBootstrapPayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.BrokerCA == nil || payload.BrokerCA.Clear ||
				payload.BrokerCA.CAPem != "public certificate" || payload.BrokerCA.EnvVars["API_KEY"] != "placeholder" ||
				payload.GuestNetwork != nil || payload.RotateAccessToken != "" || payload.Unfreeze || payload.RuntimeSync.RotateIdentity {
				t.Error("wrong broker/continuation payload")
			}
			w.Header().Set(restoreBootstrapHeader, "applied-v1")
		}
		w.WriteHeader(204)
	})
	health, err := waitHealthWith(t.Context(), w, i)
	fcMust(t, err)
	if health.restoreBootstrapCap != "" {
		t.Fatal("trusted an ambiguous health capability")
	}
	i.Egress = egress.Captured{CredentialRoutes: []string{"openai"}}
	f := &Firecracker{broker: restoreTestBroker{t: t}}
	applied, _, err := f.bootstrapRestoredGuest(t.Context(), w, i, fcNetwork{}, core.Snapshot{}, &suspensionWitness{}, true, true, false)
	if !applied || err != nil {
		t.Fatalf("broker bootstrap: applied=%v error=%v", applied, err)
	}
}
