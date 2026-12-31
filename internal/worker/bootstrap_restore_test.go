package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/envd"
	"github.com/cwj2001/cellglen/internal/guestvolume"
)

func frozenRestoreGuest(t *testing.T, token string, fork bool) *handshakeGuest {
	t.Helper()
	g := newHandshakeGuest(t)
	g.cfg.CgroupRoot = filepath.Join(g.cfg.NetworkRootDir, "cgroups")
	g.cfg.BrokerCADir = filepath.Join(g.cfg.NetworkRootDir, "run/broker")
	g.cfg.SystemCABundlePath = filepath.Join(g.cfg.NetworkRootDir, "etc/system-ca.pem")
	g.cfg.RuntimeSync = func(timestamp int64, seed []byte, rotate bool) error {
		frozen, err := os.ReadFile(filepath.Join(g.cfg.CgroupRoot, "user/cgroup.freeze"))
		if err != nil || string(frozen) != "1" || timestamp <= 0 || len(seed) != 32 || rotate != fork {
			return errors.New("unexpected restore runtime sync or premature thaw")
		}
		return nil
	}
	g.reset()
	init := httptest.NewRequest("POST", "/init", strings.NewReader(`{"accessToken":"`+token+`"}`))
	freeze := httptest.NewRequest("POST", "/freeze", nil)
	freeze.Header.Set("X-Access-Token", token)
	for _, r := range []*http.Request{init, freeze} {
		rec := httptest.NewRecorder()
		g.active.Load().Handler().ServeHTTP(rec, r)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("snapshot %s: %d", r.URL.Path, rec.Code)
		}
	}
	return g
}

func TestFCRestoreFrozenStorageAndVolumes(t *testing.T) {
	oldToken := strings.Repeat("b", 64)
	g := frozenRestoreGuest(t, oldToken, true)
	root := g.cfg.NetworkRootDir
	fcMust(t, os.WriteFile(filepath.Join(root, core.ReadinessPath), []byte(handshakeMarker), 0644))
	var mu sync.Mutex
	var calls []string
	w, i := loopbackEnvd(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		frozen, err := os.ReadFile(filepath.Join(g.cfg.CgroupRoot, "user/cgroup.freeze"))
		if err != nil || string(frozen) != "1" && string(frozen) != "0" {
			t.Errorf("cannot observe guest freezer: %v", err)
		}
		token := oldToken
		if string(frozen) == "0" {
			token = handshakeToken
		}
		if r.Header.Get("X-Access-Token") != token {
			t.Errorf("%s used wrong identity for freezer state %s", r.URL.Path, frozen)
		}
		path := r.URL.Path
		if path == "/files" {
			path = r.URL.Query().Get("path")
		}
		calls = append(calls, path+":"+string(frozen))
		switch path {
		case guestvolume.MountPath:
			// Simulate the native block-device operation, not a root process.
			req, err := decodeFCGuestVolumeRequest(r, oldToken)
			want := guestvolume.Request{Device: "/dev/vdb", MountPath: "/workspace"}
			if err != nil || req != want {
				t.Errorf("invalid frozen volume mount: %+v, %v", req, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/process.Process/Start":
			// Only the s3fs check is simulated as a root process.
			var req envd.StartRequest
			if _, err := io.CopyN(io.Discard, r.Body, 5); err != nil || json.NewDecoder(r.Body).Decode(&req) != nil ||
				req.Tag == nil || *req.Tag != "_system" || req.Process == nil || len(req.Process.Args) != 3 {
				t.Error("invalid frozen system command")
				w.WriteHeader(400)
				return
			}
			if req.Process.Args[2] != storageReady {
				t.Error("unexpected frozen system command")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			calls[len(calls)-1] = "storage:" + string(frozen)
			resp := guestProcessResponse(0)
			defer resp.Body.Close()
			w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
			_, _ = io.Copy(w, resp.Body)
		case "/run/platform-storage/passwd":
			_, _ = io.WriteString(w, "fixture:fixture\n")
		case "/bootstrap/restore-v1":
			g.active.Load().Handler().ServeHTTP(w, r)
		default:
			g.ServeHTTP(w, r)
		}
	}), nil)
	i.Egress = guestCapture(t, false, false, 1)
	i.StorageMode, i.StorageBindingID = "binding", "dataset"
	storage := core.Storage{Endpoint: "https://storage.example", Bucket: "dataset", Region: "us-east-1", Addresses: []string{"192.0.2.10"},
		CredentialsFile: filepath.Join(t.TempDir(), "credentials"), ReadinessSHA256: digestBytes([]byte(handshakeMarker))}
	fcMust(t, os.WriteFile(storage.CredentialsFile, []byte(`{"accessKey":"fixture","secretKey":"fixture"}`), 0600))
	f := handshakeEngine(t, w, i)
	f.validatedTemplate.VolumeSlots = 1
	f.SetGuestVolumeMounts(true)
	ctx := WithVolumeDrives(t.Context(), []FCVolumeDrive{{VolumeID: "disk", HostPath: "/images/disk"}})
	snap := core.Snapshot{ID: "captured", EngineRef: "platform-captured:capture", AccessToken: oldToken, Egress: i.Egress,
		StorageMode: i.StorageMode, StorageBindingID: i.StorageBindingID, Endpoint: storage.Endpoint, Bucket: storage.Bucket}
	result, err := f.Restore(ctx, i, storage, snap)
	fcMust(t, err)
	mu.Lock()
	defer mu.Unlock()
	want := []string{"/health:1", "/bootstrap/network-v1:1", guestvolume.MountPath + ":1", "/run/platform-storage/passwd:1", "storage:1",
		core.ReadinessPath + ":1", "/bootstrap/restore-v1:1", core.ReadinessPath + ":0", "/health:0"}
	if !slices.Equal(calls, want) || result.EnvdVersion != envd.DefaultVersion {
		t.Fatalf("storage restore version=%q, requests=%v, want %v", result.EnvdVersion, calls, want)
	}
}

type restoreStateDriver struct {
	*fcCycleDriver
	reported string
}

func (d *restoreStateDriver) State(context.Context, string) (string, error) {
	return d.reported, nil
}

func TestFCRestoreContinuationThawBoundary(t *testing.T) {
	for _, mode := range []string{"running", "paused", "uncertain-ack"} {
		t.Run(mode, func(t *testing.T) {
			f, cycle, i := fcCycleFixture(t)
			g := frozenRestoreGuest(t, i.AccessToken, false)
			var posts atomic.Int32
			w, peer := loopbackEnvd(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/health":
				case "/bootstrap/restore-v1":
					posts.Add(1)
					if mode == "uncertain-ack" {
						w = handshakeWriter{w, func(h http.Header) { h.Add(restoreBootstrapHeader, "ambiguous") }}
					}
				default:
					t.Errorf("unexpected continuation RPC: %s", r.URL.Path)
				}
				g.active.Load().Handler().ServeHTTP(w, r)
			}), nil)
			i.Ports = peer.Ports
			snap, intent := fcHibernate(t, f, i, "suspended")
			f.w.client = w.client
			driver := &restoreStateDriver{fcCycleDriver: cycle, reported: "Running"}
			if mode == "paused" {
				driver.reported = "Paused"
			}
			f.driver = driver
			err := f.RestoreSuspended(t.Context(), i, core.Storage{}, snap, intent)
			record, readErr := f.w.readSuspension(i)
			fcMust(t, readErr)
			frozen := string(fcBytes(t, filepath.Join(g.cfg.CgroupRoot, "user/cgroup.freeze")))
			if mode == "running" {
				fcMust(t, err)
				run, err := f.fcSuspensionRun(t.Context(), i)
				fcMust(t, err)
				if posts.Load() != 1 || frozen != "0" || record.Phase != "running" || record.Run != run {
					t.Fatalf("continuation posts=%d frozen=%s witness=%+v", posts.Load(), frozen, record)
				}
				return
			}
			var startup *StartupError
			if !errors.As(err, &startup) || startup.CleanupComplete() || cycle.process == nil || record.Phase != "restore-intent" {
				t.Fatalf("unconfirmed thaw lost custody or advanced witness: err=%v witness=%+v", err, record)
			}
			if mode == "paused" && (posts.Load() != 0 || frozen != "1") || mode == "uncertain-ack" && (posts.Load() != 1 || frozen != "0") {
				t.Fatalf("unexpected thaw boundary: posts=%d frozen=%s", posts.Load(), frozen)
			}
		})
	}
}

func TestFCStepRewindClearsStaleBrokerBeforeThaw(t *testing.T) {
	for _, protocol := range []string{"restore-v1", "legacy"} {
		t.Run(protocol, func(t *testing.T) {
			f, _, i, snap, _ := fcRewindFixture(t, false)
			f.SetBrokerProvider(restoreTestBroker{t: t})
			g := frozenRestoreGuest(t, i.AccessToken, false)
			ca := filepath.Join(g.cfg.BrokerCADir, "ca.pem")
			var calls []string
			f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				switch r.URL.Path {
				case "/bootstrap/restore-v1", "/broker/ca":
					calls = append(calls, r.URL.Path)
					if protocol == "legacy" && r.URL.Path == "/bootstrap/restore-v1" {
						rec.WriteHeader(http.StatusNotFound)
						break
					}
					if got := string(fcBytes(t, filepath.Join(g.cfg.CgroupRoot, "user/cgroup.freeze"))); got != "1" {
						t.Fatal("broker cleanup attempted after thaw")
					}
					g.active.Load().Handler().ServeHTTP(rec, r)
				case "/unfreeze":
					calls = append(calls, r.URL.Path)
					if _, err := os.Stat(ca); !os.IsNotExist(err) {
						t.Fatal("legacy thaw dispatched with stale broker CA")
					}
					g.ServeHTTP(rec, r)
				default:
					g.ServeHTTP(rec, r)
				}
				return rec.Result(), nil
			})
			stale, err := egressbroker.GenerateEphemeralCA(i.ID)
			fcMust(t, err)
			defer stale.Close()
			fcMust(t, os.WriteFile(g.cfg.SystemCABundlePath, stale.CertPEM(), 0644))
			placeholder := "cg_ph_" + strings.Repeat("a", 24)
			fcMust(t, f.w.syncBrokerCA(t.Context(), i, i.AccessToken, stale.CertPEMString(), map[string]string{"API_KEY": placeholder}))
			checkEnv := func(want bool) {
				t.Helper()
				res, err := f.w.expectResponse(t.Context(), i, http.MethodGet, "/envs", i.AccessToken, nil, http.StatusOK)
				fcMust(t, err)
				if strings.Contains(string(res.body), placeholder) != want {
					t.Fatalf("expected broker placeholder present=%t", want)
				}
			}
			checkEnv(true)
			calls = nil
			fcMust(t, f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap))
			checkEnv(false)
			want := []string{"/bootstrap/restore-v1"}
			if protocol == "legacy" {
				want = append(want, "/broker/ca", "/unfreeze")
			}
			if _, err := os.Stat(ca); !os.IsNotExist(err) || !slices.Equal(calls, want) {
				t.Fatalf("stale broker CA after rewind: stat=%v calls=%v", err, calls)
			}
			if got := string(fcBytes(t, filepath.Join(g.cfg.CgroupRoot, "user/cgroup.freeze"))); got != "0" {
				t.Fatal("rewound guest did not thaw")
			}
			fcMust(t, f.Remove(t.Context(), i))
		})
	}
}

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
			if tc.fork {
				i.AccessToken = strings.Repeat("b", 64)
				snap.Egress.CredentialRoutes = []string{"stale"}
				fcMust(t, os.Mkdir(g.cfg.BrokerCADir, 0700))
				fcMust(t, os.WriteFile(filepath.Join(g.cfg.BrokerCADir, "ca.pem"), []byte("stale"), 0600))
			} else {
				snap.AccessToken = strings.Repeat("c", 64)
			}
			f := &Firecracker{w: w}
			opts := restoreBootstrapOptions{fork: tc.fork, inlineNetwork: true}
			if tc.inline {
				opts.retainOnThaw = new(bool)
			}
			applied, version, err := f.bootstrapRestoredGuest(t.Context(), w, i, guestSlot(i.Egress, 2), &snap, opts)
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
			retain := false
			applied, version, err := new(Firecracker).bootstrapRestoredGuest(t.Context(), w, i, fcNetwork{}, &core.Snapshot{}, restoreBootstrapOptions{rewind: true, retainOnThaw: &retain})
			if calls.Load() != 1 || applied || version != "" || (err != nil) != tc.fail || retain != tc.fail {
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
	applied, _, err := f.bootstrapRestoredGuest(t.Context(), w, i, fcNetwork{}, &core.Snapshot{}, restoreBootstrapOptions{})
	if !applied || err != nil {
		t.Fatalf("broker bootstrap: applied=%v error=%v", applied, err)
	}
}
