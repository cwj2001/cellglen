//go:build linux

package nodeagent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

func TestCaptureHardwareFingerprint(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "private-fingerprint-state")
	got := CaptureHardwareFingerprint(missing)
	if got.Architecture != runtime.GOARCH || got.VCPUs != runtime.NumCPU() || got.TotalRAMBytes == 0 || got.StateFilesystem != "" {
		t.Fatalf("unexpected hardware fingerprint: %+v", got)
	}
	var uts unix.Utsname
	if unix.Uname(&uts) == nil {
		want := hardwareKernelRelease(unix.ByteSliceToString(uts.Release[:]))
		if got.KernelRelease != want {
			t.Errorf("kernel release = %q, want %q", got.KernelRelease, want)
		}
	}
	var fs unix.Statfs_t
	if unix.Statfs("/dev/shm", &fs) == nil && fs.Type == unix.TMPFS_MAGIC {
		if got := CaptureHardwareFingerprint("/dev/shm").StateFilesystem; got != "tmpfs" {
			t.Fatalf("state filesystem = %q, want tmpfs", got)
		}
	}
}

func TestHardwareFingerprintSanitizesLabels(t *testing.T) {
	for _, tt := range []struct{ name, cpuinfo, want string }{
		{"x86", "processor : 0\nSerial: private-serial\nmodel name\t: Intel(R) Xeon(R) @ 2.50GHz\n", "Intel(R) Xeon(R) @ 2.50GHz"},
		{"riscv", "uarch\t: sifive,u74-mc\n", "sifive,u74-mc"},
		{"unrelated", "Hardware: private-board\nSerial: private-serial\nIP: 192.0.2.17\n", ""},
		{"path", "model name: /private/work\n", ""},
		{"ip", "model name: CPU 192.0.2.17\n", ""},
		{"control", "model name: CPU\x00secret\n", ""},
		{"overlong", "model name: " + strings.Repeat("x", 129) + "\n", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := hardwareCPUModel(strings.NewReader(tt.cpuinfo)); got != tt.want {
				t.Errorf("CPU model = %q, want %q", got, tt.want)
			}
		})
	}
	const release = "5.14.0-687.17.1.el9_8.x86_64"
	if got := hardwareKernelRelease(release); got != release {
		t.Errorf("kernel release = %q, want %q", got, release)
	}
	for _, bad := range []string{"node.example.test", "6.8.0/path", "6.8.0-192.0.2.17", "6.8.0\x1b", "6.8.0-" + strings.Repeat("x", 64)} {
		if got := hardwareKernelRelease(bad); got != "" {
			t.Errorf("accepted unsafe release %q", got)
		}
	}
}

func TestHardwareFingerprintRequiresCharacterDevices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-device")
	mustOK(t, os.WriteFile(path, nil, 0600))
	if hardwareDeviceAvailable(path) || hardwareDeviceAvailable(path+"-missing") || !hardwareDeviceAvailable(os.DevNull) {
		t.Fatal("device availability failed to distinguish usable character devices from files")
	}
}

func TestHardwareFingerprintLocalStartup(t *testing.T) {
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	defer resources.Close()
	h := newHarnessConfig(t, resources, 12000, 12003)
	svc, err := NewLocal(h.cfg, h.engine, resources)
	mustOK(t, err)
	defer svc.Close()
	info, err := svc.Info(t.Context())
	mustOK(t, err)
	if hw := info.Heartbeat.Hardware; hw == nil || hw.Architecture != runtime.GOARCH || hw.VCPUs != runtime.NumCPU() {
		t.Fatalf("local hardware: %+v", hw)
	}
}

func TestHardwareFingerprintStartupInfoAndHeartbeat(t *testing.T) {
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30,
	})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 12000, 12003)
	posts := make(chan []byte, 1)
	controller := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/nodes/heartbeat" {
			t.Errorf("unexpected heartbeat request: %s %s", r.Method, r.URL.Path)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		posts <- body
		w.WriteHeader(http.StatusNoContent)
	}))
	controller.TLS, err = tlsMaterial(h.controller, h.cfg.ControllerIdentity)
	mustOK(t, err)
	controller.StartTLS()
	t.Cleanup(controller.Close)
	h.cfg.ControlPlaneURL = controller.URL
	h.start()

	ctx := t.Context()
	check := func(want *core.NodeHardwareFingerprint) {
		t.Helper()
		info, err := h.client.Info(ctx)
		mustOK(t, err)
		h.agent.heartbeat(ctx)
		var body []byte
		select {
		case body = <-posts:
		default:
			t.Fatal("controller did not receive heartbeat")
		}
		var payload HeartbeatPayload
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		mustOK(t, decoder.Decode(&payload))
		if want == nil {
			if info.Heartbeat.Hardware != nil || payload.Hardware != nil || bytes.Contains(body, []byte(`"hardware":`)) || bytes.Contains(fixtureJSON(t, info), []byte(`"hardware":`)) {
				t.Fatal("uninitialized agent changed the legacy Info or heartbeat wire format")
			}
			return
		}
		if info.Heartbeat.Hardware == nil || *info.Heartbeat.Hardware != *want {
			t.Fatalf("remote Info hardware = %+v, want %+v", info.Heartbeat.Hardware, want)
		}
		if payload.Hardware == nil || *payload.Hardware != *want {
			t.Fatalf("posted heartbeat hardware = %+v, want %+v", payload.Hardware, want)
		}
	}
	check(nil)
	h.agent.InitHardware()
	info, err := h.agent.Info(ctx)
	mustOK(t, err)
	fingerprint := info.Heartbeat.Hardware
	if fingerprint == nil || fingerprint.Architecture != runtime.GOARCH || fingerprint.VCPUs != runtime.NumCPU() {
		t.Fatalf("local startup Info did not publish hardware: %+v", fingerprint)
	}
	check(fingerprint)
	want := *fingerprint
	fingerprint.Architecture = "changed by caller"
	mustOK(t, h.client.ApplyPolicy(ctx, NodePolicy{Version: info.PolicyVersion + 1, Draining: true, MaxInstances: info.MaxInstances, MaxSnapshots: info.MaxSnapshots}))
	check(&want)
}
