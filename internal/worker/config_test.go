package worker

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestWorkerRuntimeConfigUpgradeAndValidation(t *testing.T) {
	const legacy = `{"firecracker":"/opt/fc","kernel":"/opt/kernel","helper":"/opt/helper","templateDir":"/opt/tpl","home":"/home/node","cpuCount":1,"memoryMB":128,"diskSizeMB":512,"operationTimeoutSeconds":60}`
	var old Config
	if err := json.Unmarshal([]byte(legacy), &old); err != nil {
		t.Fatal(err)
	}
	if err := ValidateConfigFields(old); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	if !old.uffdHotsetEnabled() {
		t.Fatal("legacy worker lost default hotset")
	}
	if data, err := json.Marshal(old); err != nil || string(data) != legacy {
		t.Fatalf("legacy worker custody changed: %s, %v", data, err)
	}
	cfg := old
	if err := json.Unmarshal([]byte(`{"uffdHotset":false,"helperSocket":"/run/custom/helper.sock"}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := ValidateConfigFields(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Equal(old) || !cfg.Equal(cfg.normalized()) || cfg.uffdHotsetEnabled() {
		t.Fatal("new settings not preserved by the worker config")
	}
	copy := cfg.normalized()
	*copy.UFFDHotset = true
	if cfg.uffdHotsetEnabled() || cfg.Equal(copy) {
		t.Fatal("normalization did not isolate UFFD hotset pointer")
	}
	t.Setenv("CELLGLEN_UFFD_HOTSET", "on")
	if !cfg.uffdHotsetEnabled() {
		t.Fatal("environment did not override JSON disable")
	}
	t.Setenv("CELLGLEN_UFFD_HOTSET", " OFF ")
	if copy.uffdHotsetEnabled() {
		t.Fatal("environment did not override JSON enable")
	}
	for _, invalid := range []Config{{HelperSocket: "@abstract"}, {HelperSocket: "/run/../helper.sock"}} {
		if ValidateTemplatesFields(invalid, false) == nil {
			t.Fatalf("accepted invalid runtime setting: %+v", invalid)
		}
	}
}

func TestWorkloadPidsMaxRuntimeConfig(t *testing.T) {
	for _, limit := range []int{-1, 1, 31, 1048577} {
		if err := (Config{WorkloadPidsMax: limit}).validateRuntimeConfig(); err == nil {
			t.Errorf("accepted workloadPidsMax=%d", limit)
		}
	}
	for _, limit := range []int{0, 32, 1048576} {
		cfg := Config{WorkloadPidsMax: limit}
		if err := cfg.validateRuntimeConfig(); err != nil {
			t.Errorf("rejected workloadPidsMax=%d: %v", limit, err)
		}
	}
	if (Config{WorkloadPidsMax: 32}).Equal(Config{WorkloadPidsMax: 1048576}) {
		t.Error("different workload PID limits were treated as the same worker configuration")
	}
}

func TestWorkerMemBackendSelection(t *testing.T) {
	cfg := Config{Firecracker: "/opt/firecracker", Kernel: "/opt/kernel", Helper: "/opt/helper", Home: "/home/node", TemplateDir: "/opt/tpl", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 512, OperationTimeoutSeconds: 60}
	engine := func(mode string, probe error) *Firecracker {
		t.Helper()
		c := cfg
		if err := json.Unmarshal([]byte(`{"memBackend":"`+mode+`"}`), &c); err != nil {
			t.Fatal(err)
		}
		if err := ValidateConfigFields(c); err != nil || c.MemBackend != mode || c.Equal(cfg) != (mode == "") {
			t.Fatalf("config %q: %+v, %v", mode, c, err)
		}
		f := &Firecracker{w: &Worker{config: c}, driver: &fcUFFDTestDriver{}}
		f.uffd.probe = func() error { return probe }
		f.ConfigureMemBackend()
		return f
	}
	check := func(f *Firecracker, want firecracker.MemBackend) {
		t.Helper()
		got, err := f.resolveMemBackend()
		if got != want || (err != nil) != (want == "") {
			t.Fatalf("backend %q, %v; want %q", got, err, want)
		}
	}
	t.Setenv(firecracker.MemBackendEnv, "") // restore the caller's state on cleanup
	if err := os.Unsetenv(firecracker.MemBackendEnv); err != nil {
		t.Fatal(err)
	}
	file, uffd := engine("file", nil), engine("uffd", nil)
	check(engine("", nil), firecracker.MemBackendFile)
	check(uffd, firecracker.MemBackendUffd)
	check(file, firecracker.MemBackendFile)
	check(engine("auto", nil), firecracker.MemBackendUffd)
	check(engine("auto", unix.EPERM), firecracker.MemBackendFile)
	check(engine("uffd", unix.EPERM), "")
	t.Setenv(firecracker.MemBackendEnv, "file")
	check(uffd, firecracker.MemBackendFile)
	t.Setenv(firecracker.MemBackendEnv, "uffd")
	check(file, firecracker.MemBackendUffd)
	t.Setenv(firecracker.MemBackendEnv, "")
	check(uffd, firecracker.MemBackendUffd)
	t.Setenv(firecracker.MemBackendEnv, " \t\n")
	check(uffd, firecracker.MemBackendUffd)
	t.Setenv(firecracker.MemBackendEnv, "bad")
	check(file, "")
	for _, invalid := range []string{"UFFD", " uffd", "other"} {
		cfg.MemBackend = invalid
		if ValidateConfigFields(cfg) == nil || ValidateTemplatesFields(cfg, false) == nil {
			t.Fatalf("accepted invalid worker backend %q", invalid)
		}
	}
}
