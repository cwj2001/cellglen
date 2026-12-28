package hostboot

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUntrustedRootPathsRefusedBeforeMutation(t *testing.T) {
	dir := t.TempDir()
	untrusted := filepath.Join(dir, "untrusted")
	if err := os.Mkdir(untrusted, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(untrusted, 0777); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(untrusted, "vmm-helper.json")
	if err := os.WriteFile(policy, []byte("{not read}"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPolicy(policy); err == nil || !strings.Contains(err.Error(), "unsafe root directory") {
		t.Fatalf("policy under a writable or non-root directory was read: %v", err)
	}
	state := filepath.Join(untrusted, "state")
	if _, err := PrepareState(state); err == nil || !strings.Contains(err.Error(), "unsafe root directory") {
		t.Fatalf("state setup accepted untrusted ancestry: %v", err)
	}
	if _, err := os.Lstat(state + "-private"); !os.IsNotExist(err) {
		t.Fatalf("state backing was created below an untrusted directory: %v", err)
	}
	if _, err := PrepareCgroup(dir, 2000, 2000, Config{Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000}); err == nil {
		t.Fatal("attempt to prepare a non-cgroup path was not refused")
	}
}

func TestDirectoryOpenDoesNotFollowLeafSymlink(t *testing.T) {
	dirPath := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dirPath, "state")); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(dirPath)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if dir, _, err := directoryAt(parent, "state", unix.O_PATH, true, 0711); err == nil {
		dir.Close()
		t.Fatal("state directory open followed a symlink")
	}
}

func TestRootFileDoesNotOpenDevicesOrMagicLinks(t *testing.T) {
	if _, err := readRootFile("/dev/null", 4096); err == nil || !strings.Contains(err.Error(), "unsafe root configuration") {
		t.Fatalf("device must be refused before open for read: %v", err)
	}
	if _, err := readRootFile("/proc/self/status", 4096); err == nil {
		t.Fatal("process magic link accepted as trusted configuration parent")
	}
}

func TestBootCPUConfigurationRejectsInvalidAndUnboundedLimits(t *testing.T) {
	const valid = `{"version":1,"parentQuotaUS":800000,"periodUS":100000}`
	if c, err := decodeConfig([]byte(valid)); err != nil || c != (Config{Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000}) {
		t.Fatalf("boot config could not restore the provisioned ceiling: %+v, %v", c, err)
	}
	for _, raw := range []string{
		`null`, `{}`, valid + `{}`,
		strings.Replace(valid, `"version":1`, `"version":2`, 1),
		strings.Replace(valid, `"parentQuotaUS":800000`, `"parentQuotaUS":0`, 1),
		strings.Replace(valid, `"periodUS":100000`, `"periodUS":1000001`, 1),
		strings.TrimSuffix(valid, "}") + `,"extra":true}`,
	} {
		if _, err := decodeConfig([]byte(raw)); err == nil {
			t.Errorf("accepted invalid boot configuration %q", raw)
		}
	}
}

func TestBootMemoryConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		max, high uint64
		unlimited bool
		invalid   bool
	}{
		{name: "legacy"},
		{name: "explicit unlimited", unlimited: true},
		{name: "finite max only", max: 256 << 20},
		{name: "finite max and high", max: 256 << 20, high: 128 << 20},
		{name: "largest finite page count", max: 1<<63 - 8192},
		{name: "kernel unlimited page count", max: math.MaxInt64 &^ 4095, invalid: true},
		{name: "over signed range", max: 1 << 63, invalid: true},
		{name: "small max", max: 255 << 20, invalid: true},
		{name: "unaligned max", max: 256<<20 + 1, invalid: true},
		{name: "unaligned high", max: 256 << 20, high: 128<<20 + 1, invalid: true},
		{name: "small high", max: 256 << 20, high: 127 << 20, invalid: true},
		{name: "high equals max", max: 256 << 20, high: 256 << 20, invalid: true},
		{name: "high exceeds max", max: 256 << 20, high: 257 << 20, invalid: true},
		{name: "high alone", high: 128 << 20, invalid: true},
		{name: "unlimited and max", max: 256 << 20, unlimited: true, invalid: true},
		{name: "unlimited and high", high: 128 << 20, unlimited: true, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Appendf(nil, `{"version":1,"parentQuotaUS":800000,"periodUS":100000,"parentMemoryMaxBytes":%d,"parentMemoryHighBytes":%d,"parentMemoryUnlimited":%t}`, tc.max, tc.high, tc.unlimited)
			cfg, err := decodeConfig(raw)
			if (err != nil) != tc.invalid {
				t.Fatalf("decodeConfig(%s) returned %+v, %v", raw, cfg, err)
			}
			if !tc.invalid && (cfg.ParentMemoryMaxBytes != tc.max || cfg.ParentMemoryHighBytes != tc.high || cfg.ParentMemoryUnlimited != tc.unlimited) {
				t.Fatalf("decoded incorrect memory mode: %+v", cfg)
			}
		})
	}
	for _, cfg := range []Config{
		{Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000, ParentMemoryMaxBytes: 256<<20 + 4096},
		{Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000, ParentMemoryMaxBytes: 256 << 20, ParentMemoryHighBytes: 128<<20 + 4096},
	} {
		if !cfg.valid() || cfg.validate(64<<10) == nil {
			t.Fatalf("64 KiB pages should reject an otherwise valid 4 KiB-aligned limit: %+v", cfg)
		}
	}
}

func TestMemTotalParsing(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      uint64
		readErr   error
	}{
		{name: "kernel format", raw: "MemTotal:\t8388608 kB\nMemFree: 42 kB\n", want: 8 << 30},
		{name: "not found", readErr: os.ErrNotExist},
		{name: "missing field", raw: "MemAvailable: 42 kB\n"},
		{name: "zero is unknown", raw: "MemTotal: 0 kB\n"},
		{name: "negative", raw: "MemTotal: -1 kB\n"},
		{name: "bad units", raw: "MemTotal: 1 MB\n"},
		{name: "extra tokens", raw: "MemTotal: 1 kB trailing\n"},
		{name: "malformed number", raw: "MemTotal: 1.5 kB\n"},
		{name: "converting KiB overflows", raw: "MemTotal: 18014398509481984 kB\n"},
		{name: "duplicate field", raw: "MemTotal: 1 kB\nMemTotal: 2 kB\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReadMemTotal(func(path string) ([]byte, error) {
				if path != "/proc/meminfo" {
					t.Fatalf("unexpected meminfo path %s", path)
				}
				return []byte(tc.raw), tc.readErr
			})
			if got != tc.want || (err != nil) != (tc.want == 0) || (tc.readErr != nil && !errors.Is(err, tc.readErr)) {
				t.Fatalf("ReadMemTotal returned %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}

func TestReadMemInfoSwap(t *testing.T) {
	const mem = "MemTotal: 8388608 kB\n"
	for _, tc := range []struct {
		name, raw string
		wantSwap  uint64
		invalid   bool
	}{
		{"not compiled in", mem, 0, false},
		{"disabled", mem + "SwapTotal: 0 kB\n", 0, false},
		{"enabled before MemTotal", "SwapTotal:\t4194304 kB\n" + mem, 4 << 30, false},
		{"duplicate zero", mem + "SwapTotal: 0 kB\nSwapTotal: 0 kB\n", 0, true},
		{"duplicate nonzero", mem + "SwapTotal: 42 kB\nSwapTotal: 1 kB\n", 0, true},
		{"negative", mem + "SwapTotal: -1 kB\n", 0, true},
		{"malformed number", mem + "SwapTotal: 4.5 kB\n", 0, true},
		{"bad units", mem + "SwapTotal: 1 MB\n", 0, true},
		{"missing units", mem + "SwapTotal: 0\n", 0, true},
		{"extra tokens", mem + "SwapTotal: 0 kB extra\n", 0, true},
		{"overflow", mem + "SwapTotal: 18014398509481984 kB\n", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			total, swap, err := ReadMemInfo(func(string) ([]byte, error) { return []byte(tc.raw), nil })
			if tc.invalid {
				if err == nil || !strings.Contains(err.Error(), "SwapTotal") {
					t.Fatalf("expected invalid SwapTotal, got %v", err)
				}
			} else if err != nil || total != 8<<30 || swap != tc.wantSwap {
				t.Fatalf("meminfo = %d/%d, %v; want 8 GiB/%d", total, swap, err, tc.wantSwap)
			}
		})
	}
}

func TestMemoryLimitPageBoundaries(t *testing.T) {
	cfg := Config{Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000, ParentMemoryMaxBytes: 1 << 30}
	if cfg.validate(0) == nil {
		t.Fatal("validated a limit with unknown page size")
	}
	if limit, high := ComputeNodeParentMemoryLimits(8<<30, 4<<30, 0, 0); limit != 0 || high != 0 {
		t.Fatalf("invented page alignment: %d/%d", limit, high)
	}
	for _, page := range []uint64{4096, 64 << 10} {
		sentinel := uint64(math.MaxInt64) / page * page
		cfg.ParentMemoryMaxBytes = sentinel
		if cfg.validate(page) == nil {
			t.Fatalf("accepted the kernel unlimited sentinel for %d-byte pages", page)
		}
		cfg.ParentMemoryMaxBytes, cfg.ParentMemoryHighBytes = ComputeNodeParentMemoryLimits(math.MaxUint64, 4<<30, 0, page)
		if cfg.ParentMemoryMaxBytes != sentinel-page || cfg.validate(page) != nil {
			t.Fatalf("autosizing did not stop one page below the sentinel: %+v", cfg)
		}
	}
	page := uint64(os.Getpagesize())
	if _, ok := ParseFiniteMemoryMax(fmt.Sprint(uint64(math.MaxInt64) / page * page)); ok {
		t.Fatal("unlimited page counter reported as finite")
	}
}

func TestComputeNodeParentMemoryLimits(t *testing.T) {
	const GiB = 1 << 30
	const largest = 1<<63 - 8192
	for _, tc := range []struct {
		name                                 string
		total, pool, page, wantMax, wantHigh uint64
	}{
		{"just below threshold", 5*GiB - 1, 1 * GiB, 4096, 0, 0},
		{"threshold and high cap", 5 * GiB, 1 * GiB, 4096, 4 * GiB, 4*GiB - (256 << 20)},
		{"reserve rounded up and max rounded down", 16*GiB + 1024, 0, 64 << 10, 15461842944, 14688714752},
		{"pool above default throttle", 128 * GiB, 120 * GiB, 4096, 125 * GiB, 120 * GiB},
		{"cap overrides oversized pool", 128 * GiB, math.MaxUint64, 4096, 125 * GiB, 125*GiB - (256 << 20)},
		{"near uint64 overflow clamps to valid limit", math.MaxUint64, math.MaxUint64, 4096, largest, largest - (256 << 20)},
		{"overflow-safe percentage", math.MaxUint64, 0, 4096, largest, largest * 95 / 100 / 4096 * 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if cap, high := ComputeNodeParentMemoryLimits(tc.total, 0, tc.pool, tc.page); cap != tc.wantMax || high != 0 {
				t.Fatalf("without swap got %d/%d; want %d/max", cap, high, tc.wantMax)
			}
			maxBytes, highBytes := ComputeNodeParentMemoryLimits(tc.total, 4*GiB, tc.pool, tc.page)
			if maxBytes != tc.wantMax || highBytes != tc.wantHigh {
				t.Fatalf("got %d/%d; want %d/%d", maxBytes, highBytes, tc.wantMax, tc.wantHigh)
			}
			cfg := Config{Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000, ParentMemoryMaxBytes: maxBytes, ParentMemoryHighBytes: highBytes}
			if err := cfg.validate(tc.page); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCgroupControllersEnableSeparately(t *testing.T) {
	for _, tc := range []struct {
		name, available, enabled string
		required, active         bool
		wantWrites               []string
	}{
		{"finite memory required", "cpu io memory", "io", true, true, []string{"+cpu", "+memory"}},
		{"legacy enables available memory", "cpu memory", "cpu", false, true, []string{"+memory"}},
		{"already enabled", "cpu memory", "memory cpu pids", true, true, nil},
		{"legacy without memory", "cpu pids", "", false, false, []string{"+cpu"}},
		{"finite errors without memory", "cpu pids", "", true, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes []string
			fs := testCgroupControls(map[string]string{"cgroup.controllers": tc.available, "cgroup.subtree_control": tc.enabled}, func(name, value string) {
				if name != "cgroup.subtree_control" {
					t.Fatalf("unexpected write to %s", name)
				}
				writes = append(writes, value)
			})
			changed, active, err := fs.enableControllers(tc.required)
			if active != tc.active || (err != nil) != (tc.required && !tc.active) || changed != (len(tc.wantWrites) > 0) || !slices.Equal(writes, tc.wantWrites) {
				t.Fatalf("controller setup = %v, %v, %v; writes %v", changed, active, err, writes)
			}
		})
	}
}

func testCgroupControls(values map[string]string, afterWrite func(string, string)) cgroupControls {
	return cgroupControls{
		read: func(name string) (string, error) {
			raw, ok := values[name]
			if !ok {
				return "", os.ErrNotExist
			}
			return strings.TrimSpace(raw), nil
		},
		write: func(name, value string) error {
			values[name] = value + "\n"
			afterWrite(name, value)
			return nil
		},
	}
}

func TestCgroupMemoryLimitModes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cfg    Config
		active bool
		want   []string
	}{
		{"legacy leaves finite settings alone", Config{}, true, []string{"memory.oom.group=0"}},
		{"explicit opt-out clears both", Config{ParentMemoryUnlimited: true}, true, []string{"memory.oom.group=0", "memory.max=max", "memory.high=max"}},
		{"opt-out without controller", Config{ParentMemoryUnlimited: true}, false, nil},
		{"max-only clears stale high", Config{ParentMemoryMaxBytes: 2 << 30}, true, []string{"memory.oom.group=0", "memory.max=2147483648", "memory.high=max"}},
		{"same cap clears stale high", Config{ParentMemoryMaxBytes: 1 << 30}, true, []string{"memory.oom.group=0", "memory.high=max"}},
		{"finite with high", Config{ParentMemoryMaxBytes: 2 << 30, ParentMemoryHighBytes: 768 << 20}, true, []string{"memory.oom.group=0", "memory.max=2147483648", "memory.high=805306368"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes []string
			values := map[string]string{}
			if tc.active {
				values = map[string]string{"memory.oom.group": "1\n", "memory.max": "1073741824\n", "memory.high": "536870912\n"}
			}
			fs := testCgroupControls(values, func(name, value string) { writes = append(writes, name+"="+value) })
			changed, err := fs.prepareMemory(tc.cfg, tc.active, PrepareCgroupOptions{})
			if err != nil || changed != (len(tc.want) != 0) || !slices.Equal(writes, tc.want) {
				t.Fatalf("wrong mutations: %v (changed=%v, err=%v), want %v", writes, changed, err, tc.want)
			}
			if changed, err := fs.prepareMemory(tc.cfg, tc.active, PrepareCgroupOptions{}); changed || err != nil || !slices.Equal(writes, tc.want) {
				t.Fatalf("reapplying settings mutated %v (changed=%v, err=%v)", writes, changed, err)
			}
		})
	}
}

func TestCgroupMemoryLiveReductionAndReadback(t *testing.T) {
	cfg := Config{ParentMemoryMaxBytes: 256 << 20, ParentMemoryHighBytes: 128 << 20}
	const (
		newMax  = "268435456"
		newHigh = "134217728"
	)
	for _, tc := range []struct {
		name, oldMax, current string
		force                 bool
		badReadback, wantErr  string
		wantMax, wantHigh     string
	}{
		{name: "drained", oldMax: "max", current: "0", wantMax: newMax, wantHigh: newHigh},
		{name: "populated just below 90 percent", oldMax: "max", current: "241591909", wantMax: newMax, wantHigh: newHigh},
		{name: "populated at 90 percent from unlimited", oldMax: "max", current: "241591910", wantErr: "drain the node or explicitly pass --force-memory-limit", wantMax: "max", wantHigh: "max"},
		{name: "usage equals proposed limit", oldMax: "536870912", current: newMax, wantErr: "--force-memory-limit", wantMax: "536870912", wantHigh: "max"},
		{name: "forced decrease when over limit", oldMax: "max", current: "300000000", force: true, wantMax: newMax, wantHigh: newHigh},
		{name: "raise does not need usage", oldMax: "134217728", wantMax: newMax, wantHigh: newHigh},
		{name: "identical limit with high charge", oldMax: newMax, current: "300000000", wantMax: newMax, wantHigh: newHigh},
		{name: "garbled current max", oldMax: "malformed", current: "0", wantErr: "invalid current memory.max", wantMax: "malformed", wantHigh: "max"},
		{name: "missing usage is unsafe", oldMax: "max", wantErr: "read memory.current", wantMax: "max", wantHigh: "max"},
		{name: "garbled usage is unsafe", oldMax: "max", current: "0 extra", wantErr: "invalid memory.current", wantMax: "max", wantHigh: "max"},
		{name: "max readback mismatch with force", oldMax: "max", force: true, badReadback: "memory.max", wantErr: "read back memory.max", wantMax: "0", wantHigh: "max"},
		{name: "high readback mismatch", oldMax: "max", current: "0", badReadback: "memory.high", wantErr: "read back memory.high", wantMax: newMax, wantHigh: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string]string{"memory.max": tc.oldMax, "memory.high": "max"}
			if tc.current != "" {
				values["memory.current"] = tc.current
			}
			var wrote bool
			fs := testCgroupControls(values, func(name, value string) {
				wrote = true
				if name == tc.badReadback {
					values[name] = "0"
				}
			})
			changed, err := fs.prepareMemory(cfg, true, PrepareCgroupOptions{AllowUnsafeLiveReduction: tc.force})
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) || changed != wrote {
				t.Fatalf("unexpected change/error: %v (%v)", changed, err)
			}
			if strings.TrimSpace(values["memory.max"]) != tc.wantMax || strings.TrimSpace(values["memory.high"]) != tc.wantHigh {
				t.Fatalf("memory.max/high = %q/%q; want %s/%s", values["memory.max"], values["memory.high"], tc.wantMax, tc.wantHigh)
			}
		})
	}
}

func TestVerifyInstalledBootConfig(t *testing.T) {
	// Only the absence of a boot config permits an unverified legacy start.
	fs := cgroupControls{read: func(name string) (string, error) {
		t.Fatalf("unexpected control read %s", name)
		return "", nil
	}}
	for _, tc := range []struct {
		name string
		read func(string) (Config, error)
		want string
	}{
		{"missing", func(string) (Config, error) { return Config{}, fmt.Errorf("open: %w", os.ErrNotExist) }, ""},
		{"inaccessible", func(string) (Config, error) { return Config{}, os.ErrPermission }, "read host boot config"},
		{"unsafe", func(string) (Config, error) { return ReadConfig(os.DevNull) }, "unsafe root configuration"},
		{"malformed", func(string) (Config, error) { return decodeConfig([]byte("{")) }, "invalid host boot configuration"},
		{"invalid", func(string) (Config, error) { return Config{}, nil }, "invalid host boot CPU configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := fs.verifyInstalledLimits(ConfigPath, tc.read)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("boot verification: %v, want %q", err, tc.want)
			}
		})
	}
}

func TestVerifyDelegatedCgroupLimits(t *testing.T) {
	legacy := Config{Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000}
	unlimited, maxOnly := legacy, legacy
	unlimited.ParentMemoryUnlimited = true
	maxOnly.ParentMemoryMaxBytes = 1 << 30
	finite := maxOnly
	finite.ParentMemoryHighBytes = 512 << 20

	for _, tc := range []struct {
		name string
		cfg  Config
		// An empty override removes the control.
		override map[string]string
		wantErr  string
	}{
		{"managed max only", maxOnly, nil, ""},
		{"managed finite high", finite, map[string]string{"memory.high": "536870912"}, ""},
		{"stale high", maxOnly, map[string]string{"memory.high": "536870912"}, "memory.high"},
		{"missing high", maxOnly, map[string]string{"memory.high": ""}, "memory.high"},
		{"missing max", maxOnly, map[string]string{"memory.max": ""}, "memory.max"},
		{"wrong high", finite, nil, "memory.high"},
		{"missing controller", maxOnly, map[string]string{"cgroup.controllers": "cpu io", "memory.max": ""}, "memory controller"},
		{"controller read failed", legacy, map[string]string{"cgroup.controllers": ""}, "cgroup.controllers"},
		{"missing CPU quota", maxOnly, map[string]string{"cpu.max": ""}, "cpu.max"},
		{"wrong CPU period", legacy, map[string]string{"cpu.max": "800000 50000"}, "cpu.max"},
		{"wrong CPU quota", unlimited, map[string]string{"cpu.max": "max 100000"}, "cpu.max"},
		{"group not available", maxOnly, map[string]string{"memory.oom.group": ""}, ""},
		{"group OOM enabled", maxOnly, map[string]string{"memory.oom.group": "1"}, "memory.oom.group"},
		{"legacy leaves both alone", legacy, map[string]string{"memory.high": "536870912"}, ""},
		{"legacy still checks OOM", legacy, map[string]string{"memory.oom.group": "1"}, "memory.oom.group"},
		{"legacy without memory", legacy, map[string]string{"cgroup.controllers": "cpu", "memory.max": "", "memory.high": ""}, ""},
		{"unlimited without memory", unlimited, map[string]string{"cgroup.controllers": "cpu", "memory.max": "", "memory.high": ""}, ""},
		{"unlimited", unlimited, map[string]string{"memory.max": "max"}, ""},
		{"unlimited stale max", unlimited, nil, "memory.max"},
		{"unlimited with exposed max", unlimited, map[string]string{"cgroup.controllers": "cpu"}, "memory.max"},
		{"unlimited with missing max on active controller", unlimited, map[string]string{"memory.max": ""}, "memory.max"},
		{"unlimited stale high", unlimited, map[string]string{"memory.max": "max", "memory.high": "536870912"}, "memory.high"},
		{"unlimited group OOM", unlimited, map[string]string{"memory.max": "max", "memory.oom.group": "1"}, "memory.oom.group"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string]string{
				"cpu.max": "800000 100000\n", "cgroup.controllers": "cpu memory io\n",
				"memory.oom.group": "0", "memory.max": "1073741824", "memory.high": "max",
			}
			for name, value := range tc.override {
				if value == "" {
					delete(values, name)
				} else {
					values[name] = value
				}
			}
			fs := testCgroupControls(values, func(name, _ string) { t.Fatalf("boot verification wrote %s", name) })
			err := fs.verifyInstalledLimits(ConfigPath, func(string) (Config, error) { return tc.cfg, nil })
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("boot verification: %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestVerifyBlocksAfterRefusedLiveReduction(t *testing.T) {
	c := Config{Version: 1, ParentQuotaUS: 800000, PeriodUS: 100000, ParentMemoryMaxBytes: 1 << 30}
	read := func(string) (Config, error) { return c, nil }
	values := map[string]string{
		"cpu.max": "800000 100000", "cgroup.controllers": "cpu memory", "memory.oom.group": "0",
		"memory.max": "2147483648", "memory.high": "max", "memory.current": "1073741824",
	}
	fs := testCgroupControls(values, func(string, string) {})
	if changed, err := fs.prepareMemory(c, true, PrepareCgroupOptions{}); changed || err == nil || !strings.Contains(err.Error(), "refusing to lower") {
		t.Fatalf("live reduction was not refused: changed=%v, err=%v", changed, err)
	}
	if err := fs.verifyInstalledLimits(ConfigPath, read); err == nil || !strings.Contains(err.Error(), "memory.max") {
		t.Fatalf("stale delegation passed after boot-prepare failed: %v", err)
	}
	values["memory.current"] = "0"
	if _, err := fs.prepareMemory(c, true, PrepareCgroupOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := fs.verifyInstalledLimits(ConfigPath, read); err != nil {
		t.Fatalf("drained and prepared delegation rejected: %v", err)
	}
}

func TestStateBindRecoveryNeverStacksOrReplacesForeignMount(t *testing.T) {
	const parent = 10
	src := unix.Stat_t{Dev: 1, Ino: 20}
	for _, tc := range []struct {
		name  string
		mount uint64
		state unix.Stat_t
		bind  bool
		fail  bool
	}{
		{"reboot lost the bind", parent, unix.Stat_t{Dev: 1, Ino: 30}, true, false},
		{"service restart keeps the bind", parent + 1, src, false, false},
		{"foreign mount is never covered", parent + 2, unix.Stat_t{Dev: 9, Ino: 20}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bind, err := stateBindNeeded(parent, tc.mount, src, tc.state)
			if bind != tc.bind || (err != nil) != tc.fail {
				t.Fatalf("bind=%v, err=%v", bind, err)
			}
		})
	}
}
