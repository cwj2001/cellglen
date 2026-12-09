package firecracker

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// A UID is a VMM identity only inside (base, base+slots]; slot 0 and the base
// itself are never issued, so the boundary cannot alias another account.
func TestJailConfigUIDRangeBoundaries(t *testing.T) {
	c := JailConfig{UIDBase: 2000000, Slots: 4}
	for _, slot := range []int{0, 5, -1} {
		if _, err := c.VMMUID(slot); err == nil {
			t.Fatalf("slot %d issued a VMM UID", slot)
		}
	}
	for slot := 1; slot <= 4; slot++ {
		uid, err := c.VMMUID(slot)
		if err != nil || uid != 2000000+slot || !c.Owns(uint32(uid)) {
			t.Fatalf("slot %d: uid %d err %v", slot, uid, err)
		}
	}
	for _, uid := range []uint32{2000000, 2000005, 0, uint32(os.Getuid())} {
		if c.Owns(uid) {
			t.Fatalf("uid %d accepted outside the jail range", uid)
		}
	}
}

// The node agent can write files it owns; a config it could edit would let it
// pick any UID (including root-adjacent ranges) for the helper to drop into.
func TestJailConfigRefusesNonRootOrWritableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vmm-helper.json")
	if err := os.WriteFile(path, []byte(`{"uidBase":2000000,"slots":4,"nodeUID":1004,"home":"/var/lib/node","firecracker":"/opt/firecracker","kernel":"/opt/kernel","cgroupRoot":"/sys/fs/cgroup/node","stateDir":"/var/lib/vmm","maxCaptureMiB":1024,"controlAddresses":["192.0.2.254"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		if _, err := LoadJailConfig(path); err == nil {
			t.Fatal("accepted a config owned by the unprivileged caller")
		}
		return
	}
	if _, err := LoadJailConfig(path); err != nil {
		t.Fatalf("root-owned 0644 config refused: %v", err)
	}
	complete, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(complete, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "maxCaptureMiB")
	missing, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, missing, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadJailConfig(path); err == nil {
		t.Fatal("accepted missing maxCaptureMiB")
	}
	if err = os.WriteFile(path, complete, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJailConfig(path); err == nil {
		t.Fatal("accepted a world-writable config")
	}
}

func TestJailConfigRefusesLowOrOverflowingRange(t *testing.T) {
	for _, c := range []JailConfig{{UIDBase: 1000, Slots: 4}, {UIDBase: 2147483000, Slots: 32767}, {UIDBase: 2000000, Slots: 0}, {UIDBase: 2000000, Slots: 32768}} {
		if c.validRange() {
			t.Fatalf("accepted %+v", c)
		}
	}
	if !(JailConfig{UIDBase: 2000000, Slots: 256}).validRange() {
		t.Fatal("refused the documented range")
	}
}

func TestJailConfigRequiresCompleteAuthority(t *testing.T) {
	good := policyConfig()
	if !good.validPaths() {
		t.Fatal("valid authority rejected")
	}
	for _, mutate := range []func(*JailConfig){
		func(c *JailConfig) { c.NodeUID = 0 },
		func(c *JailConfig) { c.NodeUID = 2000001 },
		func(c *JailConfig) { c.Home = "/" },
		func(c *JailConfig) { c.Firecracker = "firecracker" },
		func(c *JailConfig) { c.Kernel = "/opt/../kernel" },
		func(c *JailConfig) { c.CgroupRoot = "" },
		func(c *JailConfig) { c.StateDir = "state" },
	} {
		c := good
		mutate(&c)
		if c.validPaths() {
			t.Fatalf("accepted incomplete authority %+v", c)
		}
	}
}

func TestJailConfigRequiresBoundedCaptureLimit(t *testing.T) {
	for _, value := range []int64{0, -1, math.MaxInt64/(1<<20) + 1} {
		if _, err := (JailConfig{MaxCaptureMiB: value}).CaptureLimitBytes(); err == nil {
			t.Fatalf("invalid maxCaptureMiB=%d accepted", value)
		}
	}
	if n, err := (JailConfig{MaxCaptureMiB: 1024}).CaptureLimitBytes(); err != nil || n != 1<<30 {
		t.Fatalf("capture limit: %d %v", n, err)
	}
}
