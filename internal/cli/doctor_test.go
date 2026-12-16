package cli

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func hasPassingDensityCheck(res doctorResult) bool {
	return slices.ContainsFunc(res.Checks, func(c doctorCheck) bool {
		return c.Name == "nested_kvm_density" && c.Status == "pass" && !c.Required
	})
}

func TestDoctorNestedKVMDensity(t *testing.T) {
	const nested = "processor : 0\nflags\t: fpu vmx\thypervisor sse\n"
	for _, tc := range []struct {
		name         string
		maxInstances int
		cpuinfo      string
		readErr      error
		want         string
	}{
		{"bare metal", 2000, "model name : hypervisor\nflags : fpu vmx not_hypervisor\n", nil, "pass"},
		{"nested at limit", 900, nested, nil, "pass"},
		{"nested above limit", 1500, nested, nil, "warn"},
		{"unreadable cpuinfo", 1500, "", os.ErrPermission, "warn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := doctorEnv{readFile: func(path string) ([]byte, error) {
				if path != "/proc/cpuinfo" {
					t.Fatalf("unexpected probe: %s", path)
				}
				return []byte(tc.cpuinfo), tc.readErr
			}}
			check := checkDoctorNestedKVMDensity(tc.maxInstances, env)
			if check.Name != "nested_kvm_density" || check.Status != tc.want || check.Required {
				t.Fatalf("want non-required %s, got %+v", tc.want, check)
			}
			if tc.want == "warn" && tc.readErr == nil {
				if !strings.Contains(check.Detail, "shadow-EPT/VMCS") || !strings.Contains(check.Fix, "maxInstances <= 900") || !strings.Contains(check.Fix, "bare-metal") {
					t.Fatalf("missing density risk or recommendation: %+v", check)
				}
			}
		})
	}
}
