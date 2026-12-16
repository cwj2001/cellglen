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

func TestDoctorSudoProbeInterfacesAndKVMJailAccess(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		readErr error
		want    string
	}{
		{"disabled lowercase", "Set probe_interfaces false\n", nil, "pass"},
		{"disabled set case-insensitive boolean aliases", "  set  probe_interfaces   OFF \n", nil, "pass"},
		{"disabled with inline comment", "Set probe_interfaces false # avoid getifaddrs scan\n", nil, "pass"},
		{"false then inline-commented true warns", "Set probe_interfaces false\nSet probe_interfaces true # override\n", nil, "warn"},
		{"multiline continuation false", "Set probe_interfaces \\\n    false\n", nil, "pass"},
		{"multiline continuation true warns", "Set probe_interfaces false\nSet probe_interfaces \\\n    true\n", nil, "warn"},
		{"comment with trailing backslash does not eat next directive", "# comment \\\nSet probe_interfaces false\n", nil, "pass"},
		{"disabled numeric zero", "Set probe_interfaces 0\n", nil, "pass"},
		{"disabled no", "Set probe_interfaces no\n", nil, "pass"},
		{"uppercase variable name rejected by sudo", "Set PROBE_INTERFACES false\n", nil, "warn"},
		{"trailing garbage rejected", "Set probe_interfaces false extra\n", nil, "warn"},
		{"last directive wins false", "Set probe_interfaces true\nSet probe_interfaces false\n", nil, "pass"},
		{"last directive wins true", "Set probe_interfaces false\nSet probe_interfaces true\n", nil, "warn"},
		{"CRLF file", "Path askpass /bin/true\r\nSet probe_interfaces false\r\n", nil, "pass"},
		{"commented out only", "#Set probe_interfaces false\n", nil, "warn"},
		{"missing file", "", os.ErrNotExist, "warn"},
		{"permission denied", "", os.ErrPermission, "warn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := doctorEnv{readFile: func(path string) ([]byte, error) {
				if path != "/etc/sudo.conf" {
					t.Fatalf("unexpected probe: %s", path)
				}
				return []byte(tc.content), tc.readErr
			}}
			check := checkDoctorSudoProbeInterfaces("sudo cellglen host setup --dir /srv/cellglen", env)
			if check.Name != "sudo_probe_interfaces" || check.Status != tc.want || check.Required {
				t.Fatalf("want non-required %s, got %+v", tc.want, check)
			}
		})
	}

	if c := checkDoctorKVMJailAccess(fileMeta{Exists: true, IsChar: true, Mode: 0o666}); c.Name != "kvm_jail_access" || c.Status != "pass" || c.Required {
		t.Fatalf("expected 0666 kvm_jail_access pass, got %+v", c)
	}
	if c := checkDoctorKVMJailAccess(fileMeta{Exists: true, IsChar: true, Mode: 0o660}); c.Name != "kvm_jail_access" || c.Status != "warn" || c.Required || !strings.Contains(c.Fix, `MODE="0666"`) {
		t.Fatalf("expected 0660 kvm_jail_access warn with udev fix, got %+v", c)
	}
}
