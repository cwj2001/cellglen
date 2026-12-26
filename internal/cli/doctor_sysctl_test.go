package cli

import (
	"os"
	"strings"
	"testing"
)

func TestDoctorChecksLiveAndPersistentHostSysctlsIndependently(t *testing.T) {
	const maxInstances = 1500
	const path = "/configured/sysctl.d/99-cellglen.conf"
	const fix = "sudo cellglen host setup --dir /deploy"
	const config = `# managed kernel settings
fs.protected_hardlinks = 1 # inline comment
net.ipv4.ip_forward = 1
net.ipv4.neigh.default.gc_thresh3 = 9256
net.netfilter.nf_conntrack_max = 1536000
`
	for _, tc := range []struct {
		name, live, saved, liveStatus, savedStatus string
	}{
		{"adequate", "800000", config, "pass", "pass"},
		{"low live conntrack", "767999", config, "warn", "pass"},
		{"module not loaded", "", config, "warn", "pass"},
		{"no reboot configuration", "800000", "", "pass", "warn"},
		{"hardlinks not enabled on boot", "800000", strings.Replace(config, "fs.protected_hardlinks = 1", "fs.protected_hardlinks = 0", 1), "pass", "warn"},
		{"forwarding turned off by last setting", "800000", config + "net.ipv4.ip_forward = 0\n", "pass", "warn"},
		{"too few persisted neighbors", "800000", strings.Replace(config, "9256", "4096", 1), "pass", "warn"},
		{"conntrack assignment commented out", "800000", strings.Replace(config, "net.netfilter", "; net.netfilter", 1), "pass", "warn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := doctorEnv{sysctlConfPath: path, readFile: func(p string) ([]byte, error) {
				if p == path && tc.saved != "" {
					return []byte(tc.saved), nil
				}
				if p == procSysctl(conntrackSysctl) && tc.live != "" {
					return []byte(tc.live + "\n"), nil
				}
				return nil, os.ErrNotExist
			}}
			live := checkDoctorConntrackMax(maxInstances, fix, env)
			saved := checkDoctorSysctlPersistence(maxInstances, fix, env)
			if live.Status != tc.liveStatus || saved.Status != tc.savedStatus || live.Required || saved.Required {
				t.Fatalf("live=%+v persisted=%+v", live, saved)
			}
			for _, c := range []doctorCheck{live, saved} {
				if c.Status == "warn" && c.Fix != fix {
					t.Errorf("%s must point to host setup, got %q", c.Name, c.Fix)
				}
			}
		})
	}
}
