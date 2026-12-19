// Package testuserns checks user namespace prerequisites for kernel tests.
package testuserns

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Require probes only the requested namespaces. Failures in the actual test
// must still surface even if they also report EPERM.
func Require(t testing.TB, flags string) {
	t.Helper()
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skipf("unshare not installed: %v", err)
	}
	probe := exec.Command("unshare", flags, "true")
	probe.Env = append(os.Environ(), "LC_ALL=C")
	if out, err := probe.CombinedOutput(); err != nil {
		msg := string(out)
		if strings.Contains(msg, "Operation not permitted") || (strings.Contains(msg, "uid_map") && strings.Contains(msg, "EPERM")) {
			t.Skipf("unprivileged userns unavailable: %s", out)
		}
		t.Fatalf("userns prerequisite probe failed: %v\n%s", err, out)
	}
}
