package cli

import (
	"fmt"
	"strconv"
	"strings"
)

func checkDoctorConntrackMax(maxInstances int, hostSetupFix string, env doctorEnv) doctorCheck {
	c := doctorCheck{Name: "nf_conntrack_max", Status: "warn", Fix: hostSetupFix}
	cur, err := readSysctlInt(procSysctl(conntrackSysctl), env.readFile)
	if err != nil {
		c.Detail = "nf_conntrack_max unavailable; verify that the nf_conntrack module is loaded and readable"
		return c
	}
	minSize := conntrackFloor(maxInstances, 512, 65536)
	if cur < minSize {
		c.Detail = fmt.Sprintf("nf_conntrack_max=%d is below %d for maxInstances=%d", cur, minSize, maxInstances)
		return c
	}
	c.Status, c.Fix = "pass", ""
	c.Detail = fmt.Sprintf("nf_conntrack_max=%d (minimum %d)", cur, minSize)
	return c
}

func checkDoctorSysctlPersistence(maxInstances int, hostSetupFix string, env doctorEnv) doctorCheck {
	c := doctorCheck{Name: "sysctl_persistence", Status: "warn", Fix: hostSetupFix}
	path := env.sysctlConfPath
	if path == "" {
		path = hostSysctlConfPath
	}
	raw, err := env.readFile(path)
	if err != nil {
		c.Detail = "unable to read persistent kernel settings in " + path
		return c
	}
	var hardlinks, forwarding, neighbor3, conntrack string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case hardlinksSysctl:
			hardlinks = value
		case ipForwardSysctl:
			forwarding = value
		case neighbor3Sysctl:
			neighbor3 = value
		case conntrackSysctl:
			conntrack = value
		}
	}
	_, _, minNeighbor := neighborSysctlFloors(maxInstances)
	if n, err := strconv.Atoi(neighbor3); err != nil || n < minNeighbor {
		c.Detail = fmt.Sprintf("%s must persist %s at %d or higher", path, neighbor3Sysctl, minNeighbor)
	} else if hardlinks != "1" {
		c.Detail = path + " must persist " + hardlinksSysctl + " = 1"
	} else if forwarding != "1" {
		c.Detail = path + " must persist " + ipForwardSysctl + " = 1"
	} else if n, err := strconv.Atoi(conntrack); err != nil || n < conntrackFloor(maxInstances, 512, 65536) {
		c.Detail = path + " must persist a sufficient " + conntrackSysctl
	} else {
		c.Status, c.Fix = "pass", ""
		c.Detail = "persistent KVM host kernel settings present in " + path
	}
	return c
}
