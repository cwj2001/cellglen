package cli

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

const (
	hostSysctlConfPath = "/etc/sysctl.d/99-cellglen.conf"
	hardlinksSysctl    = "fs.protected_hardlinks"
	ipForwardSysctl    = "net.ipv4.ip_forward"
	neighbor1Sysctl    = "net.ipv4.neigh.default.gc_thresh1"
	neighbor2Sysctl    = "net.ipv4.neigh.default.gc_thresh2"
	neighbor3Sysctl    = "net.ipv4.neigh.default.gc_thresh3"
	conntrackSysctl    = "net.netfilter.nf_conntrack_max"
)

func procSysctl(key string) string {
	return "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
}

func neighborSysctlFloors(maxInstances int) (int, int, int) {
	needed := min(max(1, maxInstances), (math.MaxInt32/2-128)/3)*3 + 128
	return max(1024, needed/2), max(2048, needed), max(4096, needed*2)
}

func conntrackFloor(maxInstances, perInstance, floor int) int {
	return max(floor, min(max(1, maxInstances), math.MaxInt32/perInstance)*perInstance)
}

func hostChangeStatus(changed bool) string {
	if changed {
		return "applied"
	}
	return "skipped"
}

func installHostSysctls(env hostEnv, maxInstances int, res *hostSetupResult) (string, int) {
	t1, t2, t3 := neighborSysctlFloors(maxInstances)
	settings := [...]struct {
		key   string
		value int
		floor bool
	}{
		{hardlinksSysctl, 1, false},
		{ipForwardSysctl, 1, false},
		{neighbor1Sysctl, t1, true},
		{neighbor2Sysctl, t2, true},
		{neighbor3Sysctl, t3, true},
		{conntrackSysctl, conntrackFloor(maxInstances, 1024, 262144), true},
	}
	var config strings.Builder
	config.WriteString("# Managed by cellglen host setup — persistent KVM host kernel parameters\n")
	for _, s := range settings {
		fmt.Fprintf(&config, "%s = %d\n", s.key, s.value)
	}
	changed, detail, code, exit := writeHostFile(env, env.sysctlConfPath, []byte(config.String()), "sysctl_install_failed")
	if code != "" {
		res.Steps = append(res.Steps, hostStepResult{Step: "sysctl", Status: "failed", Detail: detail})
		return code, exit
	}
	step := hostStepResult{Step: "sysctl", Detail: detail}
	conntrackAbsent := false
	for _, s := range settings {
		path := procSysctl(s.key)
		cur, err := readSysctlInt(path, env.readFile)
		matches := func(value int) bool {
			return value == s.value || (s.floor && value > s.value)
		}
		if err == nil && !matches(cur) {
			err = env.writeFile(path, []byte(strconv.Itoa(s.value)+"\n"), 0644)
			if err == nil {
				changed = true
				cur, err = readSysctlInt(path, env.readFile)
				if err == nil && !matches(cur) {
					err = errors.New("live value did not match target")
				}
			}
		}
		if s.key == conntrackSysctl && errors.Is(err, os.ErrNotExist) {
			conntrackAbsent = true
			continue
		}
		if err != nil {
			step.Status, step.Detail = "failed", fmt.Sprintf("%s; %s: %v", detail, s.key, err)
			res.Steps = append(res.Steps, step)
			return "sysctl_apply_failed", 1
		}
	}
	step.Status = hostChangeStatus(changed)
	step.Detail += "; live kernel settings verified"
	if conntrackAbsent {
		step.Detail += " (nf_conntrack_max unavailable; persisted for when nf_conntrack is loaded)"
	}
	res.Steps = append(res.Steps, step)
	return "", 0
}

func readSysctlInt(path string, readFile func(string) ([]byte, error)) (int, error) {
	raw, err := readFile(path)
	if err != nil {
		return 0, err
	}
	val, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, errors.New("not an integer sysctl value")
	}
	return val, nil
}
