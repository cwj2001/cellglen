package cli

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const (
	vmmHelperSystemdUnitName = "cellglen-vmm-helper.service"
	systemdOOMScoreAdjust    = "OOMScoreAdjust=-900\n"
	vmmHelperCapabilities    = "CAP_SETUID CAP_SETGID CAP_SYS_ADMIN CAP_NET_ADMIN CAP_SYS_RESOURCE CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_KILL CAP_AUDIT_WRITE"
)

type systemdUnitSpec struct {
	name, description, user string
	start, pre              []string
	stopSeconds             int
	helper, needsHelper     bool
	killMode                string
}

func systemdCommand(args ...string) string {
	var quoted strings.Builder
	quoted.WriteByte(':')
	for i, arg := range args {
		if i > 0 {
			quoted.WriteByte(' ')
		}
		quoted.WriteString(quoteSystemdArg(arg))
	}
	return quoted.String()
}

func (s systemdUnitSpec) render() []byte {
	var unit strings.Builder
	unit.WriteString("[Unit]\nDescription=" + s.description + "\n")
	restart := "5s"
	if s.helper {
		unit.WriteString("After=local-fs.target\n")
		restart = "2s"
	} else {
		wants := "network-online.target"
		if s.needsHelper {
			// Order boot preparation without stopping a running node on helper restart.
			wants += " " + vmmHelperSystemdUnitName
		}
		unit.WriteString("Wants=" + wants + "\nAfter=" + wants + "\n")
	}
	unit.WriteString("StartLimitIntervalSec=0\nCollectMode=inactive\n\n" +
		"[Service]\nType=exec\nUser=" + s.user + "\nUMask=0077\n")
	if s.helper {
		unit.WriteString("RuntimeDirectory=cellglen\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\n")
	}
	unit.WriteString("LimitCORE=0\nLimitNOFILE=1048576\nTasksMax=infinity\n")
	if s.helper || s.needsHelper {
		unit.WriteString("NoNewPrivileges=no\nCapabilityBoundingSet=" + vmmHelperCapabilities + "\n")
	} else {
		unit.WriteString("NoNewPrivileges=yes\nCapabilityBoundingSet=\n")
	}
	unit.WriteString("AmbientCapabilities=\n")
	if len(s.pre) != 0 {
		unit.WriteString("ExecStartPre=" + systemdCommand(s.pre...) + "\n")
	}
	unit.WriteString("ExecStart=" + systemdCommand(s.start...) + "\n" + systemdHUPReload +
		"Restart=always\nRestartSec=" + restart + "\nTimeoutStopSec=" + strconv.Itoa(s.stopSeconds) + "s\n" +
		"KillSignal=SIGTERM\nSendSIGKILL=yes\nKillMode=" + s.killMode + "\nOOMPolicy=continue\n" + systemdOOMScoreAdjust +
		"StandardOutput=journal\nStandardError=journal\nSyslogIdentifier=" + s.name + "\n\n" +
		"[Install]\nWantedBy=multi-user.target\n")
	return []byte(unit.String())
}

func renderVMMHelperSystemdUnit(helperBinPath string) []byte {
	return systemdUnitSpec{
		name: "cellglen-vmm-helper", description: "CellGlen privileged VMM helper daemon", user: "root",
		helper: true, stopSeconds: 15, killMode: "process",
		pre:   []string{helperBinPath, "boot-prepare", "--policy", firecracker.JailConfigPath},
		start: []string{helperBinPath, "daemon", "--socket", firecracker.DefaultHelperDaemonSocket},
	}.render()
}

func renderLocalSystemdUnit(opts initOptions, sandboxdPath string) []byte {
	return renderRoleSystemdUnit("local", "CellGlen single-host sandbox platform (local mode)",
		filepath.Join(opts.binDir, "cellglen"), sandboxdPath, opts.nodeUID, opts.systemdStopTimeout)
}

func renderRoleSystemdUnit(role, description, binPath, configPath string, uid, stopTimeout int) []byte {
	sub := serveSubcommandForRole(role)
	if role == "local" {
		sub = "controller"
	}
	s := systemdUnitSpec{
		name: "cellglen-" + role, description: description, user: strconv.Itoa(uid),
		start: []string{binPath, "serve", sub, "-config", configPath}, stopSeconds: stopTimeout, killMode: "process",
		needsHelper: role == "local" || role == "node-agent",
	}
	if s.needsHelper {
		s.pre = []string{binPath, "host", "boot-verify", "-config", configPath}
	}
	if role == "data-gateway" {
		s.killMode = "mixed"
	}
	return s.render()
}
