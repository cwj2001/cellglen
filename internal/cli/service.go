package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
)

var knownServiceUnits = []string{
	"cellglen-local.service",
	"cellglen-controller.service",
	"cellglen-node-agent.service",
	"cellglen-data-gateway.service",
}

var serviceShortAliases = map[string]string{
	"local":        "cellglen-local.service",
	"controller":   "cellglen-controller.service",
	"node-agent":   "cellglen-node-agent.service",
	"data-gateway": "cellglen-data-gateway.service",
	"vmm-helper":   "cellglen-vmm-helper.service",
}

var validSystemdUnitRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\.service$`)

type serviceStatusResult struct {
	Unit                 string `json:"unit"`
	LoadState            string `json:"loadState,omitempty"`
	ActiveState          string `json:"activeState"`
	SubState             string `json:"subState"`
	MainPID              int    `json:"mainPid"`
	ActiveEnterTimestamp string `json:"activeEnterTimestamp,omitempty"`
	UnitFileState        string `json:"unitFileState,omitempty"`
}

type serviceActionResult struct {
	Unit    string               `json:"unit"`
	Action  string               `json:"action"` // "planned", "started", "stopped", "restarted"
	DryRun  bool                 `json:"dryRun"`
	Enable  bool                 `json:"enable,omitempty"`
	Command string               `json:"command"`
	Status  *serviceStatusResult `json:"status,omitempty"`
}

type serviceLogsResult struct {
	Unit    string `json:"unit"`
	Lines   int    `json:"lines"`
	Follow  bool   `json:"follow"`
	DryRun  bool   `json:"dryRun"`
	Command string `json:"command"`
	Output  string `json:"output,omitempty"`
}

type serviceAmbiguityResult struct {
	DetectedUnits []string `json:"detectedUnits"`
	Hint          string   `json:"hint"`
}

type serviceEnv struct {
	getuid    func() int
	geteuid   func() int
	lstat     func(string) (fileMeta, error)
	lookTool  func(string) (string, error)
	runCmd    func(ctx context.Context, name string, args []string) ([]byte, []byte, error)
	runStream func(ctx context.Context, name string, args []string, out, diag io.Writer) error
	unitDir   string
}

func defaultServiceEnv() serviceEnv {
	return serviceEnv{
		getuid:   os.Getuid,
		geteuid:  os.Geteuid,
		lstat:    osLstatMeta,
		lookTool: locateSystemTool,
		runCmd: func(ctx context.Context, name string, args []string) ([]byte, []byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			return stdout.Bytes(), stderr.Bytes(), err
		},
		runStream: func(ctx context.Context, name string, args []string, out, diag io.Writer) error {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdout = out
			cmd.Stderr = diag
			return cmd.Run()
		},
		unitDir: "/etc/systemd/system",
	}
}

func resolveServiceUnit(explicit string, env serviceEnv) (string, []string, string, int) {
	if explicit != "" {
		if mapped, ok := serviceShortAliases[explicit]; ok {
			return mapped, nil, "", 0
		}
		if validSystemdUnitRe.MatchString(explicit) && !strings.Contains(explicit, "..") {
			return explicit, nil, "", 0
		}
		return "", nil, "invalid_arguments", 2
	}
	var detected []string
	for _, unit := range knownServiceUnits {
		m, err := env.lstat(filepath.Join(env.unitDir, unit))
		if err == nil && m.Exists && !m.IsDir {
			detected = append(detected, unit)
		}
	}
	if len(detected) == 0 {
		return "", nil, "service_not_installed", 4
	}
	if len(detected) > 1 {
		return "", detected, "ambiguous_service", 2
	}
	return detected[0], nil, "", 0
}

func parseSystemctlShow(unit string, raw []byte) serviceStatusResult {
	res := serviceStatusResult{Unit: unit}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "Id":
			if v != "" {
				res.Unit = v
			}
		case "LoadState":
			res.LoadState = v
		case "ActiveState":
			res.ActiveState = v
		case "SubState":
			res.SubState = v
		case "MainPID":
			if pid, err := strconv.Atoi(v); err == nil && pid >= 0 {
				res.MainPID = pid
			}
		case "ActiveEnterTimestamp":
			res.ActiveEnterTimestamp = v
		case "UnitFileState":
			res.UnitFileState = v
		}
	}
	return res
}

func queryServiceStatus(ctx context.Context, unit string, env serviceEnv) (serviceStatusResult, string, int) {
	systemctlBin, err := env.lookTool("systemctl")
	if err != nil {
		return serviceStatusResult{Unit: unit}, "systemctl_not_found", 1
	}
	args := []string{
		"show",
		"--no-pager",
		"--property=Id,LoadState,ActiveState,SubState,MainPID,ActiveEnterTimestamp,UnitFileState",
		"--",
		unit,
	}
	stdout, _, err := env.runCmd(ctx, systemctlBin, args)
	if err != nil {
		return serviceStatusResult{Unit: unit}, "systemctl_failed", 1
	}
	st := parseSystemctlShow(unit, stdout)
	if st.LoadState == "not-found" {
		return st, "service_not_found", 4
	}
	return st, "", 0
}

func runService(ctx context.Context, args []string, mode string, out, diag io.Writer) int {
	return runServiceWithEnv(ctx, args, mode, out, diag, defaultServiceEnv())
}

func runServiceWithEnv(ctx context.Context, args []string, mode string, out, diag io.Writer, env serviceEnv) int {
	emitHint := func(cmd string, data any, code, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: cmd, Status: "succeeded", Data: data}
		if code != "" {
			r.Status = "failed"
			r.Error = &safeError{code}
		}
		var e error
		switch mode {
		case "json":
			e = json.NewEncoder(out).Encode(r)
		case "table":
			switch v := data.(type) {
			case serviceStatusResult:
				e = writeServiceStatusTable(out, v)
				if e == nil && code != "" {
					e = writeDiagError(diag, code, hint)
				}
			case serviceActionResult:
				e = writeServiceActionTable(out, v)
				if e == nil && code != "" {
					e = writeDiagError(diag, code, hint)
				}
			case serviceLogsResult:
				if v.DryRun {
					_, e = fmt.Fprintf(out, "Dry-run command: %s\n", v.Command)
				} else if v.Output != "" {
					_, e = io.WriteString(out, v.Output)
				}
				if e == nil && code != "" {
					e = writeDiagError(diag, code, hint)
				}
			case serviceAmbiguityResult:
				_, e = fmt.Fprintf(diag, "%s: multiple CellGlen units detected (%s); %s\n", code, strings.Join(v.DetectedUnits, ", "), v.Hint)
			default:
				if code != "" {
					e = writeDiagError(diag, code, hint)
				}
			}
		default:
			_, _ = fmt.Fprintln(diag, "unsupported_output")
			return 2
		}
		if e != nil {
			return 1
		}
		return exit
	}
	emit := func(cmd string, data any, code string, exit int) int {
		return emitHint(cmd, data, code, "", exit)
	}

	if len(args) == 0 || checkSubHelp(args) != helpNone {
		return writeHelp(out, servicePrimaryHelp)
	}
	sub := args[0]
	subArgs := args[1:]
	if checkSubHelp(subArgs) != helpNone {
		return writeHelp(out, servicePrimaryHelp)
	}
	if mode != "table" && mode != "json" {
		return emit("service "+sub, nil, "unsupported_output", 2)
	}

	switch sub {
	case "status":
		f := flags("service status")
		name := f.String("name", "", "")
		if err := f.Parse(subArgs); err != nil {
			return emitHint("service status", nil, "invalid_arguments", errorHint(flagParseHint(err)), 2)
		}
		if f.NArg() != 0 {
			return emitHint("service status", nil, "invalid_arguments", "service status takes no positional arguments", 2)
		}
		unit, detected, code, exit := resolveServiceUnit(*name, env)
		if code != "" {
			if len(detected) > 1 {
				return emit("service status", serviceAmbiguityResult{
					DetectedUnits: detected,
					Hint:          "re-run with --name <local|controller|node-agent|data-gateway|unit.service>",
				}, code, exit)
			}
			return emit("service status", nil, code, exit)
		}
		st, code, exit := queryServiceStatus(ctx, unit, env)
		return emit("service status", st, code, exit)

	case "start", "stop", "restart":
		f := flags("service " + sub)
		name := f.String("name", "", "")
		dryRun := f.Bool("dry-run", false, "")
		var enable *bool
		if sub == "start" {
			enable = f.Bool("enable", false, "")
		}
		if err := f.Parse(subArgs); err != nil {
			return emitHint("service "+sub, nil, "invalid_arguments", errorHint(flagParseHint(err)), 2)
		}
		if f.NArg() != 0 {
			return emitHint("service "+sub, nil, "invalid_arguments", "service "+sub+" takes no positional arguments", 2)
		}
		unit, detected, code, exit := resolveServiceUnit(*name, env)
		if code != "" {
			if len(detected) > 1 {
				return emit("service "+sub, serviceAmbiguityResult{
					DetectedUnits: detected,
					Hint:          "re-run with --name <local|controller|node-agent|data-gateway|unit.service>",
				}, code, exit)
			}
			return emit("service "+sub, nil, code, exit)
		}
		isEnable := enable != nil && *enable
		var sysArgs []string
		if sub == "start" && isEnable {
			sysArgs = []string{"enable", "--now", "--", unit}
		} else {
			sysArgs = []string{sub, "--", unit}
		}
		cmdStr := "systemctl " + strings.Join(sysArgs, " ")
		res := serviceActionResult{
			Unit:    unit,
			DryRun:  *dryRun,
			Enable:  isEnable,
			Command: cmdStr,
		}
		if *dryRun {
			res.Action = "planned"
			return emit("service "+sub, res, "", 0)
		}
		if env.geteuid() != 0 || env.getuid() != 0 {
			return emit("service "+sub, nil, "root_required", 3)
		}
		systemctlBin, err := env.lookTool("systemctl")
		if err != nil {
			return emit("service "+sub, res, "systemctl_not_found", 1)
		}
		if _, _, err := env.runCmd(ctx, systemctlBin, sysArgs); err != nil {
			return emit("service "+sub, res, "systemctl_failed", 1)
		}
		st, stCode, stExit := queryServiceStatus(ctx, unit, env)
		res.Status = &st
		if stCode != "" {
			return emit("service "+sub, res, stCode, stExit)
		}
		switch sub {
		case "start":
			res.Action = "started"
			if st.ActiveState != "active" {
				return emit("service start", res, "service_not_active", 1)
			}
		case "restart":
			res.Action = "restarted"
			if st.ActiveState != "active" {
				return emit("service restart", res, "service_not_active", 1)
			}
		case "stop":
			res.Action = "stopped"
		}
		return emit("service "+sub, res, "", 0)

	case "logs":
		f := flags("service logs")
		name := f.String("name", "", "")
		lines := f.Int("n", 100, "")
		follow := f.Bool("f", false, "")
		dryRun := f.Bool("dry-run", false, "")
		if err := f.Parse(subArgs); err != nil {
			return emitHint("service logs", nil, "invalid_arguments", errorHint(flagParseHint(err)), 2)
		}
		if f.NArg() != 0 {
			return emitHint("service logs", nil, "invalid_arguments", "service logs takes no positional arguments", 2)
		}
		if *lines < 1 || *lines > 10000 {
			return emitHint("service logs", nil, "invalid_arguments", "-n must be between 1 and 10000", 2)
		}
		if *follow && mode == "json" && !*dryRun {
			return emit("service logs", nil, "unsupported_output", 2)
		}
		unit, detected, code, exit := resolveServiceUnit(*name, env)
		if code != "" {
			if len(detected) > 1 {
				return emit("service logs", serviceAmbiguityResult{
					DetectedUnits: detected,
					Hint:          "re-run with --name <local|controller|node-agent|data-gateway|unit.service>",
				}, code, exit)
			}
			return emit("service logs", nil, code, exit)
		}
		jArgs := []string{"-u", unit, "-n", strconv.Itoa(*lines)}
		if *follow {
			jArgs = append(jArgs, "-f")
		} else {
			jArgs = append(jArgs, "--no-pager")
		}
		cmdStr := "journalctl " + strings.Join(jArgs, " ")
		res := serviceLogsResult{
			Unit:    unit,
			Lines:   *lines,
			Follow:  *follow,
			DryRun:  *dryRun,
			Command: cmdStr,
		}
		if *dryRun {
			return emit("service logs", res, "", 0)
		}
		journalBin, err := env.lookTool("journalctl")
		if err != nil {
			return emit("service logs", res, "journalctl_not_found", 1)
		}
		if mode == "json" {
			stdout, _, err := env.runCmd(ctx, journalBin, jArgs)
			if err != nil {
				return emit("service logs", res, "journalctl_failed", 1)
			}
			res.Output = string(stdout)
			return emit("service logs", res, "", 0)
		}
		if err := env.runStream(ctx, journalBin, jArgs, out, diag); err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return 0
			}
			return emit("service logs", nil, "journalctl_failed", 1)
		}
		return 0

	default:
		return emit("service", nil, "unsupported_command", 7)
	}
}

func writeServiceStatusTable(out io.Writer, st serviceStatusResult) error {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "UNIT\tACTIVE\tSUB\tPID\tENABLED\tSINCE")
	fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n",
		orDash(st.Unit),
		orDash(st.ActiveState),
		orDash(st.SubState),
		st.MainPID,
		orDash(st.UnitFileState),
		orDash(st.ActiveEnterTimestamp),
	)
	_ = tw.Flush()
	_, err := io.WriteString(out, b.String())
	return err
}

func writeServiceActionTable(out io.Writer, res serviceActionResult) error {
	var b strings.Builder
	if res.DryRun {
		fmt.Fprintf(&b, "Dry-run (%s): %s\n", res.Unit, res.Command)
	} else {
		fmt.Fprintf(&b, "Service %s: %s (%s)\n", res.Unit, res.Action, res.Command)
		if res.Status != nil {
			fmt.Fprintf(&b, "  ActiveState:   %s (%s)\n", res.Status.ActiveState, res.Status.SubState)
			fmt.Fprintf(&b, "  MainPID:       %d\n", res.Status.MainPID)
			if res.Status.UnitFileState != "" {
				fmt.Fprintf(&b, "  UnitFileState: %s\n", res.Status.UnitFileState)
			}
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}
