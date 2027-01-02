// Package cli implements the unprivileged CellGlen command interface.
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/buildinfo"
	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/store"
)

type envelope struct {
	SchemaVersion       int        `json:"schemaVersion"`
	Command             string     `json:"command"`
	CLIOperationID      string     `json:"cliOperationId"`
	Status              string     `json:"status"`
	HTTPStatus          int        `json:"httpStatus,omitempty"`
	Data                any        `json:"data,omitempty"`
	Receipt             string     `json:"receipt,omitempty"`
	Handle              string     `json:"handle,omitempty"`
	RemoteExitCode      *int       `json:"remoteExitCode,omitempty"`
	RemoteExited        *bool      `json:"remoteExited,omitempty"`
	RemoteExitStatus    string     `json:"remoteExitStatus,omitempty"`
	ProtocolOperationID string     `json:"protocolOperationId,omitempty"`
	LifetimeOutcome     string     `json:"lifetimeOutcome,omitempty"`
	Error               *safeError `json:"error,omitempty"`
	StreamError         *safeError `json:"streamError,omitempty"`
}
type safeError struct {
	Code       string `json:"code"`
	ServerCode any    `json:"serverCode,omitempty"` // JSON number or machine-readable string.
	Message    string `json:"message,omitempty"`
	Hint       string `json:"hint,omitempty"`
}
type paths []string

func (p *paths) String() string { return "" }
func (p *paths) Set(s string) error {
	if s == "" {
		return errInput
	}
	*p = append(*p, s)
	return nil
}
func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}
func identifier(s string) bool {
	if len(s) == 0 || len(s) > 128 || s[0] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return s != "." && s != ".."
}

type globalFlags struct {
	config       string
	profile      string
	mode         string
	modeExplicit bool
}

// extractGlobalFlags extracts --config, --profile, and -o from either before or
// after COMMAND while strictly stopping at "--" so guest command arguments in
// "exec run SID -- cmd -o foo" are never modified or stolen.
func extractGlobalFlags(args []string) (globalFlags, []string, error) {
	gf := globalFlags{mode: "table"}
	rest := make([]string, 0, len(args))
	seenCmd := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if name, val, hasEq, matched := matchGlobalFlag(tok); matched {
			// The unit supplies the service configuration here, not a
			// client profile. Preserve the subcommand's flag spelling.
			if name == "config" && len(rest) >= 2 && rest[0] == "host" && rest[1] == "boot-verify" {
				rest = append(rest, tok)
				continue
			}
			if !hasEq {
				if i+1 >= len(args) {
					return gf, nil, hintErr("flag needs an argument: " + tok)
				}
				i++
				val = args[i]
			}
			switch name {
			case "config":
				if strings.TrimSpace(val) == "" {
					return gf, nil, hintErr("--config must not be empty")
				}
				gf.config = val
			case "profile":
				if strings.TrimSpace(val) == "" {
					return gf, nil, hintErr("--profile must not be empty")
				}
				gf.profile = val
			case "o":
				gf.mode = val
				gf.modeExplicit = true
			}
			continue
		}
		if !seenCmd && strings.HasPrefix(tok, "-") && tok != "-" && !isHelpToken(tok) {
			return gf, nil, hintErr("flag provided but not defined: " + tok)
		}
		seenCmd = true
		rest = append(rest, tok)
	}
	return gf, rest, nil
}

func matchGlobalFlag(tok string) (name, val string, hasEq, matched bool) {
	if !strings.HasPrefix(tok, "-") || tok == "-" {
		return "", "", false, false
	}
	trimmed := strings.TrimPrefix(tok, "--")
	if trimmed == tok {
		trimmed = strings.TrimPrefix(tok, "-")
	}
	flagName, flagVal, eq := strings.Cut(trimmed, "=")
	switch flagName {
	case "config", "profile", "o":
		return flagName, flagVal, eq, true
	default:
		return "", "", false, false
	}
}

func defaultRawCommand(a []string) bool {
	if len(a) < 2 {
		return false
	}
	if a[0] == "sandbox" && a[1] == "shell" {
		return true
	}
	if a[0] == "exec" && (a[1] == "run" || a[1] == "attach") {
		return true
	}
	if a[0] == "diagnostics" && a[1] == "metrics" {
		return true
	}
	return false
}

// Run never opens configuration or credentials for exclusive help/version.
func Run(ctx context.Context, args []string, input io.Reader, out, diag io.Writer) int {
	if len(args) == 0 {
		return writeHelp(out, help)
	}
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version" || args[0] == "-v") {
		info, _ := debug.ReadBuildInfo()
		if json.NewEncoder(out).Encode(buildinfo.From(info, "cellglen")) != nil {
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "serve" {
		return runServe(ctx, args[1:], out, diag)
	}
	if args[0] == "builder" {
		return runBuilder(ctx, args[1:], out, diag)
	}
	if args[0] == "secret-sync" {
		return runSecretSync(ctx, args[1:], out, diag)
	}
	if args[0] == "drain-wait" {
		return runDrainWait(ctx, args[1:], out, diag)
	}

	gf, a, parseErr := extractGlobalFlags(args)
	mode := gf.mode
	command := "cellglen"
	emitResult := func(data any, status int, failure *safeError, hint string, exit int) int {
		r := envelope{SchemaVersion: 1, Command: command, Status: "succeeded", HTTPStatus: status, Data: data}
		if failure != nil {
			r.Status = "failed"
			r.Error = failure
		}
		var e error
		switch mode {
		case "json", "jsonl":
			e = json.NewEncoder(out).Encode(r)
		case "raw":
			if failure == nil {
				_, e = io.WriteString(out, data.(string))
			} else {
				e = writeDiagError(diag, failure.Code, failure.diagnostic(hint))
			}
		default:
			if failure != nil {
				if command == "sandbox fork-step" && status == http.StatusInternalServerError && data != nil {
					e = renderRolloutTable(out, command, data)
				}
				if e == nil {
					e = writeDiagError(diag, failure.Code, failure.diagnostic(hint))
				}
			} else {
				handled, te := renderTableData(out, command, data)
				if te != nil {
					e = te
				} else if !handled {
					_, e = fmt.Fprintln(out, "STATUS\tOBSERVATION")
					if e == nil {
						b, _ := json.Marshal(data)
						_, e = fmt.Fprintf(out, "succeeded\t%s\n", b)
					}
				}
			}
		}
		if e != nil {
			return 1
		}
		return exit
	}
	emitHint := func(data any, status int, code, hint string, exit int) int {
		var failure *safeError
		if code != "" {
			failure = &safeError{Code: code}
		}
		return emitResult(data, status, failure, hint, exit)
	}
	emit := func(data any, status int, code string, exit int) int {
		return emitHint(data, status, code, "", exit)
	}

	if parseErr != nil {
		return emitHint(nil, 0, "invalid_arguments", errorHint(parseErr), 2)
	}
	checkpointGC := len(a) >= 2 && a[0] == "checkpoint" && a[1] == "gc"
	if !checkpointGC && mode != "table" && mode != "json" && mode != "raw" && mode != "jsonl" {
		return emitHint(nil, 0, "unsupported_output", "supported output formats: table, json, raw, jsonl", 2)
	}
	if len(a) == 0 {
		return emitHint(nil, 0, "invalid_arguments", "missing command; run 'cellglen --help'", 2)
	}
	if text, ok := resolveGroupHelp(a); ok {
		return writeHelp(out, text)
	}
	if checkpointGC {
		return runCheckpointGC(ctx, a[2:], gf.config, mode, gf.modeExplicit, out, diag)
	}
	if len(a) >= 2 && a[0] == "checkpoint" && a[1] == "unpin" {
		return runCheckpointUnpin(ctx, a[2:], gf, out, diag)
	}
	if a[0] == "version" {
		if len(a) != 1 {
			return emitHint(nil, 0, "invalid_arguments", "usage: cellglen version", 2)
		}
		info, _ := debug.ReadBuildInfo()
		if json.NewEncoder(out).Encode(buildinfo.From(info, "cellglen")) != nil {
			return 1
		}
		return 0
	}
	if !gf.modeExplicit && defaultRawCommand(a) {
		mode = "raw"
	}

	if a[0] == "up" {
		return runUp(ctx, a[1:], mode, out, diag)
	}
	if a[0] == "init" {
		return runInit(a[1:], mode, out, diag)
	}
	if a[0] == "env" {
		return runEnv(a[1:], gf, out, diag)
	}
	if a[0] == "ca" {
		return runCA(a[1:], gf, out, diag)
	}
	if a[0] == "upgrade" {
		if len(a) < 2 || a[1] != "preflight" {
			return emitHint(nil, 0, "invalid_arguments", "usage: cellglen upgrade preflight [--dir DEPLOY_DIR] [--url ORIGIN]", 2)
		}
		return runUpgradePreflight(ctx, a[2:], gf, out, diag)
	}
	if a[0] == "doctor" {
		return runDoctor(ctx, a[1:], mode, out, diag)
	}
	if a[0] == "artifacts" {
		return runArtifacts(ctx, a[1:], mode, out, diag)
	}
	if a[0] == "host" {
		return runHost(ctx, a[1:], mode, out, diag)
	}
	if a[0] == "service" {
		return runService(ctx, a[1:], mode, out, diag)
	}
	if a[0] == "debug" {
		if len(a) < 2 || a[1] != "bundle" {
			return emitHint(nil, 0, "invalid_arguments", "usage: cellglen debug bundle [--out PATH] [--url ORIGIN]", 2)
		}
		return runDebugBundle(ctx, a[2:], gf, out, diag)
	}
	if a[0] == "cluster" && (len(a) < 2 || a[1] != "events") {
		return runCluster(ctx, a[1:], mode, out, diag)
	}
	if a[0] == "template" {
		if len(a) >= 2 && (a[1] == "build" || a[1] == "delete" || a[1] == "pull" || a[1] == "inspect") {
			if a[1] == "build" && !templateBuildIsRemote(a[2:]) {
				return runTemplateBuild(ctx, a[2:], mode, out, diag)
			}
			getProfile := func() (profile, error) { return loadProfile(gf.config, gf.profile) }
			if a[1] == "delete" {
				return runTemplateDelete(ctx, a[2:], getProfile, mode, out, diag)
			}
			switch a[1] {
			case "pull":
				return runTemplatePull(ctx, a[2:], getProfile, mode, out, diag)
			case "inspect":
				return runTemplateInspect(ctx, a[2:], getProfile, mode, out, diag)
			default:
				return runRemoteTemplateBuild(ctx, a[2:], getProfile, mode, out, diag)
			}
		}
		if len(a) >= 2 && a[1] == "list" {
			if len(a) != 2 {
				return emitHint(nil, 0, "invalid_arguments", "template list takes no additional arguments", 2)
			}
		} else {
			return emit(nil, 0, "unsupported_command", 7)
		}
	}
	if a[0] == "exec" || a[0] == "file" {
		if _, e := parseData(a, mode); e != nil {
			if e == errUnsupported {
				return emit(nil, 0, "unsupported_command", 7)
			}
			return emitHint(nil, 0, "invalid_arguments_or_output_mode", errorHint(e), 2)
		}
		p, e := loadProfile(gf.config, gf.profile)
		if e != nil {
			return emitHint(nil, 0, "invalid_profile", errorHint(e), 2)
		}
		return runData(ctx, a, p, mode, out, diag)
	}
	if len(a) >= 2 && a[0] == "sandbox" && a[1] == "shell" {
		command = "sandbox shell"
		if mode != "raw" {
			return emitHint(nil, 0, "unsupported_output", "sandbox shell requires raw terminal output", 2)
		}
		if len(a) < 3 || !identifier(a[2]) {
			return emitHint(nil, 0, "invalid_arguments", "usage: cellglen sandbox shell SID [--detach]", 2)
		}
		p, err := loadProfile(gf.config, gf.profile)
		if err != nil {
			return emitHint(nil, 0, "invalid_profile", errorHint(err), 2)
		}
		return runShell(ctx, a, p, input, out, diag)
	}
	if len(a) >= 2 && a[0] == "sandbox" && a[1] == "volume" {
		return runSandboxVolumeCommand(ctx, a[2:], gf, out, diag)
	}
	if a[0] == "tcp" {
		if len(a) >= 2 && a[1] == "endpoint" {
			return runTCPEndpoint(ctx, a[2:], gf, out, diag)
		}
		return runTCP(ctx, a[1:], func() (profile, error) { return loadProfile(gf.config, gf.profile) }, input, mode, out, diag)
	}
	if a[0] == "policy" {
		return runPolicyAdmin(ctx, a[1:], input, gf, out, diag)
	}
	if mode == "jsonl" {
		return emit(nil, 0, "unsupported_output", 2)
	}
	registry := len(a) >= 2 && a[0] == "node" && slices.Contains([]string{"registry", "register", "label", "taints", "fence", "remove"}, a[1])
	rollout := len(a) >= 2 && a[0] == "sandbox" && (a[1] == "batch" || a[1] == "fork-step")
	if a[0] == "volumes" || registry || rollout {
		command = a[0]
		if len(a) > 1 {
			command += " " + a[1]
		}
		if mode == "raw" {
			return emitHint(nil, 0, "unsupported_output", a[0]+" supports -o table or -o json", 2)
		}
		authority := "management"
		var method, path string
		var body []byte
		var err error
		switch {
		case registry:
			authority = "role"
			method, path, body, err = nodeRegistryRequest(a[1:])
		case rollout:
			method = http.MethodPost
			path, body, err = rolloutRequest(a[1:], input)
		default:
			method, path, body, err = volumeRequest(a[1:])
		}
		if err == errUnsupported {
			return emit(nil, 0, "unsupported_command", 7)
		}
		if err != nil {
			return emitHint(nil, 0, "invalid_arguments", errorHint(err), 2)
		}
		p, err := loadProfile(gf.config, gf.profile)
		if err != nil {
			return emitHint(nil, 0, "invalid_profile", errorHint(err), 2)
		}
		data, _, status, failure, hint, exit := doProfileJSON(ctx, p, authority, method, path, body)
		if failure != nil {
			if registry && status == http.StatusConflict {
				hint = "check the current node revision and incarnation with 'cellglen node registry'"
			}
			if command == "sandbox fork-step" && status == http.StatusInternalServerError {
				if report := forkRollbackReport(data, a[2], a[3]); report != nil {
					failure.Code = "fork_step_rollback_incomplete"
					failure.Message = "Warning: fork rollback was incomplete; some sandboxes are still running. Inspect the branches before retrying."
					if err := updateRolloutHandles(p, command, data); err != nil {
						failure.Message += " Could not cache every handle; use 'cellglen sandbox connect SID' for uncached sandboxes."
					}
					return emitResult(report, status, failure, "", exit)
				}
			}
			return emitResult(nil, status, failure, hint, exit)
		}
		if registry {
			data = registryResult(a[1:], status, data)
			if data == nil {
				return emitHint(nil, status, "invalid_response", "", 8)
			}
		}
		if rollout {
			if err := updateRolloutHandles(p, command, data); err == errInput {
				return emitHint(nil, status, "invalid_response", "", 8)
			} else if err != nil {
				return emitHint(data, status, "handle_persistence_failed", errorHint(err), 1)
			}
		}
		return emitResult(data, status, nil, hint, exit)
	}
	if a[0] == "secret" {
		return runSecret(ctx, a[1:], input, func() (profile, error) { return loadProfile(gf.config, gf.profile) }, mode, out, diag)
	}
	if len(a) >= 2 && a[0] == "sandbox" && a[1] == "network" {
		return runSandboxNetwork(ctx, a[2:], func() (profile, error) { return loadProfile(gf.config, gf.profile) }, mode, out, diag)
	}
	if len(a) >= 2 && a[0] == "sandbox" && (a[1] == "step" || a[1] == "steps" || a[1] == "rewind") {
		return runSandboxRewind(ctx, a[1:], func() (profile, error) { return loadProfile(gf.config, gf.profile) }, mode, out, diag)
	}
	if a[0] == "sandbox" || a[0] == "snapshot" || a[0] == "checkpoint" || a[0] == "operation" {
		if mode != "table" && mode != "json" {
			return emit(nil, 0, "unsupported_output", 2)
		}
		if _, e := parseLifecyclePrecheck(a); e != nil {
			if e == errUnsupported {
				return emit(nil, 0, "unsupported_command", 7)
			}
			return emitHint(nil, 0, "invalid_arguments_or_receipt", errorHint(e), 2)
		}
		p, e := loadProfile(gf.config, gf.profile)
		if e != nil {
			return emitHint(nil, 0, "invalid_profile", errorHint(e), 2)
		}
		r, hint, exit := runLifecycle(ctx, a, p, diag)
		return renderEnvelopeHint(out, diag, mode, r, hint, exit)
	}
	if len(a) >= 2 && a[0] == "node" && a[1] == "explain" {
		command = "node explain"
		id, asJSON, err := parseNodeExplainArgs(a[2:])
		if asJSON {
			mode = "json"
		}
		if mode != "table" && mode != "json" {
			return emit(nil, 0, "unsupported_output", 2)
		}
		if err != nil {
			return emitHint(nil, 0, "invalid_arguments", errorHint(err), 2)
		}
		p, err := loadProfile(gf.config, gf.profile)
		if err != nil {
			return emitHint(nil, 0, "invalid_profile", errorHint(err), 2)
		}
		r, hint, exit := runNodeExplain(ctx, id, p)
		return renderEnvelopeHint(out, diag, mode, r, hint, exit)
	}
	if len(a) >= 2 && a[0] == "node" && slices.Contains([]string{"drain", "ready", "cordon", "evacuate", "quiesce"}, a[1]) {
		opts, hk, err := parseNodeStateArgs(a[1], a[2:])
		command = opts.command
		if opts.json {
			mode = "json"
		}
		if hk == helpAdv {
			return writeHelp(out, nodeHelp)
		}
		if hk == helpPrimary {
			return writeHelp(out, nodePrimaryHelp)
		}
		if mode != "table" && mode != "json" {
			return emit(nil, 0, "unsupported_output", 2)
		}
		if err != nil {
			return emitHint(nil, 0, "invalid_arguments", errorHint(err), 2)
		}
		p, e := loadProfile(gf.config, gf.profile)
		if e != nil {
			return emitHint(nil, 0, "invalid_profile", errorHint(e), 2)
		}
		// A bare drain on an existing operator profile must not silently
		// change from a policy transition to eviction of live sandboxes.
		if opts.drain != nil && (!opts.bare || p.OperatorTLS.CertFile == "") {
			body, err := json.Marshal(opts.drain)
			if err != nil {
				return emit(nil, 0, "encode_failed", 1)
			}
			path := "/v2/nodes/" + url.PathEscape(opts.nodeID) + "/drain"
			if !opts.drain.DryRun {
				// Grace is per sandbox; the number of waves is unknown.
				p.Timeout = 0
			}
			data, _, status, failure, hint, exit := doProfileJSON(ctx, p, "management", http.MethodPost, path, body)
			if failure != nil {
				return emitResult(nil, status, failure, hint, exit)
			}
			if report, ok := data.(map[string]any); ok && (report["status"] == "partial" || report["status"] == "failed") {
				return emitHint(data, status, "drain_incomplete", "inspect remaining sandboxes with 'cellglen cluster events'", 8)
			}
			return emitResult(data, status, nil, hint, exit)
		}
		r, hint, exit := runNodeStateAction(ctx, opts, p, diag)
		return renderEnvelopeHint(out, diag, mode, r, hint, exit)
	}
	if len(a) >= 2 && a[0] == "config" && a[1] == "check" {
		command = "config check"
		c := flags(command)
		controller := c.String("controller", "", "")
		gateway := c.String("gateway", "", "")
		local := c.Bool("local", false, "")
		example := c.Bool("allow-example-placeholders", false, "")
		var nodes paths
		c.Var(&nodes, "node", "")
		if err := c.Parse(a[2:]); err != nil {
			return emitHint(nil, 0, "invalid_arguments", errorHint(flagParseHint(err)), 2)
		}
		if c.NArg() != 0 {
			return emitHint(nil, 0, "invalid_arguments", "config check takes no positional arguments", 2)
		}
		if mode == "raw" {
			return emitHint(nil, 0, "unsupported_output", "config check supports -o table or -o json", 2)
		}
		if *controller != "" || *gateway != "" || len(nodes) > 0 || *local || *example {
			r := deploymentcheck.Check(deploymentcheck.Options{Controller: *controller, Nodes: nodes, Gateway: *gateway, Local: *local, AllowExamplePlaceholders: *example})
			if !r.OK {
				return emit(r, 0, "deployment_invalid", 2)
			}
			return emit(r, 0, "", 0)
		}
		if _, e := loadProfile(gf.config, gf.profile); e != nil {
			return emitHint(nil, 0, "invalid_profile", errorHint(e), 2)
		}
		return emit(map[string]string{"scope": "profile", "runtime": "not checked"}, 0, "", 0)
	}
	path := ""
	role := false
	raw := false
	switch {
	case a[0] == "cluster":
		command = "cluster events"
		var asJSON bool
		var err error
		path, asJSON, err = clusterEventsPath(a[2:])
		if asJSON {
			mode = "json"
		}
		if err != nil {
			return emitHint(nil, 0, "invalid_arguments", errorHint(err), 2)
		}
	case len(a) == 2 && a[0] == "template" && a[1] == "list":
		command = "template list"
		path = "/v1/templates"
	case len(a) >= 2 && a[0] == "egress" && a[1] == "audit":
		command = "egress audit"
		var err error
		path, err = egressAuditPath(a[2:])
		if err != nil {
			return emitHint(nil, 0, "invalid_arguments", errorHint(err), 2)
		}
	case len(a) >= 2 && a[0] == "node" && a[1] == "list":
		command = "node list"
		if len(a) != 2 {
			return emitHint(nil, 0, "invalid_arguments", "usage: cellglen node list", 2)
		}
		path = "/internal/nodes"
		role = true
	case len(a) >= 2 && a[0] == "node" && a[1] == "sandboxes":
		command = "node sandboxes"
		if len(a) != 3 || !identifier(a[2]) {
			return emitHint(nil, 0, "invalid_arguments", "usage: cellglen node sandboxes NODE_ID", 2)
		}
		path = "/internal/nodes/" + url.PathEscape(a[2]) + "/sandboxes"
		role = true
	case len(a) >= 2 && a[0] == "node" && a[1] == "policy":
		command = "node policy get"
		if len(a) != 4 || a[2] != "get" || !identifier(a[3]) {
			return emitHint(nil, 0, "invalid_arguments", "usage: cellglen node policy get NODE_ID", 2)
		}
		path = "/internal/nodes/" + url.PathEscape(a[3]) + "/policy"
		role = true
	case len(a) >= 2 && a[0] == "node" && a[1] == "action":
		command = "node action"
		if len(a) != 3 || !store.ValidNodePolicyActionID(a[2]) {
			return emitHint(nil, 0, "invalid_arguments", "usage: cellglen node action ACTION_ID", 2)
		}
		path = "/internal/node-policy-actions/" + url.PathEscape(a[2])
		role = true
	case len(a) >= 2 && a[0] == "diagnostics":
		kind := a[1]
		command = "diagnostics " + kind
		c := flags(command)
		node := c.String("node", "", "")
		key := c.String("key", "", "")
		limit := c.Int("limit", 0, "")
		cursor := c.String("cursor", "", "")
		rest := a[2:]
		id := ""
		if kind == "node" || kind == "sandbox" {
			if len(rest) == 0 || !identifier(rest[0]) {
				usage := "usage: cellglen diagnostics node NODE_ID"
				if kind == "sandbox" {
					usage = "usage: cellglen diagnostics sandbox SID [--limit N] [--cursor C]"
				}
				return emitHint(nil, 0, "invalid_arguments", usage, 2)
			}
			id = rest[0]
			rest = rest[1:]
		}
		if err := c.Parse(rest); err != nil {
			return emitHint(nil, 0, "invalid_arguments", errorHint(flagParseHint(err)), 2)
		}
		if c.NArg() != 0 {
			return emitHint(nil, 0, "invalid_arguments", "unexpected positional argument for "+command, 2)
		}
		supplied := map[string]bool{}
		c.Visit(func(v *flag.Flag) { supplied[v.Name] = true })
		q := url.Values{}
		switch kind {
		case "node", "sandbox":
			if supplied["node"] || supplied["key"] {
				return emitHint(nil, 0, "invalid_arguments", "--node and --key are not supported by "+command, 2)
			}
			plural := "nodes"
			if kind == "sandbox" {
				plural = "sandboxes"
			}
			path = "/v1/diagnostics/" + plural + "/" + url.PathEscape(id)
		case "operations", "backlog", "operation", "metrics":
			if !identifier(*node) {
				return emitHint(nil, 0, "invalid_arguments", "--node ID is required", 2)
			}
			path = "/v1/diagnostics/nodes/" + url.PathEscape(*node) + "/" + kind
		default:
			return emit(nil, 0, "unsupported_command", 7)
		}
		paged := kind == "operations" || kind == "backlog" || kind == "sandbox"
		if !paged && (supplied["limit"] || supplied["cursor"]) {
			return emitHint(nil, 0, "invalid_arguments", "--limit and --cursor are not supported by "+command, 2)
		}
		if (supplied["limit"] && (*limit < 1 || *limit > diagnostics.MaxLimit)) || len(*cursor) > diagnostics.MaxCursorBytes {
			return emitHint(nil, 0, "invalid_arguments", fmt.Sprintf("--limit must be 1..%d and --cursor at most %d bytes", diagnostics.MaxLimit, diagnostics.MaxCursorBytes), 2)
		}
		if supplied["limit"] {
			q.Set("limit", fmt.Sprint(*limit))
		}
		if *cursor != "" {
			q.Set("cursor", *cursor)
		}
		if kind == "operation" {
			if len(*key) == 0 || len(*key) > 256 || !utf8.ValidString(*key) || strings.ContainsAny(*key, "\x00\r\n") {
				return emitHint(nil, 0, "invalid_arguments", "--key is required", 2)
			}
			q.Set("key", *key)
		} else if supplied["key"] {
			return emitHint(nil, 0, "invalid_arguments", "--key is only supported by diagnostics operation", 2)
		}
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		raw = kind == "metrics"
	default:
		return emit(nil, 0, "unsupported_command", 7)
	}
	if raw != (mode == "raw") {
		if raw {
			return emitHint(nil, 0, "unsupported_output", command+" only supports -o raw Prometheus output", 2)
		}
		return emitHint(nil, 0, "unsupported_output", "-o raw is only supported by exec run/attach and diagnostics metrics", 2)
	}
	p, e := loadProfile(gf.config, gf.profile)
	if e != nil {
		return emitHint(nil, 0, "invalid_profile", errorHint(e), 2)
	}
	data, status, code, hint, exit := readRemote(ctx, p, path, role, raw)
	return emitHint(data, status, code, hint, exit)
}
