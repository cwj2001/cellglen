package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"text/tabwriter"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
)

const rolloutHelp = `  sandbox batch       --file FILE|-  (1..64 items; - reads stdin)
  sandbox fork-step   SID STEP --count N [--rollback-on-error] [--seed S --fixed-clock UNIX]`

func rolloutRequest(args []string, input io.Reader) (string, []byte, error) {
	fs := flags("sandbox " + args[0])
	if args[0] == "batch" {
		file := fs.String("file", "", "")
		if err := fs.Parse(args[1:]); err != nil {
			return "", nil, flagParseHint(err)
		}
		if *file == "" || fs.NArg() != 0 {
			return "", nil, hintErr("usage: cellglen sandbox batch --file FILE|-")
		}
		body, err := readBatch(*file, input)
		return "/v2/sandboxes/batch", body, err
	}
	const usage = "usage: cellglen sandbox fork-step SID STEP --count N [--rollback-on-error] [--seed S --fixed-clock UNIX]"
	if len(args) < 3 || !nodeagent.ValidRewindSandboxID(args[1]) || !nodeagent.ValidRewindStepName(args[2]) {
		return "", nil, hintErr(usage)
	}
	var req struct {
		Step            string                              `json:"step,omitempty"`
		Count           int                                 `json:"count,omitempty"`
		RollbackOnError bool                                `json:"rollbackOnError,omitempty"`
		Deterministic   *nodeagent.DeterministicRolloutSpec `json:"deterministic,omitempty"`
	}
	req.Step = args[2]
	var spec nodeagent.DeterministicRolloutSpec
	fs.IntVar(&req.Count, "count", 0, "")
	fs.BoolVar(&req.RollbackOnError, "rollback-on-error", false, "")
	fs.Uint64Var(&spec.Seed, "seed", 0, "")
	fs.Int64Var(&spec.FixedClockUnix, "fixed-clock", 0, "")
	if err := fs.Parse(args[3:]); err != nil {
		return "", nil, flagParseHint(err)
	}
	if fs.NArg() != 0 {
		return "", nil, hintErr(usage)
	}
	if req.Count < 1 || req.Count > nodeagent.MaxForkCount {
		return "", nil, hintErr(fmt.Sprintf("--count must be 1..%d", nodeagent.MaxForkCount))
	}
	var seed, clock bool
	fs.Visit(func(f *flag.Flag) {
		seed = seed || f.Name == "seed"
		clock = clock || f.Name == "fixed-clock"
	})
	if seed != clock {
		return "", nil, hintErr("supply --seed and --fixed-clock together")
	}
	if seed {
		req.Deterministic = &spec
	}
	body, err := json.Marshal(req)
	return "/v2/sandboxes/" + url.PathEscape(args[1]) + "/checkpoints/step/fork", body, err
}

func readBatch(file string, input io.Reader) ([]byte, error) {
	const limit = 256 << 10
	var body []byte
	var err error
	if file == "-" {
		if input == nil {
			return nil, hintErr("stdin is unavailable")
		}
		body, err = io.ReadAll(io.LimitReader(input, limit+1))
		if err != nil || len(body) > limit {
			return nil, hintErr("cannot read batch from stdin within 256 KiB limit")
		}
	} else {
		abs, err := filepath.Abs(file)
		if err != nil {
			return nil, hintErr("cannot resolve the --file path")
		}
		body, err = checkedReadLimit(abs, false, limit)
		if err != nil {
			return nil, err
		}
	}
	// Check the input schema and bound locally. Forward the original bytes so
	// the controller can distinguish omitted fields from explicit nulls.
	var batch struct {
		Deterministic *nodeagent.DeterministicRolloutSpec `json:"deterministic,omitempty"`
		Items         []struct {
			Op             string            `json:"op,omitempty"`
			TemplateID     string            `json:"templateID,omitempty"`
			TimeoutSeconds int               `json:"timeoutSeconds,omitempty"`
			Metadata       map[string]string `json:"metadata,omitempty"`
			SandboxID      string            `json:"sandboxID,omitempty"`
			Step           string            `json:"step,omitempty"`
		} `json:"items,omitempty"`
	}
	if strictJSON(body, &batch) != nil || len(batch.Items) < 1 || len(batch.Items) > server.MaxBatchItems {
		return nil, hintErr(fmt.Sprintf("--file must contain a JSON batch with 1..%d items", server.MaxBatchItems))
	}
	for i, item := range batch.Items {
		switch item.Op {
		case "create":
			if item.TemplateID == "" || item.TimeoutSeconds < 0 {
				return nil, hintErr(fmt.Sprintf("items[%d]: create needs templateID and a nonnegative timeoutSeconds", i))
			}
		case "rewind", "delete":
			if !nodeagent.ValidRewindSandboxID(item.SandboxID) {
				return nil, hintErr(fmt.Sprintf("items[%d]: invalid sandboxID", i))
			}
			if item.Op == "rewind" && !nodeagent.ValidRewindStepName(item.Step) {
				return nil, hintErr(fmt.Sprintf("items[%d]: rewind needs a valid step", i))
			}
		default:
			return nil, hintErr(fmt.Sprintf("items[%d].op must be create, rewind, or delete", i))
		}
	}
	return body, nil
}

// Like sandbox create/delete, keep capabilities in private handles, not stdout.
func updateRolloutHandles(p profile, command string, data any) error {
	page, _ := data.(map[string]any)
	key := "results"
	fork := command == "sandbox fork-step"
	if fork {
		key = "branches"
	}
	rows, ok := page[key].([]any)
	if !ok {
		return errInput
	}
	var invalid bool
	var firstErr error
	source, _ := page["sourceSandboxID"].(string)
	for _, item := range rows {
		row, ok := item.(map[string]any)
		if !ok {
			invalid = true
			continue
		}
		sid, _ := row["sandboxID"].(string)
		rawToken, hasToken := row["accessToken"]
		token, tokenIsString := rawToken.(string)
		delete(row, "accessToken")
		if !fork {
			status, _ := mapInt(row, "status")
			if row["op"] == "delete" && status == 204 {
				removeCachedHandle(sid)
			}
			if row["op"] != "create" || status != 201 {
				continue
			}
		}
		if value, exists := row["rolledBack"]; exists {
			rolledBack, ok := value.(bool)
			if !ok {
				invalid = true
				continue
			}
			if rolledBack {
				continue
			}
		}
		if !hasToken || tokenIsString && token == "" {
			continue
		}
		if !identifier(sid) || (fork && (!nodeagent.ValidRewindSandboxID(sid) || sid == source)) || !validHandleToken(token) {
			invalid = true
			continue
		}
		if _, err := saveCachedHandle(p, sid, token); err != nil && firstErr == nil {
			firstErr = hintErr("could not cache handle for " + sid + "; use 'cellglen sandbox connect " + sid + "'")
		}
	}
	if firstErr == nil && invalid {
		return errInput
	}
	return firstErr
}

func forkRollbackReport(data any, source, step string) map[string]any {
	page, _ := data.(map[string]any)
	responseSource, _ := page["sourceSandboxID"].(string)
	responseStep, _ := page["step"].(string)
	created, hasCreated := mapInt(page, "created")
	failed, hasFailed := mapInt(page, "failed")
	rows, _ := page["branches"].([]any)
	if responseSource != source || (responseStep != "" && responseStep != step) ||
		!hasCreated || !hasFailed || created < 1 || created > int64(len(rows)) || failed < 0 || failed > int64(len(rows))-created ||
		len(rows) > nodeagent.MaxForkCount {
		return nil
	}
	// Project only public fields from a failed response. The caller still
	// needs the original rows to cache every surviving capability.
	publicRows := make([]any, 0, len(rows))
	for _, item := range rows {
		row, _ := item.(map[string]any)
		branch, ok := mapInt(row, "branch")
		if !ok || branch < 0 || branch >= int64(len(rows)) {
			continue
		}
		rolledBack, _ := row["rolledBack"].(bool)
		result := map[string]any{"branch": branch, "rolledBack": rolledBack}
		if sid, _ := row["sandboxID"].(string); !rolledBack && sid != source && nodeagent.ValidRewindSandboxID(sid) &&
			!remoteCredentialText.MatchString(sid) && !containsResponseCredential(data, sid) {
			result["sandboxID"] = sid
		}
		if reason, _ := row["error"].(string); reason != "" {
			switch reason {
			case "rollback_failed", "spawn_failed", "cancelled", "rewind_volumes_attached", "identity_mismatch":
				result["error"] = reason
			default:
				result["error"] = "branch_failed"
			}
		}
		publicRows = append(publicRows, result)
	}
	return map[string]any{"sourceSandboxID": source, "step": step, "created": created, "failed": failed, "branches": publicRows}
}

func renderRolloutTable(out io.Writer, command string, data any) error {
	page := data.(map[string]any)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if command == "sandbox batch" {
		fmt.Fprintf(tw, "Succeeded: %s  Failed: %s\n", mapStr(page, "succeeded"), mapStr(page, "failed"))
		fmt.Fprintln(tw, "INDEX\tOP\tSTATUS\tSANDBOX\tSTEP\tGENERATION\tERROR")
		for _, item := range page["results"].([]any) {
			row := item.(map[string]any)
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", mapStr(row, "index"), mapStr(row, "op"), mapStr(row, "status"),
				orDash(mapStr(row, "sandboxID")), orDash(mapStr(row, "step")), orDash(mapStr(row, "generation")), orDash(mapStr(row, "error")))
		}
	} else {
		fmt.Fprintf(tw, "Source: %s  Step: %s  Created: %s  Failed: %s\n", mapStr(page, "sourceSandboxID"), mapStr(page, "step"), mapStr(page, "created"), mapStr(page, "failed"))
		fmt.Fprintln(tw, "BRANCH\tSANDBOX\tROLLED BACK\tERROR")
		for _, item := range page["branches"].([]any) {
			row := item.(map[string]any)
			fmt.Fprintf(tw, "%s\t%s\t%t\t%s\n", mapStr(row, "branch"), orDash(mapStr(row, "sandboxID")), row["rolledBack"] == true, orDash(mapStr(row, "error")))
		}
	}
	return tw.Flush()
}
