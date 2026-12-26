package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

const templatePullUsage = "usage: cellglen template pull IMAGE [--as NAME] [--vcpus N] [--memory N] [--disk-size-mib N] [--no-wait]"

func parseTemplatePull(args []string) (server.TemplatePullRequest, bool, error) {
	var request server.TemplatePullRequest
	if len(args) == 0 {
		return request, false, hintErr(templatePullUsage)
	}
	request.Image = args[0]
	f := flags("template pull")
	f.StringVar(&request.Alias, "as", "", "")
	f.IntVar(&request.CPUCount, "vcpus", 0, "")
	f.IntVar(&request.MemoryMB, "memory", 0, "")
	f.IntVar(&request.DiskSizeMB, "disk-size-mib", 0, "")
	noWait := f.Bool("no-wait", false, "")
	if err := f.Parse(args[1:]); err != nil {
		return request, false, flagParseHint(err)
	}
	if _, err := templatebuild.NormalizeOCIImage(request.Image); err != nil || f.NArg() != 0 {
		return request, false, hintErr(templatePullUsage)
	}
	var err error
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "as" && !templatebuild.ValidTemplateID(request.Alias) || fl.Name == "vcpus" && request.CPUCount < 1 || fl.Name == "memory" && request.MemoryMB < 128 || fl.Name == "disk-size-mib" && request.DiskSizeMB < 1 {
			err = hintErr("invalid value for --" + fl.Name)
		}
	})
	return request, *noWait, err
}

func runTemplatePull(ctx context.Context, args []string, getProfile func() (profile, error), mode string, out, diag io.Writer) int {
	const command = "template pull"
	if mode != "table" && mode != "json" {
		_ = writeDiagError(diag, "unsupported_output", "use table or json")
		return 2
	}
	fail := func(code, hint string, exit int) int {
		return renderProfileResult(out, diag, mode, command, nil, 0, &safeError{Code: code}, hint, exit)
	}
	req, noWait, err := parseTemplatePull(args)
	if err != nil {
		return fail("invalid_arguments", errorHint(err), 2)
	}
	p, err := getProfile()
	if err != nil {
		return fail("invalid_profile", errorHint(err), 2)
	}
	if ctx.Err() != nil {
		return fail("interrupted_before_dispatch", "", 130)
	}
	body, err := json.Marshal(req)
	if err != nil {
		return fail("encode_failed", "", 1)
	}
	data, _, status, failure, hint, exit := doProfileJSON(ctx, p, "management", http.MethodPost, "/v3/templates/pull", body)
	if failure != nil {
		return renderProfileResult(out, diag, mode, command, nil, status, failure, hint, exit)
	}
	build := readRemoteTemplateBuild(data)
	if !templatebuild.ValidTemplateID(build.TemplateID) || !templatebuild.ValidBuildID(build.BuildID) ||
		!(status == http.StatusOK && build.Status == templatebuild.StatusReady || status == http.StatusAccepted && build.Status == templatebuild.StatusBuilding) {
		return fail("invalid_build_response", "", 8)
	}
	result := data.(map[string]any)
	path := "/v3/templates/" + build.TemplateID + "/builds/" + build.BuildID + "/status?logsOffset="
	offset := int64(0)
	if mode != "table" {
		offset = 2147483647 // avoid downloading the log history for JSON output
	}
	for !noWait && build.Status == templatebuild.StatusBuilding {
		data, _, status, failure, hint, exit = doProfileJSON(ctx, p, "management", http.MethodGet, path+strconv.FormatInt(offset, 10), nil)
		if ctx.Err() != nil {
			return fail("build_wait_interrupted", "the remote build was not canceled", 130)
		}
		if failure != nil {
			return renderProfileResult(out, diag, mode, command, nil, status, failure, hint, exit)
		}
		next := readRemoteTemplateBuild(data)
		if status != http.StatusOK || next.TemplateID != build.TemplateID || next.BuildID != build.BuildID {
			return fail("invalid_build_response", "", 8)
		}
		page := data.(map[string]any)
		if mode == "table" {
			start, _ := mapInt(page, "logsOffset")
			logs, _ := page["logs"].([]any)
			for i, raw := range logs {
				if line, ok := raw.(string); ok && start+int64(i) >= offset && safeRemoteText(line, nil, "", nil) {
					fmt.Fprintln(diag, line)
				}
			}
			offset = max(offset, start+int64(len(logs)))
		}
		build = next
		result["status"] = build.Status
		switch build.Status {
		case templatebuild.StatusReady:
			result["manifestSHA256"] = page["manifestSHA256"]
		case templatebuild.StatusBuilding:
			select {
			case <-ctx.Done():
				return fail("build_wait_interrupted", "the remote build was not canceled", 130)
			case <-time.After(time.Second):
			}
		case templatebuild.StatusError, templatebuild.StatusDeleting:
			return fail("template_build_failed", "", 8)
		default:
			return fail("invalid_build_status", "", 8)
		}
	}
	return renderProfileResult(out, diag, mode, command, result, status, nil, "", 0)
}
