package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

// Dispatch before loading a profile: ordinary template builds are local.
func templateBuildIsRemote(args []string) bool {
	var remote bool
	for _, arg := range args {
		if arg == "--" {
			break
		}
		name, value, explicit := strings.Cut(arg, "=")
		if name == "--remote" || name == "-remote" {
			remote = true
			if explicit {
				remote, _ = strconv.ParseBool(value)
			}
		}
	}
	return remote
}

func parseRemoteTemplateBuild(args []string) (templatebuild.BuildSpec, error) {
	var spec templatebuild.BuildSpec
	f := flags("template build --remote")
	remote := f.Bool("remote", false, "")
	f.StringVar(&spec.TemplateID, "id", "", "")
	f.StringVar(&spec.Preset, "preset", "", "")
	f.StringVar(&spec.BaseImage, "image", "", "")
	f.IntVar(&spec.CPUCount, "vcpus", 0, "")
	f.IntVar(&spec.MemoryMB, "memory", 0, "")
	f.IntVar(&spec.DiskSizeMB, "disk-size-mib", 0, "")
	f.IntVar(&spec.ShmMiB, "shm-mib", 0, "")
	f.Var((*paths)(&spec.ChromiumFlags), "chromium-flag", "")
	f.BoolVar(&spec.WithS3FS, "with-s3fs", false, "")
	if err := f.Parse(args); err != nil {
		return spec, flagParseHint(err)
	}
	if !*remote || f.NArg() != 0 {
		return spec, hintErr("usage: cellglen template build --remote [OPTIONS]")
	}
	var presetSet, imageSet bool
	var invalidFlag string
	f.Visit(func(fl *flag.Flag) {
		valid := true
		switch fl.Name {
		case "id":
			valid = templatebuild.ValidTemplateID(spec.TemplateID)
		case "preset":
			presetSet = true
			_, valid = fctemplate.LookupPreset(spec.Preset)
			valid = valid || spec.Preset == fctemplate.BrowserPresetName
		case "image":
			imageSet = true
			valid = spec.BaseImage != "" && fctemplate.ValidBaseImageRef(spec.BaseImage)
		case "vcpus":
			valid = spec.CPUCount > 0
		case "memory":
			valid = spec.MemoryMB > 0
		case "disk-size-mib":
			valid = spec.DiskSizeMB > 0
		case "shm-mib":
			valid = spec.ShmMiB > 0
		}
		if !valid && invalidFlag == "" {
			invalidFlag = fl.Name
		}
	})
	if invalidFlag != "" {
		return spec, hintErr("invalid value for --" + invalidFlag)
	}
	if presetSet && imageSet {
		return spec, hintErr("--preset and --image cannot be used together")
	}
	if !presetSet && !imageSet {
		spec.Preset = "base"
	}
	if spec.Preset != fctemplate.BrowserPresetName && (spec.ShmMiB != 0 || len(spec.ChromiumFlags) != 0) {
		return spec, hintErr("--shm-mib and --chromium-flag require --preset browser")
	}
	return spec, nil
}

type remoteTemplateBuild struct {
	TemplateID string            `json:"templateID"`
	BuildID    string            `json:"buildID"`
	Status     string            `json:"status"`
	SyncErrors map[string]string `json:"syncErrors,omitempty"`
}

func readRemoteTemplateBuild(data any) remoteTemplateBuild {
	fields, _ := data.(map[string]any)
	id, _ := fields["templateID"].(string)
	build, _ := fields["buildID"].(string)
	status, _ := fields["status"].(string)
	result := remoteTemplateBuild{TemplateID: id, BuildID: build, Status: status}
	errs, _ := fields["syncErrors"].(map[string]any)
	for node, value := range errs {
		// The API reports refusal codes here, not free-form build errors.
		code, _ := value.(string)
		if !identifier(node) || !identifier(code) || remoteCredentialText.MatchString(code) {
			continue
		}
		if result.SyncErrors == nil {
			result.SyncErrors = make(map[string]string, len(errs))
		}
		result.SyncErrors[node] = code
	}
	return result
}

func runRemoteTemplateBuild(ctx context.Context, args []string, getProfile func() (profile, error), mode string, out, diag io.Writer) int {
	const command = "template build"
	if mode != "table" && mode != "json" {
		_ = writeDiagError(diag, "unsupported_output", "use table or json")
		return 2
	}
	result := envelope{SchemaVersion: 1, Command: command, Status: "succeeded"}
	finish := func(failure *safeError, hint string, exit int) int {
		if failure != nil {
			result.Status, result.Error = "failed", failure
		}
		return renderEnvelopeHint(out, diag, mode, result, hint, exit)
	}
	spec, err := parseRemoteTemplateBuild(args)
	if err != nil {
		return finish(&safeError{Code: "invalid_arguments"}, errorHint(err), 2)
	}
	if ctx.Err() != nil {
		return finish(&safeError{Code: "interrupted_before_dispatch"}, "", 130)
	}
	p, err := getProfile()
	if err != nil {
		return finish(&safeError{Code: "invalid_profile"}, errorHint(err), 2)
	}
	body, err := json.Marshal(spec)
	if err != nil {
		return finish(&safeError{Code: "encode_failed"}, "", 1)
	}
	data, _, status, failure, hint, exit := doProfileJSON(ctx, p, "management", http.MethodPost, "/v3/templates", body)
	result.HTTPStatus = status
	if failure != nil {
		if status == 0 && failure.Code == "request_failed" {
			return finish(&safeError{Code: "template_submission_unknown"}, "the build may have started; inspect remote templates before retrying", 6)
		}
		return finish(failure, hint, exit)
	}
	build := readRemoteTemplateBuild(data)
	if status != http.StatusAccepted || !templatebuild.ValidTemplateID(build.TemplateID) || !identifier(build.BuildID) ||
		(spec.TemplateID != "" && build.TemplateID != spec.TemplateID) {
		return finish(&safeError{Code: "invalid_build_response"}, "the build may have started; inspect remote templates before retrying", 8)
	}
	_, _ = fmt.Fprintf(diag, "Remote template %s, build %s\n", build.TemplateID, build.BuildID)
	// Only status is needed; long build logs can exceed the CLI's response cap.
	path := "/v3/templates/" + build.TemplateID + "/builds/" + build.BuildID + "/status?logsOffset=2147483647"
	for {
		switch build.Status {
		case templatebuild.StatusReady, templatebuild.StatusError, templatebuild.StatusDeleting:
			result.Data = build
			for _, node := range slices.Sorted(maps.Keys(build.SyncErrors)) {
				_, _ = fmt.Fprintf(diag, "Template sync on %s: %s\n", node, build.SyncErrors[node])
			}
			if build.Status == templatebuild.StatusReady {
				return finish(nil, "", 0)
			}
			return finish(&safeError{Code: "template_build_failed"}, "", 8)
		case templatebuild.StatusBuilding:
			result.Data = build
		default:
			return finish(&safeError{Code: "invalid_build_status"}, "", 8)
		}
		if ctx.Err() != nil {
			return finish(&safeError{Code: "build_wait_interrupted"}, "the remote build was not canceled", 130)
		}
		data, _, status, failure, hint, exit = doProfileJSON(ctx, p, "management", http.MethodGet, path, nil)
		result.HTTPStatus = status
		if failure != nil {
			if ctx.Err() != nil {
				return finish(&safeError{Code: "build_wait_interrupted"}, "the remote build was not canceled", 130)
			}
			return finish(failure, hint, exit)
		}
		next := readRemoteTemplateBuild(data)
		if status != http.StatusOK || next.TemplateID != build.TemplateID || next.BuildID != build.BuildID {
			return finish(&safeError{Code: "invalid_build_response"}, "", 8)
		}
		build = next
		if build.Status == templatebuild.StatusBuilding {
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
	}
}

func runTemplateDelete(ctx context.Context, args []string, getProfile func() (profile, error), mode string, out, diag io.Writer) int {
	const command = "template delete"
	if mode != "table" && mode != "json" {
		_ = writeDiagError(diag, "unsupported_output", "use table or json")
		return 2
	}
	if len(args) != 1 || !templatebuild.ValidTemplateID(args[0]) {
		return renderProfileResult(out, diag, mode, command, nil, 0, &safeError{Code: "invalid_arguments"}, "usage: cellglen template delete ID", 2)
	}
	if ctx.Err() != nil {
		return renderProfileResult(out, diag, mode, command, nil, 0, &safeError{Code: "interrupted_before_dispatch"}, "", 130)
	}
	p, err := getProfile()
	if err != nil {
		return renderProfileResult(out, diag, mode, command, nil, 0, &safeError{Code: "invalid_profile"}, errorHint(err), 2)
	}
	_, _, status, failure, hint, exit := doProfileJSON(ctx, p, "management", http.MethodDelete, "/v3/templates/"+args[0], nil)
	if failure == nil && status != http.StatusNoContent {
		failure, exit = &safeError{Code: "invalid_delete_response"}, 8
	} else if status == 0 && failure != nil && failure.Code == "request_failed" {
		failure, hint, exit = &safeError{Code: "template_delete_unknown"}, "inspect remote templates before retrying", 6
	}
	return renderProfileResult(out, diag, mode, command, map[string]string{"templateID": args[0]}, status, failure, hint, exit)
}
