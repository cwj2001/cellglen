package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/cwj2001/cellglen/internal/volumes"
)

func runSandboxVolumeCommand(ctx context.Context, args []string, gf globalFlags, out, diag io.Writer) int {
	fail := func(exit int, message string) int {
		if _, err := fmt.Fprintln(diag, message); err != nil {
			return 1
		}
		return exit
	}
	if len(args) == 0 || len(args) == 1 && args[0] == "help" {
		return writeHelp(out, "Usage: cellglen sandbox volume COMMAND\n"+sandboxVolumeHelp+"\n")
	}
	if gf.mode != "table" && gf.mode != "json" {
		return fail(2, "unsupported_output: sandbox volume supports -o table or -o json")
	}
	request, err := parseSandboxVolumeRequest(args)
	if err != nil {
		return fail(2, "invalid_arguments: "+err.Error())
	}
	p, err := loadProfile(gf.config, gf.profile)
	if err != nil {
		return fail(2, "invalid_config: "+errorHint(err))
	}
	client, key, err := newClient(p, "management")
	if err != nil {
		return fail(2, "invalid_credentials_or_trust: "+errorHint(err))
	}
	defer closeClient(client)
	var body io.Reader
	if request.method == http.MethodPost {
		data, _ := json.Marshal(request.body) // strings and bool only
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, request.method, strings.TrimRight(p.ManagementOrigin, "/")+request.path, body)
	if err != nil {
		return fail(2, "invalid_arguments: cannot create volume request")
	}
	req.Header.Set("X-API-KEY", key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fail(8, "request_failed: management HTTPS request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != request.status {
		return fail(refusal(resp.StatusCode), fmt.Sprintf("remote_refusal: HTTP %d", resp.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return fail(8, "invalid_response: cannot read management response within size limit")
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !json.Valid(data) {
		return fail(8, "invalid_response: expected a JSON object from management API")
	}
	if _, err := out.Write(data); err != nil {
		return 1
	}
	if _, err := io.WriteString(out, "\n"); err != nil {
		return 1
	}
	return 0
}

type sandboxVolumeRequest struct {
	method, path string
	status       int
	body         struct {
		VolumeID  string `json:"volumeID"`
		MountPath string `json:"mountPath,omitempty"`
		ReadOnly  bool   `json:"readOnly,omitempty"`
	}
}

func parseSandboxVolumeRequest(args []string) (sandboxVolumeRequest, error) {
	var r sandboxVolumeRequest
	switch args[0] {
	case "attach":
		if len(args) < 3 {
			return r, errors.New("usage: attach SANDBOX_ID VOLUME_ID [--mount-path PATH] [--read-only]")
		}
		fs := flag.NewFlagSet("attach", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Func("mount-path", "", func(path string) error {
			if err := volumes.ValidateMountPath(path); err != nil {
				return err
			}
			r.body.MountPath = path
			return nil
		})
		fs.BoolVar(&r.body.ReadOnly, "read-only", false, "")
		if fs.Parse(args[3:]) != nil || fs.NArg() != 0 {
			return r, errors.New("invalid attach flags; expected --mount-path PATH or --read-only")
		}
		r.method, r.status = http.MethodPost, http.StatusCreated
	case "detach":
		if len(args) != 3 {
			return r, errors.New("usage: detach SANDBOX_ID VOLUME_ID")
		}
		r.method, r.status = http.MethodPost, http.StatusOK
	case "list":
		if len(args) != 2 {
			return r, errors.New("usage: list SANDBOX_ID")
		}
		r.method, r.status = http.MethodGet, http.StatusOK
	default:
		return r, errors.New("expected attach, detach or list; run 'cellglen sandbox volume --help'")
	}
	if err := volumes.ValidateSandboxID(args[1]); err != nil {
		return r, errors.New("invalid sandbox ID")
	}
	r.path = "/v2/sandboxes/" + args[1] + "/volumes"
	if r.method == http.MethodPost {
		if err := volumes.ValidateVolumeID(args[2]); err != nil {
			return r, errors.New("invalid volume ID")
		}
		r.path += "/" + args[0]
		r.body.VolumeID = args[2]
	}
	return r, nil
}
