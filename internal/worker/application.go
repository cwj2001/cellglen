package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
)

var applicationUser = regexp.MustCompile(`^[A-Za-z0-9_.-]+(:[A-Za-z0-9_.-]+)?$`)

const applicationTag = "platform-application"

func validRuntimeArgv(argv []string) bool {
	if len(argv) == 0 || argv[0] == "" {
		return false
	}
	for _, value := range argv {
		if strings.ContainsRune(value, 0) {
			return false
		}
	}
	return true
}

func validRuntimePlan(plan *imagespec.RuntimePlan) bool {
	if plan == nil {
		return false
	}
	if plan.Mode == imagespec.AgentMode {
		return len(plan.Command) == 0 && plan.User == "" && plan.WorkingDir == "" && plan.Readiness == nil
	}
	if plan.Mode != imagespec.ApplicationMode || !validRuntimeArgv(plan.Command) || !strings.HasPrefix(plan.WorkingDir, "/") || strings.ContainsRune(plan.WorkingDir, 0) || !applicationUser.MatchString(plan.User) || plan.Readiness == nil {
		return false
	}
	p := plan.Readiness
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > 120 {
		return false
	}
	switch p.Kind {
	case "http":
		return p.Port > 0 && p.Port <= 65535 && strings.HasPrefix(p.Path, "/") && !strings.ContainsAny(p.Path, "\x00\r\n") && len(p.Command) == 0
	case "command":
		return validRuntimeArgv(p.Command) && p.Port == 0 && p.Path == ""
	}
	return false
}

// This is used only after the actual storage marker has succeeded. Start uses
// envd's persistent process registry, so disconnecting its stream does not kill
// the workload, and freeze/snapshot captures it with ordinary SDK processes.
func (w *Worker) startApplicationManifest(ctx context.Context, i core.Instance, manifest imagespec.Manifest) error {
	plan := manifest.Launch
	if plan == nil || plan.Mode != imagespec.ApplicationMode {
		return nil
	}
	return w.applicationProcessPlan(ctx, i, plan, plan.Command, applicationTag, false)
}

func (w *Worker) applicationProcessPlan(ctx context.Context, i core.Instance, plan *imagespec.RuntimePlan, argv []string, tag string, wait bool) error {
	baseURL, err := w.envdURL(i)
	if err != nil {
		return err
	}
	args := append([]string{plan.User, plan.WorkingDir}, argv...)
	body, err := json.Marshal(map[string]any{"process": map[string]any{"cmd": "/usr/local/bin/platform-application", "args": args, "envs": i.EnvVars, "cwd": "/", "clearEnv": true}, "tag": tag, "stdin": false})
	if err != nil {
		return errors.New("cannot encode application process")
	}
	var envelope [5]byte
	binary.BigEndian.PutUint32(envelope[1:], uint32(len(body)))
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/process.Process/Start", io.MultiReader(bytes.NewReader(envelope[:]), bytes.NewReader(body)))
	if err != nil {
		return err
	}
	request.ContentLength = int64(len(envelope) + len(body))
	request.Header.Set("Content-Type", "application/connect+json")
	request.Header.Set("Connect-Protocol-Version", "1")
	if tag == applicationTag || plan.Readiness.Kind == "command" {
		request.Header.Set("X-Cellglen-Application-Env", "broker-v1")
	}
	request.Header.Set("X-Access-Token", i.AccessToken)
	request.SetBasicAuth("root", "")
	if wait {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) <= 0 {
			return errors.New("application probe deadline expired")
		}
		request.Header.Set("Connect-Timeout-Ms", strconv.FormatInt(max(1, time.Until(deadline).Milliseconds()), 10))
	}
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("application process transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/connect+json" {
		return errors.New("application process refused")
	}
	remaining := 64 << 10
	started := false
	var data []byte
	for {
		var header [5]byte
		if _, err := io.ReadFull(response.Body, header[:]); err != nil {
			return errors.New("application process stream interrupted")
		}
		size := int(binary.BigEndian.Uint32(header[1:]))
		if size > remaining || header[0] != 0 {
			return errors.New("application process stream exceeded bound or ended without result")
		}
		remaining -= size
		if cap(data) < size {
			data = make([]byte, size)
		} else {
			data = data[:size]
		}
		if _, err := io.ReadFull(response.Body, data); err != nil {
			return errors.New("application process frame interrupted")
		}
		var result struct {
			Event struct {
				Start *struct {
					PID uint32 `json:"pid"`
				} `json:"start"`
				End *struct {
					ExitCode int    `json:"exitCode"`
					Exited   bool   `json:"exited"`
					Error    string `json:"error"`
				} `json:"end"`
			} `json:"event"`
		}
		if json.Unmarshal(data, &result) != nil {
			return errors.New("invalid application process response")
		}
		if result.Event.Start != nil {
			if started || result.Event.Start.PID == 0 {
				return errors.New("invalid application process identity")
			}
			started = true
			if !wait {
				return nil
			}
		}
		if result.Event.End != nil {
			if !started || !result.Event.End.Exited || result.Event.End.ExitCode != 0 || result.Event.End.Error != "" {
				return errors.New("application probe did not exit successfully")
			}
			return nil
		}
	}
}

// ProveApplication establishes completion from an existing managed process and
// independent bounded readiness. Recovery and restore must never start missing
// application processes or substitute envd /health for this proof.
func (w *Worker) ProveApplication(ctx context.Context, i core.Instance) error {
	return w.proveApplicationManifest(ctx, i, w.templateManifest)
}

func (w *Worker) proveApplicationManifest(ctx context.Context, i core.Instance, manifest imagespec.Manifest) error {
	plan := manifest.Launch
	if plan == nil || plan.Mode != imagespec.ApplicationMode {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(plan.Readiness.TimeoutSeconds)*time.Second)
	defer cancel()
	if err := w.requireApplicationProcess(ctx, i); err != nil {
		return err
	}
	argv := plan.Readiness.Command
	if plan.Readiness.Kind == "http" {
		// http.client does not follow redirects; only a guest-loopback 2xx is ready.
		argv = []string{"/usr/bin/python3", "-c", "import http.client,sys; c=http.client.HTTPConnection('127.0.0.1',int(sys.argv[1]),timeout=2); c.request('GET',sys.argv[2]); r=c.getresponse(); sys.exit(0 if 200 <= r.status < 300 else 1)", strconv.Itoa(plan.Readiness.Port), plan.Readiness.Path}
	}
	for {
		attempt := ctx
		stop := func() {}
		if plan.Readiness.Kind == "http" {
			attempt, stop = context.WithTimeout(ctx, 3*time.Second)
		}
		err := w.applicationProcessPlan(attempt, i, plan, argv, "platform-readiness", true)
		stop()
		if err == nil {
			return w.requireApplicationProcess(ctx, i)
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.New("application readiness deadline expired")
		case <-timer.C:
		}
	}
}

func (w *Worker) requireApplicationProcess(ctx context.Context, i core.Instance) error {
	baseURL, err := w.envdURL(i)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/process.Process/List", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Connect-Protocol-Version", "1")
	request.Header.Set("X-Access-Token", i.AccessToken)
	request.SetBasicAuth("root", "")
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("application inventory unavailable")
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(b) > 65536 || response.StatusCode != http.StatusOK {
		return errors.New("application inventory refused")
	}
	var result struct {
		Processes []struct {
			PID uint32 `json:"pid"`
			Tag string `json:"tag"`
		} `json:"processes"`
	}
	if json.Unmarshal(b, &result) != nil {
		return errors.New("invalid application inventory")
	}
	count := 0
	for _, process := range result.Processes {
		if process.Tag == applicationTag && process.PID != 0 {
			count++
		}
	}
	if count != 1 {
		return errors.New("application process is absent or ambiguous")
	}
	return nil
}
