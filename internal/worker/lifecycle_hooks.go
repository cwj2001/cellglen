package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
)

// LifecycleStage identifies when a guest hook runs.
type LifecycleStage string

const (
	// LifecycleStageBeforeSnapshot runs before capturing the guest.
	LifecycleStageBeforeSnapshot LifecycleStage = "before_snapshot"
	// LifecycleStageAfterRestore runs after restoring the guest.
	LifecycleStageAfterRestore LifecycleStage = "after_restore"

	// DefaultLifecycleHookTimeout applies when no timeout is set.
	DefaultLifecycleHookTimeout = 10 * time.Second
	// MaxLifecycleHookTimeout bounds the timeout for one hook.
	MaxLifecycleHookTimeout = 60 * time.Second
	// MaxLifecycleHookArgs includes the executable path.
	MaxLifecycleHookArgs = 32
	// MaxLifecycleHookArgBytes bounds each argument in bytes.
	MaxLifecycleHookArgBytes = 1024
	// MaxLifecycleHookArgvBytes bounds the sum of argument lengths per hook.
	MaxLifecycleHookArgvBytes = 8192
	// MaxLifecycleHookOutput bounds the combined stdout and stderr in bytes.
	MaxLifecycleHookOutput = 4096
)

// TemplateLifecycleHooks holds one direct argv per stage. Empty slices disable hooks.
type TemplateLifecycleHooks struct {
	BeforeSnapshot []string
	AfterRestore   []string
	Timeout        time.Duration
}

// EffectiveTimeout returns the configured timeout or its default.
func (h TemplateLifecycleHooks) EffectiveTimeout() time.Duration {
	if h.Timeout == 0 {
		return DefaultLifecycleHookTimeout
	}
	return h.Timeout
}

// Validate checks the timeout and both guest commands without accessing the host filesystem.
func (h TemplateLifecycleHooks) Validate() error {
	if h.Timeout < 0 || h.Timeout > MaxLifecycleHookTimeout {
		return fmt.Errorf("lifecycle hook timeout must be between zero and %s", MaxLifecycleHookTimeout)
	}
	if err := validateLifecycleHookArgv(h.BeforeSnapshot); err != nil {
		return fmt.Errorf("%s hook: %w", LifecycleStageBeforeSnapshot, err)
	}
	if err := validateLifecycleHookArgv(h.AfterRestore); err != nil {
		return fmt.Errorf("%s hook: %w", LifecycleStageAfterRestore, err)
	}
	return nil
}

func validateLifecycleHookArgv(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	if len(argv) > MaxLifecycleHookArgs {
		return errors.New("too many arguments")
	}
	total := 0
	for i, arg := range argv {
		total += len(arg)
		if len(arg) > MaxLifecycleHookArgBytes || total > MaxLifecycleHookArgvBytes {
			return fmt.Errorf("argument %d exceeds hook byte limits", i)
		}
		if strings.IndexByte(arg, 0) >= 0 || !utf8.ValidString(arg) {
			return fmt.Errorf("argument %d must be valid UTF-8 without NUL", i)
		}
	}
	path := argv[0]
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\r\n") {
		return errors.New("executable must be a clean absolute path without newlines")
	}
	switch filepath.Base(path) {
	case "env":
		return errors.New("env cannot dispatch a lifecycle hook")
	case "sh", "bash", "dash", "zsh", "ash", "busybox":
		for _, arg := range argv[1:] {
			// Shells also accept -c in short option groups such as -ec.
			if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, "c") {
				return errors.New("shell command evaluation is not allowed")
			}
		}
	}
	return nil
}

// The instance may provide snapshot-specific policy, but may not silently
// replace a template's commands. No parsing or guest call on the normal path.
func snapshotLifecycleHooks(i core.Instance, raw fctemplate.LifecycleHooksJSON) (fctemplate.LifecycleHooksJSON, TemplateLifecycleHooks, error) {
	if value, ok := i.Metadata["cellglen.lifecycleHooks"]; ok {
		if raw != "" || len(value) > 60<<10 || json.Unmarshal([]byte(value), &raw) != nil {
			return "", TemplateLifecycleHooks{}, errors.New("invalid or conflicting snapshot lifecycle hooks")
		}
	}
	hooks, err := parseLifecycleHooks(raw)
	return raw, hooks, err
}

func parseLifecycleHooks(raw fctemplate.LifecycleHooksJSON) (TemplateLifecycleHooks, error) {
	if raw == "" {
		return TemplateLifecycleHooks{}, nil
	}
	var wire struct {
		BeforeSnapshot []string `json:"beforeSnapshot"`
		AfterRestore   []string `json:"afterRestore"`
		TimeoutMs      int64    `json:"timeoutMs"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if len(raw) > 60<<10 || dec.Decode(&wire) != nil || wire.TimeoutMs < 0 || wire.TimeoutMs > MaxLifecycleHookTimeout.Milliseconds() {
		return TemplateLifecycleHooks{}, errors.New("invalid snapshot lifecycle hooks")
	}
	h := TemplateLifecycleHooks{BeforeSnapshot: wire.BeforeSnapshot, AfterRestore: wire.AfterRestore, Timeout: time.Duration(wire.TimeoutMs) * time.Millisecond}
	return h, h.Validate()
}

// Run via the authenticated guest, never the worker host or a shell string.
// Keep the wire response bounded independently of the guest's output limits.
func (w *Worker) beforeSnapshot(ctx context.Context, i core.Instance, hooks TemplateLifecycleHooks) error {
	exec := func(ctx context.Context, argv []string, stdout, stderr io.Writer) (int, error) {
		body := map[string]any{
			"process":        map[string]any{"cmd": argv[0], "args": argv[1:]},
			"timeoutMs":      hooks.EffectiveTimeout().Milliseconds(),
			"maxStdoutBytes": MaxLifecycleHookOutput, "maxStderrBytes": MaxLifecycleHookOutput,
		}
		resp, err := w.expectResponse(ctx, i, http.MethodPost, "/exec", i.AccessToken, body, http.StatusOK)
		if err != nil {
			return -1, err
		}
		var result struct {
			ExitCode       *int `json:"exitCode"`
			TimedOut       bool `json:"timedOut"`
			Stdout, Stderr []byte
		}
		if json.Unmarshal(resp.body, &result) != nil || result.ExitCode == nil {
			return -1, errors.New("invalid guest hook result")
		}
		_, _ = stdout.Write(result.Stdout)
		_, _ = stderr.Write(result.Stderr)
		if result.TimedOut {
			return -1, context.DeadlineExceeded
		}
		return *result.ExitCode, nil
	}
	_, err := RunLifecycleHook(ctx, exec, LifecycleStageBeforeSnapshot, hooks)
	return err
}

// LifecycleExecFunc executes argv directly, honoring cancellation and finishing all writes before return.
type LifecycleExecFunc func(ctx context.Context, argv []string, stdout, stderr io.Writer) (exitCode int, err error)

// HookResult records the selected command and the head of its combined output.
type HookResult struct {
	Stage           LifecycleStage
	Argv            []string
	Duration        time.Duration
	ExitCode        int
	TruncatedOutput string
	Truncated       bool
	Skipped         bool
}

// ErrLifecycleHookFailed indicates that the guest command exited with a non-zero status.
var ErrLifecycleHookFailed = errors.New("lifecycle hook failed")

// RunLifecycleHook runs one configured stage, retaining diagnostics on failure.
func RunLifecycleHook(ctx context.Context, execFn LifecycleExecFunc, stage LifecycleStage, hooks TemplateLifecycleHooks) (HookResult, error) {
	result := HookResult{Stage: stage}
	if err := hooks.Validate(); err != nil {
		return result, err
	}
	var argv []string
	switch stage {
	case LifecycleStageBeforeSnapshot:
		argv = hooks.BeforeSnapshot
	case LifecycleStageAfterRestore:
		argv = hooks.AfterRestore
	default:
		return result, errors.New("unknown lifecycle hook stage")
	}
	if execFn == nil {
		return result, errors.New("nil lifecycle hook executor")
	}
	if len(argv) == 0 {
		result.Skipped = true
		return result, nil
	}

	result.Argv = slices.Clone(argv)
	ctx, cancel := context.WithTimeout(ctx, hooks.EffectiveTimeout())
	defer cancel()
	err := ctx.Err()
	if err == nil {
		var output lifecycleHookOutput
		start := time.Now()
		result.ExitCode, err = execFn(ctx, slices.Clone(argv), &output, &output)
		result.Duration = time.Since(start)
		if cause := ctx.Err(); cause != nil && !errors.Is(err, cause) {
			err = errors.Join(cause, err)
		}
		result.TruncatedOutput, result.Truncated = output.snapshot()
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return result, fmt.Errorf("%s hook timeout: %w", stage, err)
	case err != nil:
		return result, fmt.Errorf("%s hook: %w", stage, err)
	case result.ExitCode != 0:
		return result, fmt.Errorf("%s: %w (exit code %d)", stage, ErrLifecycleHookFailed, result.ExitCode)
	}
	return result, nil
}

type lifecycleHookOutput struct {
	mu        sync.Mutex
	buf       [MaxLifecycleHookOutput]byte
	n         int
	truncated bool
}

// Write drains both streams even after the retained prefix is full.
func (o *lifecycleHookOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := copy(o.buf[o.n:], p)
	o.n += n
	if n < len(p) {
		o.truncated = true
	}
	return len(p), nil
}

func (o *lifecycleHookOutput) snapshot() (string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := strings.ToValidUTF8(string(o.buf[:o.n]), "")
	return s, o.truncated || len(s) < o.n
}
