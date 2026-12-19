// Package codeinterp runs persistent, isolated language contexts inside sandboxes.
package codeinterp

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultTimeoutMs      = 30_000
	MinTimeoutMs          = 50
	MaxTimeoutMs          = 300_000
	MaxCodeBytes          = 2 << 20
	MaxContextsPerSandbox = 16
	DefaultMaxOutputBytes = 1 << 20
)

var (
	ErrContextNotFound     = errors.New("code context not found")
	ErrUnsupportedLanguage = errors.New("unsupported language")
	ErrInvalidRequest      = errors.New("invalid code interpreter request")
	ErrTooManyContexts     = errors.New("too many code contexts")
	ErrKernelUnavailable   = errors.New("execution kernel unavailable")
)

type CreateContextRequest struct {
	Language string `json:"language,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
}

type ContextInfo struct {
	ID        string    `json:"id"`
	Language  string    `json:"language"`
	Cwd       string    `json:"cwd"`
	CreatedAt time.Time `json:"createdAt"`
}

type ExecuteRequest struct {
	Code      string            `json:"code"`
	ContextID string            `json:"contextID,omitempty"`
	Language  string            `json:"language,omitempty"`
	TimeoutMs int               `json:"timeoutMs,omitempty"`
	EnvVars   map[string]string `json:"envVars,omitempty"`
}

type Logs struct {
	Stdout []string `json:"stdout"`
	Stderr []string `json:"stderr"`
}

type ExecutionError struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Traceback string `json:"traceback"`
}

type Result struct {
	Text         string         `json:"text,omitempty"`
	HTML         string         `json:"html,omitempty"`
	Markdown     string         `json:"markdown,omitempty"`
	SVG          string         `json:"svg,omitempty"`
	PNG          string         `json:"png,omitempty"`
	JPEG         string         `json:"jpeg,omitempty"`
	JSON         any            `json:"json,omitempty"`
	Data         map[string]any `json:"data"`
	IsMainResult bool           `json:"isMainResult"`
}

type ExecuteResponse struct {
	ContextID      string          `json:"contextID"`
	ExecutionCount int             `json:"executionCount"`
	Results        []Result        `json:"results"`
	Logs           Logs            `json:"logs"`
	Error          *ExecutionError `json:"error"`
	Truncated      bool            `json:"truncated"`
}

var envKey = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)

func normalizeLanguage(language string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(language)) {
	case "", "python":
		return "python", nil
	default:
		return "", ErrUnsupportedLanguage
	}
}

func (r *CreateContextRequest) validate() error {
	if len(r.Cwd) > 1024 || strings.ContainsAny(r.Cwd, "\x00\r\n") {
		return fmt.Errorf("%w: invalid cwd", ErrInvalidRequest)
	}
	var err error
	r.Language, err = normalizeLanguage(r.Language)
	return err
}

func (r *ExecuteRequest) validate() error {
	if r.TimeoutMs == 0 {
		r.TimeoutMs = DefaultTimeoutMs
	}
	if r.TimeoutMs < MinTimeoutMs || r.TimeoutMs > MaxTimeoutMs {
		return fmt.Errorf("%w: timeoutMs must be between %d and %d", ErrInvalidRequest, MinTimeoutMs, MaxTimeoutMs)
	}
	if len(r.Code) == 0 || len(r.Code) > MaxCodeBytes {
		return fmt.Errorf("%w: code must be 1 to %d bytes", ErrInvalidRequest, MaxCodeBytes)
	}
	if len(r.EnvVars) > 64 {
		return fmt.Errorf("%w: too many envVars", ErrInvalidRequest)
	}
	for key, value := range r.EnvVars {
		if !envKey.MatchString(key) || len(value) > 4096 || strings.IndexByte(value, 0) >= 0 {
			return fmt.Errorf("%w: invalid envVars", ErrInvalidRequest)
		}
	}
	var err error
	r.Language, err = normalizeLanguage(r.Language)
	return err
}
