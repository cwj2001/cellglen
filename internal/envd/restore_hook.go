// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"time"
)

// The worker validates the template policy before freezing. This one-shot
// request is part of the VM's captured RAM, not a script on a shared disk.
type restoreHook struct {
	Argv      []string `json:"argv"`
	TimeoutMs int64    `json:"timeoutMs"`
	synced    atomic.Bool
}

func (s *Server) stageRestoreHook(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !s.tokens.IsSet() || !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	var hook restoreHook
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || !decodeStrictJSON(body, &hook) || len(hook.Argv) == 0 || len(hook.Argv) > 32 ||
		!filepath.IsAbs(hook.Argv[0]) || filepath.Clean(hook.Argv[0]) != hook.Argv[0] || hook.TimeoutMs <= 0 || hook.TimeoutMs > 60_000 {
		writeJSONError(w, http.StatusBadRequest, "invalid afterRestore hook")
		return
	}
	s.cgroups.mu.Lock()
	staged := len(s.cgroups.frozenDirs) != 0 && s.restoreHook.CompareAndSwap(nil, &hook)
	s.cgroups.mu.Unlock()
	if !staged {
		writeJSONError(w, http.StatusConflict, "no pending snapshot freeze")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) runRestoreHook(ctx context.Context, hook *restoreHook) error {
	u, err := s.users.lookupUser(s.defaultUser())
	if err != nil {
		return err
	}
	cfg := &ProcessConfig{Cmd: hook.Argv[0], Args: hook.Argv[1:]}
	result, err := s.ExecuteWithLimits(ctx, u, cfg, OutputLimits{
		Timeout: time.Duration(hook.TimeoutMs) * time.Millisecond, MaxStdoutBytes: 2048, MaxStderrBytes: 2048,
	})
	if err != nil {
		return err
	}
	if result.ExitCode != 0 || result.TimedOut {
		return errors.New("guest hook did not complete successfully")
	}
	return nil
}
