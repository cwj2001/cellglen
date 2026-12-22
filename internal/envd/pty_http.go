// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

type shellInfo struct {
	ShellID  string `json:"shell_id"`
	Attached bool   `json:"attached"`
}

func (s *PTYSessionStore) list() []shellInfo {
	s.mu.Lock()
	out := make([]shellInfo, 0, len(s.sessions))
	for id, session := range s.sessions {
		out = append(out, shellInfo{id, session.Attached()})
	}
	s.mu.Unlock()
	slices.SortFunc(out, func(a, b shellInfo) int { return strings.Compare(a.ShellID, b.ShellID) })
	return out
}

// POST /pty creates an independent shell; the other operations select one
// shell_id. Only an attachment belongs to the lifetime of a GET request.
func (s *Server) handlePTY(w http.ResponseWriter, r *http.Request, path string) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authorizeHTTP(r, "") {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	q := r.URL.Query()
	if path == "/pty" && !q.Has("shell_id") {
		switch r.Method {
		case http.MethodPost:
			s.createShell(w, r)
			return
		case http.MethodGet:
			writeJSON(w, http.StatusOK, s.shells.list())
			return
		}
	}
	id := q.Get("shell_id")
	if len(q["shell_id"]) != 1 || id == "" {
		writeJSONError(w, http.StatusBadRequest, "one shell_id is required")
		return
	}
	if path == "/pty/attach" && r.Method == http.MethodGet {
		replay := false
		if q.Has("replay") {
			var err error
			replay, err = strconv.ParseBool(q.Get("replay"))
			if err != nil || len(q["replay"]) != 1 {
				writeJSONError(w, http.StatusBadRequest, "invalid replay option")
				return
			}
		}
		s.streamShell(w, r, id, replay)
		return
	}
	session, ok := s.shells.Get(id)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "shell not found")
		return
	}
	var err error
	switch {
	case path == "/pty/input" && r.Method == http.MethodPost:
		data, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if readErr != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid PTY input")
			return
		}
		_, err = session.write(r.Context(), data, nil)
	case path == "/pty/resize" && r.Method == http.MethodPost:
		var size PTYSize
		data, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
		if readErr != nil || !decodeStrictJSON(data, &size) || size.Cols == 0 || size.Rows == 0 || size.Cols > 65535 || size.Rows > 65535 {
			writeJSONError(w, http.StatusBadRequest, "invalid PTY size")
			return
		}
		err = session.resize(r.Context(), size.Cols, size.Rows)
	case path == "/pty" && r.Method == http.MethodDelete:
		err = s.shells.Remove(id)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusConflict, "shell unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) createShell(w http.ResponseWriter, r *http.Request) {
	u, err := s.resolveHTTPUser(r, "")
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "unknown user")
		return
	}
	var req struct {
		PTYSize
		Process *ProcessConfig `json:"process"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || len(body) != 0 && !decodeStrictJSON(body, &req) || req.Cols > 65535 || req.Rows > 65535 {
		writeJSONError(w, http.StatusBadRequest, "invalid PTY request")
		return
	}
	if req.Process == nil {
		req.Process = &ProcessConfig{Cmd: u.Shell}
		if req.Process.Cmd == "" {
			req.Process.Cmd = "/bin/sh"
		}
	}
	id := rand.Text()
	ctx, cancel := context.WithCancel(s.shutdownCtx)
	_, _, err = s.procs.startProcess(startProcessOpts{
		user: u, defaultDirs: s.resolveBaseDir(u), defaultEnvs: s.copyDefaultEnvs(),
		req:     &StartRequest{Process: req.Process, PTY: &PTY{Size: &req.PTYSize}},
		procCtx: ctx, procCancel: cancel, shells: s.shells, shellID: id,
	})
	if err == ErrPTYSessionLimit {
		writeJSONError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	if err != nil {
		writeProcessError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, shellInfo{ShellID: id})
}

func (s *Server) streamShell(w http.ResponseWriter, r *http.Request, id string, replay bool) {
	attach := s.shells.Attach
	if replay {
		attach = s.shells.AttachFromScrollbackStart
	}
	a, err := attach(id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "shell not found")
		return
	}
	defer a.Detach()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-PTY-Dropped-Bytes", strconv.FormatUint(a.DroppedBytes(), 10))
	controller := http.NewResponseController(w)
	if controller.Flush() != nil {
		return
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := a.ReadContext(r.Context(), buf)
		if err != nil {
			return
		}
		if _, err := w.Write(buf[:n]); err != nil || controller.Flush() != nil {
			return
		}
	}
}
