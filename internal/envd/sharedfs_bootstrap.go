// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// BootstrapSharedFSRequest contains only grants. Neither host paths nor the
// transport endpoint can be overridden by a bootstrap request.
type BootstrapSharedFSRequest struct {
	Mounts    []firecracker.SharedDirMountSpec `json:"mounts"`
	Reconnect bool                             `json:"reconnect,omitempty"`
}

type sharedMount interface {
	io.Closer
	reconnect(context.Context) error
}

type sharedMountGroup struct {
	specs  []firecracker.SharedDirMountSpec
	mounts []sharedMount
}

func (g *sharedMountGroup) close() error {
	var err error
	for i := len(g.mounts) - 1; i >= 0; i-- {
		err = errors.Join(err, g.mounts[i].Close())
	}
	return err
}

// HandleBootstrapSharedFS handles POST /bootstrap/sharedfs-v1 after /init.
func (s *Server) HandleBootstrapSharedFS(w http.ResponseWriter, r *http.Request) {
	s.handleBootstrapSharedFS(w, r, mountSharedFS)
}

func (s *Server) handleBootstrapSharedFS(w http.ResponseWriter, r *http.Request, attach func(context.Context, firecracker.SharedDirMountSpec) (sharedMount, error)) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")
	fail := func(status int) { writeJSONError(w, status, "sharedfs bootstrap refused") }
	if r.Method != http.MethodPost {
		fail(http.StatusMethodNotAllowed)
		return
	}
	user, _, basic := r.BasicAuth()
	token := r.Header.Get(accessTokenHeader)
	authorized := func() bool { return basic && user == "root" && s.initialized.Load() && s.tokens.Equals(token) }
	if !authorized() {
		fail(http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512<<10))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(http.StatusRequestEntityTooLarge)
		} else {
			fail(http.StatusBadRequest)
		}
		return
	}
	var req BootstrapSharedFSRequest
	if !decodeStrictJSON(body, &req) || len(req.Mounts) == 0 || firecracker.ValidateGuestSharedDirMounts(req.Mounts) != nil {
		fail(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.shutdownCtx, cancel)
	defer stop()
	if s.initLock.Acquire(ctx) != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	defer s.initLock.Release()
	if !authorized() {
		fail(http.StatusUnauthorized)
		return
	}
	s.sharedFSMu.Lock()
	defer s.sharedFSMu.Unlock()
	if ctx.Err() != nil || s.shutdownCtx.Err() != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	// Firecracker templates may set IsNotFC to disable MMDS. Their
	// configured VSOCK listener, not MMDS mode, advertises this transport.
	if s.cfg.VsockPort == 0 {
		fail(http.StatusConflict)
		return
	}
	if group := s.sharedMounts; group != nil {
		// A repeated bootstrap (including a lost ACK) refreshes the streams
		// in place. It must never add, remove or change a mounted grant.
		if !slices.Equal(group.specs, req.Mounts) {
			fail(http.StatusConflict)
			return
		}
		for _, mount := range group.mounts {
			if err := mount.reconnect(ctx); err != nil {
				fail(http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Reconnect {
		fail(http.StatusConflict)
		return
	}
	group := &sharedMountGroup{specs: req.Mounts}
	for _, spec := range req.Mounts {
		mount, err := attach(ctx, spec)
		if err != nil {
			group.close()
			fail(http.StatusServiceUnavailable)
			return
		}
		group.mounts = append(group.mounts, mount)
	}
	if ctx.Err() != nil || s.shutdownCtx.Err() != nil {
		group.close()
		fail(http.StatusServiceUnavailable)
		return
	}
	s.sharedMounts = group
	w.WriteHeader(http.StatusNoContent)
}

// ShutdownSharedFS detaches all mounts and waits for their FUSE readers.
func (s *Server) ShutdownSharedFS() error {
	s.sharedFSMu.Lock()
	defer s.sharedFSMu.Unlock()
	if group := s.sharedMounts; group != nil {
		s.sharedMounts = nil
		return group.close()
	}
	return nil
}
