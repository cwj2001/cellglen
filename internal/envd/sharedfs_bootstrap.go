// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// BootstrapSharedFSRequest contains only grants. Neither host paths nor the
// transport endpoint can be overridden by a bootstrap request.
type BootstrapSharedFSRequest struct {
	Mounts []firecracker.SharedDirMountSpec `json:"mounts"`
}

type sharedMountGroup struct {
	mounts []io.Closer
	stop   func() bool
}

func (g *sharedMountGroup) close() error {
	if g.stop != nil {
		g.stop()
	}
	var err error
	for i := len(g.mounts) - 1; i >= 0; i-- {
		err = errors.Join(err, g.mounts[i].Close())
	}
	return err
}

// Per-Server lifetime, serialized with identity rotation by initLock. A
// shutdown hook removes the entry even on callers that only use Server.Close.
var sharedMounts sync.Map // *Server -> *sharedMountGroup

// HandleBootstrapSharedFS handles POST /bootstrap/sharedfs-v1 after /init.
func (s *Server) HandleBootstrapSharedFS(w http.ResponseWriter, r *http.Request) {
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
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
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
	if !decodeStrictJSON(body, &req) || len(req.Mounts) == 0 || firecracker.ValidateSharedDirMounts(req.Mounts) != nil {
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
	if _, mounted := sharedMounts.Load(s); mounted || s.cfg.IsNotFC {
		fail(http.StatusConflict)
		return
	}
	group := &sharedMountGroup{}
	for _, spec := range req.Mounts {
		mount, err := mountSharedFS(ctx, spec)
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
	group.stop = context.AfterFunc(s.shutdownCtx, func() { s.ShutdownSharedFS() })
	sharedMounts.Store(s, group)
	w.WriteHeader(http.StatusNoContent)
}

// ShutdownSharedFS detaches all mounts and waits for their FUSE readers.
func (s *Server) ShutdownSharedFS() error {
	if err := s.initLock.Acquire(context.Background()); err != nil {
		return err
	}
	defer s.initLock.Release()
	if v, ok := sharedMounts.LoadAndDelete(s); ok {
		return v.(*sharedMountGroup).close()
	}
	return nil
}
