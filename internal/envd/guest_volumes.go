// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"

	"github.com/cwj2001/cellglen/internal/guestvolume"
)

const maxGuestVolumeBodyBytes = 4096

var (
	errGuestVolumeBusy         = errors.New("guest volume is busy or conflicts with an existing mount")
	errGuestVolumeSafeRollback = errors.New("guest volume is safe to roll back")
)

type guestVolumeControl interface {
	mountVolume(context.Context, guestvolume.Request) error
	quiesceVolume(ctx context.Context, req guestvolume.Request, unmount bool) error
}

// The data-plane proxy never forwards these routes. Also reject connections
// originating inside the guest itself, even with a sandbox access token.
func guestVolumeHostPeer(r *http.Request) bool {
	if _, vsock := r.Context().Value(http.LocalAddrContextKey).(VsockAddr); vsock {
		cid, _, err := net.SplitHostPort(r.RemoteAddr)
		return err == nil && cid == "2" // VMADDR_CID_HOST
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	addr := peer.Addr().Unmap()
	if err != nil || addr.IsLoopback() || addr.IsUnspecified() {
		return false
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	ip := addr.AsSlice()
	for _, localAddr := range local {
		if network, ok := localAddr.(*net.IPNet); ok && network.IP.Equal(ip) {
			return false
		}
	}
	return true
}

func (s *Server) handleGuestVolume(w http.ResponseWriter, r *http.Request) {
	mount := r.URL.Path == guestvolume.MountPath
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	defer r.Body.Close()
	tokens := r.Header.Values(accessTokenHeader)
	// Unlike the public guest endpoints, internal disk operations never
	// accept an initialized guest running without an access token.
	if !s.initialized.Load() || len(tokens) != 1 || !s.tokens.Equals(tokens[0]) {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	if !guestVolumeHostPeer(r) {
		writeJSONError(w, http.StatusForbidden, "host connection required")
		return
	}
	ctx := r.Context()
	if err := s.initLock.Acquire(ctx); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "volume operation lock unavailable")
		return
	}
	defer s.initLock.Release()
	// A lost mount reply can cause a compensating unmount. Serialize both
	// operations and never let a queued request use a rotated-out token.
	if !s.initialized.Load() || !s.tokens.Equals(tokens[0]) {
		writeJSONError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	req, err := decodeGuestVolumeRequest(http.MaxBytesReader(w, r.Body, maxGuestVolumeBodyBytes))
	if err != nil || !validGuestVolumeRequest(req, mount) {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "volume request too large")
		} else {
			writeJSONError(w, http.StatusBadRequest, "invalid volume request")
		}
		return
	}
	if ctx.Err() != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "volume operation canceled")
		return
	}

	if mount {
		err = s.guestVolumes.mountVolume(ctx, req)
	} else {
		err = s.guestVolumes.quiesceVolume(ctx, req, r.URL.Path == guestvolume.UnmountPath)
	}
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case mount && errors.Is(err, errGuestVolumeSafeRollback):
		writeJSONError(w, http.StatusUnprocessableEntity, err.Error())
	case (!mount || req.RequireExisting) && errors.Is(err, errGuestVolumeBusy):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, errors.ErrUnsupported):
		writeJSONError(w, http.StatusNotImplemented, err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, err.Error())
	}
}

var errGuestVolumeJSON = errors.New("invalid volume request JSON")

func decodeGuestVolumeRequest(body io.Reader) (guestvolume.Request, error) {
	var req guestvolume.Request
	dec := json.NewDecoder(body)
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		if err != nil {
			return req, err
		}
		return req, errGuestVolumeJSON
	}
	const (
		deviceField = 1 << iota
		pathField
		sizeField
		readOnlyField
		resumeField
		requireExistingField
		required = deviceField | pathField | sizeField | readOnlyField
	)
	var seen int
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return req, err
		}
		value, err := dec.Token()
		if err != nil {
			return req, err
		}
		var field int
		var ok bool
		switch key {
		case "device":
			field = deviceField
			req.Device, ok = value.(string)
		case "mountPath":
			field = pathField
			req.MountPath, ok = value.(string)
		case "sizeBytes":
			field = sizeField
			if n, isNumber := value.(json.Number); isNumber {
				req.SizeBytes, err = n.Int64()
				ok = err == nil
			}
		case "readOnly":
			field = readOnlyField
			req.ReadOnly, ok = value.(bool)
		case "resumeExisting":
			field = resumeField
			req.ResumeExisting, ok = value.(bool)
		case "requireExisting":
			field = requireExistingField
			req.RequireExisting, ok = value.(bool)
		}
		if !ok || seen&field != 0 {
			return req, errGuestVolumeJSON
		}
		seen |= field
	}
	if _, err := dec.Token(); err != nil {
		return req, err
	}
	if tok, err := dec.Token(); err != io.EOF || tok != nil || seen&required != required {
		if err != nil && err != io.EOF {
			return req, err
		}
		return req, errGuestVolumeJSON
	}
	return req, nil
}

func validGuestVolumeRequest(req guestvolume.Request, mount bool) bool {
	const prefix = "/dev/vd"
	return len(req.Device) == len(prefix)+1 && req.Device[:len(prefix)] == prefix &&
		req.Device[len(prefix)] >= 'b' && req.Device[len(prefix)] <= 'z' &&
		req.SizeBytes >= 0 && req.SizeBytes%512 == 0 &&
		(mount || !req.ResumeExisting && !req.RequireExisting) &&
		!(req.ResumeExisting && req.RequireExisting) &&
		guestvolume.ValidateMountPath(req.MountPath) == nil
}
