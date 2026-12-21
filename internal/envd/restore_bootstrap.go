// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	restoreBootstrapHeader       = "X-Envd-Restore-Bootstrap"
	maxRestoreBootstrapBodyBytes = maxGuestNetworkBodyBytes + maxBrokerCABodyBytes + maxRuntimeSyncBodyBytes + maxRotationBodyBytes + 1024
)

type restoreBrokerCARequest struct {
	brokerCARequest
	Clear bool `json:"clear,omitempty"`
}

type restoreBootstrapRequest struct {
	GuestNetwork      *guestNetworkConfig     `json:"guestNetwork,omitempty"`
	RotateAccessToken *string                 `json:"rotateAccessToken,omitempty"`
	RuntimeSync       *runtimeSyncRequest     `json:"runtimeSync,omitempty"`
	RolloutExports    string                  `json:"rolloutExports,omitempty"`
	BrokerCA          *restoreBrokerCARequest `json:"brokerCA,omitempty"`
	Unfreeze          bool                    `json:"unfreeze,omitempty"`
}

// Accept only the lines produced by worker.rolloutExports, including the
// explicit removal of a captured branch when the new rollout has none.
func validRolloutExports(text string) bool {
	if text == "" {
		return true
	}
	for _, key := range []string{"CELLGLEN_ROLLOUT_SEED", "CELLGLEN_FIXED_CLOCK_UNIX", "CELLGLEN_ROLLOUT_BRANCH"} {
		line, rest, ok := strings.Cut(text, "\n")
		if !ok {
			return false
		}
		text = rest
		if key == "CELLGLEN_ROLLOUT_BRANCH" && line == "unset CELLGLEN_ROLLOUT_BRANCH" {
			continue
		}
		value, ok := strings.CutPrefix(line, "export "+key+"=")
		n, err := strconv.ParseUint(value, 10, 64)
		if !ok || err != nil || strconv.FormatUint(n, 10) != value {
			return false
		}
	}
	return text == ""
}

// Validate every component before the first observable change. In particular
// a replacement must be usable verbatim as a subsequent HTTP header value.
func (req *restoreBootstrapRequest) validate(previous string) (seed, ca []byte, ok bool) {
	if req.GuestNetwork != nil && validateGuestNetworkConfig(req.GuestNetwork) != nil || !validRolloutExports(req.RolloutExports) {
		return nil, nil, false
	}
	if next := req.RotateAccessToken; next != nil {
		if len(*next) < 32 || len(*next) > maxRotationBodyBytes || *next == previous {
			return nil, nil, false
		}
		for _, c := range *next {
			if c < '!' || c > '~' {
				return nil, nil, false
			}
		}
	}
	if b := req.BrokerCA; b != nil {
		if b.Clear {
			if b.CAPem != "" || len(b.EnvVars) != 0 {
				return nil, nil, false
			}
		} else {
			var err error
			ca, err = validateBrokerCAPEM(b.CAPem)
			if err != nil || validateBrokerEnvVars(b.EnvVars) != nil {
				return nil, nil, false
			}
		}
	}
	if runtime := req.RuntimeSync; runtime != nil {
		if runtime.TimestampUnixNano < 0 {
			return nil, nil, false
		}
		seed, ok = decodeEntropySeed(runtime.EntropySeedBase64)
		if !ok {
			return nil, nil, false
		}
	}
	return seed, ca, true
}

func (s *Server) handleRestoreBootstrap(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")
	previous := r.Header.Get(accessTokenHeader)
	user, pass, basic := r.BasicAuth()
	if !basic || user != "root" || pass != "" || !s.initialized.Load() || !s.tokens.Equals(previous) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized restore bootstrap")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRestoreBootstrapBodyBytes))
	defer wipeBytes(body)
	var req *restoreBootstrapRequest
	if err != nil || !decodeStrictJSON(body, &req) || req == nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "restore bootstrap request too large")
		} else {
			writeJSONError(w, http.StatusBadRequest, "invalid restore bootstrap JSON")
		}
		return
	}
	seed, ca, ok := req.validate(previous)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid restore bootstrap request")
		return
	}
	defer wipeBytes(seed)

	if err := s.initLock.Acquire(r.Context()); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "restore bootstrap lock unavailable")
		return
	}
	defer s.initLock.Release()
	// A slow body or a concurrent restore may have raced token rotation.
	if !s.tokens.Equals(previous) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized restore bootstrap")
		return
	}
	if req.GuestNetwork != nil {
		if err := s.applyGuestNetwork(r.Context(), req.GuestNetwork); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed applying guest network")
			return
		}
	}
	// Match the legacy sequence: after networking, even a failed sync must
	// leave the new token in force. Set swaps the secret under the store lock.
	if req.RotateAccessToken != nil {
		s.tokens.Set([]byte(*req.RotateAccessToken))
	}
	if req.RuntimeSync != nil {
		if err := s.applyRuntimeSync(req.RuntimeSync, seed); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.RolloutExports != "" {
		path := filepath.Join(s.networkRootDir, "/run/cellglen-rollout.sh")
		if err := atomicWriteFile(path, []byte(req.RolloutExports), 0o644); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed writing rollout exports")
			return
		}
	}
	if b := req.BrokerCA; b != nil {
		if b.Clear {
			err = s.removeBrokerCA()
		} else {
			err = s.installBrokerCA(ca, b.EnvVars)
		}
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed updating broker CA")
			return
		}
	}
	if r.Context().Err() != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "restore bootstrap canceled")
		return
	}
	if req.Unfreeze && !s.unfreezeGuest(w, r) {
		return
	}
	w.Header().Set(restoreBootstrapHeader, "applied-v1")
	w.Header().Set("X-Envd-Version", s.cfg.Version)
	w.WriteHeader(http.StatusNoContent)
}
