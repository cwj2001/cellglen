// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	defaultBrokerCADir        = "/run/cellglen-broker"
	defaultSystemCABundlePath = "/etc/ssl/certs/ca-certificates.crt"
	maxBrokerCAPEMBytes       = 64 << 10 // 64 KiB
	maxBrokerCABodyBytes      = 128 << 10
	maxSystemCABundleBytes    = 16 << 20 // 16 MiB
)

var brokerCAEnvKeys = []string{
	"SSL_CERT_FILE",
	"REQUESTS_CA_BUNDLE",
	"CURL_CA_BUNDLE",
	"NODE_EXTRA_CA_CERTS",
	"GIT_SSL_CAINFO",
}

func isBrokerCAEnvKey(k string) bool {
	for _, key := range brokerCAEnvKeys {
		if k == key {
			return true
		}
	}
	return false
}

// validateBrokerCAPEM strictly validates a single PEM-encoded public X.509
// CERTIFICATE block (max 64 KiB) and returns canonical re-encoded PEM bytes.
// Private keys, multiple blocks, and trailing data are rejected.
func validateBrokerCAPEM(raw string) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxBrokerCAPEMBytes {
		return nil, errors.New("broker CA PEM size invalid")
	}
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("broker CA must be a single PEM CERTIFICATE block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid broker CA X.509 certificate")
	}
	if !cert.IsCA {
		return nil, errors.New("broker CA certificate must have IsCA=true")
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	}), nil
}

func validateBrokerEnvVars(envs map[string]string) error {
	if len(envs) > 64 {
		return errors.New("too many broker envVars")
	}
	for k, v := range envs {
		if k == "" || len(k) > 128 || strings.ContainsAny(k, "=\x00\r\n") || len(v) > 1024 || strings.ContainsAny(v, "\x00\r\n") {
			return errors.New("invalid broker envVar")
		}
	}
	return nil
}

func atomicWriteFile(target string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".cellglen-ca-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readRegularBounded(path string, limit int64) ([]byte, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, false, errors.New("not a regular file")
	}
	if st.Size > limit {
		return nil, false, errors.New("file exceeds bound")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, false, errors.New("file exceeds bound")
	}
	return data, true, nil
}

func isBestEffortSystemStoreErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, os.ErrPermission) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES) ||
		errors.Is(err, unix.EROFS)
}

func (s *Server) ensureBrokerCADir() error {
	if err := os.MkdirAll(s.brokerCADir, 0o755); err != nil {
		return err
	}
	info, err := os.Lstat(s.brokerCADir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("broker CA directory must be a real directory")
	}
	return nil
}

func (s *Server) brokerCAEnvMap() map[string]string {
	caPath := filepath.Join(s.brokerCADir, "ca.pem")
	bundlePath := filepath.Join(s.brokerCADir, "ca-bundle.pem")
	return map[string]string{
		"SSL_CERT_FILE":       bundlePath,
		"REQUESTS_CA_BUNDLE":  bundlePath,
		"CURL_CA_BUNDLE":      bundlePath,
		"NODE_EXTRA_CA_CERTS": caPath,
		"GIT_SSL_CAINFO":      bundlePath,
	}
}

func (s *Server) installBrokerCA(caPEM []byte, extraEnvs map[string]string) error {
	if err := s.ensureBrokerCADir(); err != nil {
		return err
	}
	systemBackupPath := filepath.Join(s.brokerCADir, "system-ca.pem")
	caPath := filepath.Join(s.brokerCADir, "ca.pem")
	bundlePath := filepath.Join(s.brokerCADir, "ca-bundle.pem")

	// Preserve the pristine system CA bundle once before any mutation so
	// subsequent CA rotations or removals never duplicate certs and can restore
	// the exact original system bundle.
	systemCA, backupExists, err := readRegularBounded(systemBackupPath, maxSystemCABundleBytes)
	if err != nil {
		return err
	}
	if !backupExists && s.systemCABundlePath != "" {
		orig, origExists, readErr := readRegularBounded(s.systemCABundlePath, maxSystemCABundleBytes)
		if readErr == nil && origExists {
			if writeErr := atomicWriteFile(systemBackupPath, orig, 0o444); writeErr != nil {
				return writeErr
			}
			systemCA = orig
		}
	}

	if err := atomicWriteFile(caPath, caPEM, 0o444); err != nil {
		return err
	}

	var combined bytes.Buffer
	combined.Grow(len(systemCA) + len(caPEM) + 2)
	if len(systemCA) > 0 {
		combined.Write(systemCA)
		if !bytes.HasSuffix(systemCA, []byte("\n")) {
			combined.WriteByte('\n')
		}
	}
	combined.Write(caPEM)
	combinedBytes := combined.Bytes()

	if err := atomicWriteFile(bundlePath, combinedBytes, 0o444); err != nil {
		return err
	}

	// Best-effort atomic update of /etc/ssl/certs/ca-certificates.crt when
	// present and writable so binaries that ignore CA env vars also trust the
	// sandbox's ephemeral CA.
	if s.systemCABundlePath != "" {
		if st, statErr := os.Lstat(s.systemCABundlePath); statErr == nil && st.Mode().IsRegular() {
			if updateErr := atomicWriteFile(s.systemCABundlePath, combinedBytes, 0o644); updateErr != nil && !isBestEffortSystemStoreErr(updateErr) {
				return updateErr
			}
		}
	}

	s.defaultsMu.Lock()
	for oldKey := range s.brokerEnvKeys {
		delete(s.defEnvs, oldKey)
	}
	s.brokerEnvKeys = make(map[string]struct{}, len(extraEnvs))
	for k, v := range extraEnvs {
		if _, protected := s.protectedEnvs[k]; protected || isBrokerCAEnvKey(k) {
			continue
		}
		s.defEnvs[k] = v
		s.brokerEnvKeys[k] = struct{}{}
	}
	for k, v := range s.brokerCAEnvMap() {
		s.defEnvs[k] = v
	}
	for k, v := range s.protectedEnvs {
		s.defEnvs[k] = v
	}
	s.defaultsMu.Unlock()
	return nil
}

func (s *Server) removeBrokerCA() error {
	caPath := filepath.Join(s.brokerCADir, "ca.pem")
	bundlePath := filepath.Join(s.brokerCADir, "ca-bundle.pem")
	systemBackupPath := filepath.Join(s.brokerCADir, "system-ca.pem")

	if err := os.Remove(caPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(bundlePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Restore pristine system CA bundle when a backup was previously saved.
	if s.systemCABundlePath != "" {
		if pristine, ok, err := readRegularBounded(systemBackupPath, maxSystemCABundleBytes); err == nil && ok {
			if st, statErr := os.Lstat(s.systemCABundlePath); statErr == nil && st.Mode().IsRegular() {
				if restoreErr := atomicWriteFile(s.systemCABundlePath, pristine, 0o644); restoreErr != nil && !isBestEffortSystemStoreErr(restoreErr) {
					return restoreErr
				}
			}
		}
	}

	s.defaultsMu.Lock()
	for _, k := range brokerCAEnvKeys {
		delete(s.defEnvs, k)
	}
	for oldKey := range s.brokerEnvKeys {
		delete(s.defEnvs, oldKey)
	}
	s.brokerEnvKeys = nil
	for k, v := range s.protectedEnvs {
		s.defEnvs[k] = v
	}
	s.defaultsMu.Unlock()
	return nil
}

type brokerCARequest struct {
	CAPem   string            `json:"caPem"`
	EnvVars map[string]string `json:"envVars,omitempty"`
}

func (s *Server) handleBrokerCA(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")

	token := r.Header.Get(accessTokenHeader)
	basicUser, basicPass, hasBasic := r.BasicAuth()
	if !s.initialized.Load() || token == "" || !s.tokens.IsSet() || !s.tokens.Equals(token) || !hasBasic || basicUser != "root" || basicPass != "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized broker CA operation")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBrokerCABodyBytes))
	defer wipeBytes(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "broker CA request too large")
		} else {
			writeJSONError(w, http.StatusBadRequest, "invalid broker CA request")
		}
		return
	}

	var req brokerCARequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed broker CA JSON")
		return
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "malformed broker CA JSON")
		return
	}

	if err := s.initLock.Acquire(r.Context()); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "broker CA lock unavailable")
		return
	}
	defer s.initLock.Release()

	if !s.initialized.Load() || !s.tokens.IsSet() || !s.tokens.Equals(token) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized broker CA operation")
		return
	}
	if r.Context().Err() != nil {
		return // An abandoned host update must not alter guest trust.
	}

	if req.CAPem == "" {
		if len(req.EnvVars) > 0 {
			writeJSONError(w, http.StatusBadRequest, "envVars require non-empty caPem")
			return
		}
		if err := s.removeBrokerCA(); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed removing broker CA")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	pemBytes, err := validateBrokerCAPEM(req.CAPem)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid broker CA certificate PEM")
		return
	}
	if err := validateBrokerEnvVars(req.EnvVars); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid broker envVars")
		return
	}

	if err := s.installBrokerCA(pemBytes, req.EnvVars); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed installing broker CA")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
