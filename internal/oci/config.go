// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"encoding/json"
	"errors"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// RuntimeSpecFile is the sole reserved rootfs entry. Never serialize the raw
// config (which can include build history) or registry credentials into a VM.
const RuntimeSpecFile = ".cellglen-image.json"

type ImageRuntimeSpec struct {
	Env          map[string]string   `json:"env,omitempty"`
	WorkingDir   string              `json:"workingDir,omitempty"`
	User         string              `json:"user,omitempty"`
	Entrypoint   []string            `json:"entrypoint,omitempty"`
	Cmd          []string            `json:"cmd,omitempty"`
	ExposedPorts map[string]struct{} `json:"exposedPorts,omitempty"`
}

// IsProtectedEnv applies even if the platform has not set the variable yet.
// Clients disagree about case, notably for http_proxy and NO_PROXY.
func IsProtectedEnv(key string) bool {
	switch strings.ToUpper(key) {
	case "E2B_SANDBOX", "BASH_ENV", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
		"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "PIP_CERT",
		"GIT_SSL_NO_VERIFY", "NODE_TLS_REJECT_UNAUTHORIZED", "HTTP_PROXY", "HTTPS_PROXY",
		"ALL_PROXY", "NO_PROXY", "FTP_PROXY":
		return true
	}
	return false
}

var errConfig = errors.New("invalid OCI image config")

func (s *ImageRuntimeSpec) validate() error {
	if s.WorkingDir != "" && (!path.IsAbs(s.WorkingDir) || strings.ContainsRune(s.WorkingDir, 0)) {
		return errConfig
	}
	if strings.ContainsAny(s.User, "\x00\r\n") || strings.Count(s.User, ":") > 1 || strings.HasPrefix(s.User, ":") || strings.HasSuffix(s.User, ":") {
		return errConfig
	}
	for k, v := range s.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return errConfig
		}
		if IsProtectedEnv(k) {
			delete(s.Env, k)
		}
	}
	for _, args := range [][]string{s.Entrypoint, s.Cmd} {
		for _, arg := range args {
			if strings.ContainsRune(arg, 0) {
				return errConfig
			}
		}
	}
	return nil
}

// ParseImageConfig checks the image itself, including single-platform pulls
// with no platform descriptor and indexes with incorrect platform labels.
func ParseImageConfig(data []byte) (ImageRuntimeSpec, error) {
	var image struct {
		platform
		Config struct {
			Env          []string
			WorkingDir   string
			User         string
			Entrypoint   []string
			Cmd          []string
			ExposedPorts map[string]struct{}
		} `json:"config"`
	}
	if len(data) > maxMetadataBytes || json.Unmarshal(data, &image) != nil {
		return ImageRuntimeSpec{}, errConfig
	}
	if !image.supported() {
		return ImageRuntimeSpec{}, errors.New("image must target linux/amd64")
	}
	c := image.Config
	spec := ImageRuntimeSpec{
		Env: make(map[string]string, len(c.Env)), WorkingDir: c.WorkingDir, User: c.User,
		Entrypoint: c.Entrypoint, Cmd: c.Cmd, ExposedPorts: c.ExposedPorts,
	}
	for _, entry := range c.Env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			return ImageRuntimeSpec{}, errConfig
		}
		spec.Env[key] = value
	}
	if err := spec.validate(); err != nil {
		return ImageRuntimeSpec{}, err
	}
	return spec, nil
}

func writeRuntimeSpec(root *os.Root, spec ImageRuntimeSpec) error {
	data, err := json.Marshal(spec)
	if err != nil || len(data) > maxMetadataBytes {
		return errConfig
	}
	f, err := root.OpenFile(RuntimeSpecFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReadRuntimeSpec loads the guest handoff without following an image-provided
// symlink, blocking on a FIFO, or trusting a pre-filtered environment.
func ReadRuntimeSpec(root *os.Root) (ImageRuntimeSpec, error) {
	// os.Root.OpenFile resolves in-root links itself. Open the single leaf
	// relative to a pinned descriptor so O_NOFOLLOW applies at the kernel.
	dir, err := root.Open(".")
	if err != nil {
		return ImageRuntimeSpec{}, err
	}
	fd, err := unix.Openat(int(dir.Fd()), RuntimeSpecFile, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	dir.Close()
	if err != nil {
		return ImageRuntimeSpec{}, err
	}
	f := os.NewFile(uintptr(fd), RuntimeSpecFile)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ImageRuntimeSpec{}, errConfig
	}
	data, err := readBounded(f, maxMetadataBytes)
	var spec ImageRuntimeSpec
	if err != nil || json.Unmarshal(data, &spec) != nil || spec.validate() != nil {
		return ImageRuntimeSpec{}, errConfig
	}
	return spec, nil
}
