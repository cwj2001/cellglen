// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

// Package guestinit prepares a Firecracker guest for the native envd server.
package guestinit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/oci"
)

// IsInit selects the multicall entry point. Boot independently verifies the
// actual PID: an argv[0] alias alone can never authorize guest setup.
func IsInit(pid int, argv0 string) bool {
	name := filepath.Base(argv0)
	return pid == 1 || name == "cellglen-init" || name == "init"
}

// Defaults merges verified image defaults for workloads, not for PID 1.
// In particular image PATH, loader and language runtime variables must not
// affect the privileged daemon itself. Entrypoint and Cmd are metadata, not
// commands to run before the worker initializes and authenticates the guest.
func Defaults(root *os.Root, inherited []string) (oci.ImageRuntimeSpec, error) {
	spec, err := oci.ReadRuntimeSpec(root)
	if errors.Is(err, os.ErrNotExist) {
		// A legacy init.sh image uses envd's classic user and home defaults.
		// A bare scratch guest has no such account and no image USER.
		if _, err := root.Stat("etc/passwd"); errors.Is(err, os.ErrNotExist) {
			spec.User, spec.WorkingDir = "1000:1000", "/"
		}
	} else if err != nil {
		return oci.ImageRuntimeSpec{}, err
	} else {
		if spec.User == "" {
			spec.User = "0"
		}
		if spec.WorkingDir == "" {
			spec.WorkingDir = "/"
		}
	}
	// ReadRuntimeSpec filters protected keys, even when absent from the
	// platform environment. Other image ENV entries override boot defaults.
	if spec.Env == nil {
		spec.Env = make(map[string]string, len(inherited)+2)
	}
	for _, entry := range inherited {
		key, value, ok := strings.Cut(entry, "=")
		if _, fromImage := spec.Env[key]; ok && key != "" && !fromImage {
			spec.Env[key] = value
		}
	}
	if _, ok := spec.Env["PATH"]; !ok {
		spec.Env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	spec.Env["BASH_ENV"] = "/run/cellglen-rollout.sh"
	return spec, nil
}
