package fctemplate

import (
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/imagespec"
)

//go:embed codeinterp-kernel.py
var codeInterpreterKernel []byte

const applicationUser = "user"
const applicationLauncher = "platform-application"

// init.sh boots under bash and uses iproute2 and standard filesystem tools.
// The stock guest recipe already provides these; inline recipes may start from
// a minimal Alpine or Debian-family image.
const inlineGuestSetup = `set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if command -v apk >/dev/null 2>&1; then
  apk add --no-cache bash busybox iproute2 ca-certificates curl git openssl
  id -u user >/dev/null 2>&1 || adduser -D user
elif command -v apt-get >/dev/null 2>&1; then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends bash iproute2 ca-certificates curl git openssl mount util-linux
  rm -rf /var/lib/apt/lists/*
  id -u user >/dev/null 2>&1 || useradd -m -s /bin/bash user
fi
mkdir -p /run /proc /sys /dev /tmp /etc
`

const applicationSetup = `set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if ! test -x /usr/bin/python3; then
  if command -v apk >/dev/null 2>&1; then
    apk add --no-cache python3
  elif command -v apt-get >/dev/null 2>&1; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3
    rm -rf /var/lib/apt/lists/*
  fi
fi
test -x /usr/bin/python3
id -u user >/dev/null
chmod 755 /usr/local/bin/platform-application
`

// The launcher is invoked by envd as guest root. It only supports the
// unprivileged user selected by WriteAppManifest and execs the supplied argv.
const applicationLauncherBody = `#!/usr/bin/python3 -I
import os, pwd, sys
user, directory, *argv = sys.argv[1:]
if user != "user":
    raise SystemExit("unsupported application user")
account = pwd.getpwnam(user)
if account.pw_uid == 0:
    raise SystemExit("application user must not be root")
os.initgroups(user, account.pw_gid)
os.setgid(account.pw_gid)
os.setuid(account.pw_uid)
os.chdir(directory)
os.environ.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
os.execv(argv[0], argv)
`

func prepareBuildContext(o BuildOptions, work string) (err error) {
	srcInit, dstInit := filepath.Join(o.Source, "init.sh"), filepath.Join(work, "init.sh")
	dockerfile := o.DockerfileContent
	if o.Browser != nil {
		dockerfile, err = BrowserPresetDockerfile(*o.Browser)
		if err != nil {
			return err
		}
		err = writeBrowserGuestInit(*o.Browser, srcInit, dstInit)
	} else {
		err = copyFile(srcInit, dstInit)
	}
	if err != nil {
		return err
	}
	if err = copyFile(o.Envd, filepath.Join(work, "envd")); err != nil {
		return err
	}
	file := filepath.Join(work, "Dockerfile")
	inline := dockerfile != ""
	if !inline {
		// The stock recipe can select the kernel stage via a preset or an online build arg.
		if err = os.WriteFile(filepath.Join(work, "codeinterp-kernel.py"), codeInterpreterKernel, 0644); err != nil {
			return err
		}
		if err = copyFile(filepath.Join(o.Source, "Dockerfile"), file); err != nil || o.StartCmd == "" {
			return err
		}
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if inline {
		if _, err = f.WriteString(dockerfile); err != nil {
			return err
		}
	}
	if _, err = f.WriteString("\n\nUSER 0\n"); err != nil {
		return err
	}
	if inline {
		if err = writeDockerRun(f, inlineGuestSetup); err != nil {
			return err
		}
		if _, err = f.WriteString("COPY envd /usr/local/bin/envd\nCOPY init.sh /init.sh\n"); err != nil {
			return err
		}
		if err = writeDockerRun(f, "chmod 755 /init.sh /usr/local/bin/envd"); err != nil {
			return err
		}
	}
	if o.StartCmd != "" {
		if err = os.WriteFile(filepath.Join(work, applicationLauncher), []byte(applicationLauncherBody), 0600); err != nil {
			return err
		}
		if _, err = f.WriteString("COPY " + applicationLauncher + " /usr/local/bin/" + applicationLauncher + "\n"); err != nil {
			return err
		}
		return writeDockerRun(f, applicationSetup)
	}
	return nil
}

func writeDockerRun(w io.Writer, script string) error {
	// Exec form deliberately ignores any SHELL instruction in the user recipe.
	if _, err := io.WriteString(w, "RUN "); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode([]string{"/bin/sh", "-c", script})
}

func validateAppCommands(o BuildOptions) error {
	if len(o.StartCmd) > 2048 || len(o.ReadyCmd) > 2048 || strings.IndexByte(o.StartCmd, 0) >= 0 || strings.IndexByte(o.ReadyCmd, 0) >= 0 {
		return errors.New("startup and readiness commands must be at most 2048 bytes with no NUL")
	}
	if o.ReadyCmd != "" && o.StartCmd == "" {
		return errors.New("readiness command requires a startup command")
	}
	return nil
}

// WriteAppManifest publishes the optional application launch contract. Without
// a startup command the template remains in agent mode.
func WriteAppManifest(o BuildOptions) error {
	if err := validateAppCommands(o); err != nil || o.StartCmd == "" {
		return err
	}
	ready := o.ReadyCmd
	if ready == "" {
		// Exercise the launcher without requiring application-specific readiness.
		ready = ":"
	}
	manifest := imagespec.Manifest{
		Version: 2,
		Profile: imagespec.Profile{CPUCount: o.VCPUs, MemoryMB: o.Memory, DiskSizeMB: o.DiskMiB},
		Launch: &imagespec.RuntimePlan{
			Mode:       imagespec.ApplicationMode,
			Command:    []string{"/bin/sh", "-c", o.StartCmd},
			User:       applicationUser,
			WorkingDir: "/",
			Readiness:  &imagespec.Probe{Kind: "command", Command: []string{"/bin/sh", "-c", ready}, TimeoutSeconds: 30},
		},
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(o.Out, "manifest.json"), append(data, '\n'), 0644)
}
