package firecracker

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrVolumeChangeUnknown means the monitor might still hold the image open.
// Never release or replace a fenced stage on this outcome.
var ErrVolumeChangeUnknown = errors.New("live volume change outcome unknown")

// AttachVolume replaces the backing file of an existing virtio slot. Only
// the helper may translate a host image into a path visible inside the jail.
func (d *Driver) AttachVolume(ctx context.Context, id string, slot int, hostPath string, readOnly bool) error {
	if !filepath.IsAbs(hostPath) || filepath.Clean(hostPath) != hostPath || hostPath == "/" ||
		len(hostPath) >= 4096 || !utf8.ValidString(hostPath) || strings.ContainsAny(hostPath, "\x00\r\n") {
		return errors.New("invalid live volume image path")
	}
	return d.liveVolume(ctx, "vol-attach", id, slot, hostPath, readOnly)
}

// DetachVolume reopens the slot's private placeholder before unmounting.
func (d *Driver) DetachVolume(ctx context.Context, id string, slot int) error {
	return d.liveVolume(ctx, "vol-detach", id, slot, "", false)
}

func (d *Driver) liveVolume(ctx context.Context, verb, id string, slot int, path string, readOnly bool) error {
	if !validID.MatchString(id) || slot < 0 || slot >= MaxVolumeSlots || !filepath.IsAbs(d.Helper) || filepath.Clean(d.Helper) != d.Helper ||
		d.Helper == "/" || strings.ContainsRune(d.Helper, 0) {
		return errors.New("invalid live volume helper invocation")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	args := []string{"--id", id, "--slot", strconv.Itoa(slot)}
	if path != "" {
		args = append(args, "--image", path)
		if readOnly {
			args = append(args, "--read-only")
		}
	}
	// Never abandon a dispatched mutation: cancellation cannot allow the
	// caller to discard a stage while the helper is still switching drives.
	res, used, dispatched, err := callHelperDaemon(WithHelperSocket(ctx, d.HelperSocket), d.Helper, verb, args, nil, true)
	if used {
		if res.FD != nil {
			_ = res.FD.Close()
		}
		var refused *HelperDaemonError
		if err != nil && dispatched && (!errors.As(err, &refused) || strings.HasPrefix(res.ErrMsg, ErrVolumeChangeUnknown.Error())) {
			return errors.Join(ErrVolumeChangeUnknown, err)
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd := exec.Command("sudo", append([]string{"-n", d.Helper, verb}, args...)...)
	if _, err := cmd.Output(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && (!exit.Exited() || strings.HasPrefix(stderr(err), ErrVolumeChangeUnknown.Error())) {
			return errors.Join(ErrVolumeChangeUnknown, err)
		}
		return fmt.Errorf("vmm-helper: %w (%s)", err, stderr(err))
	}
	return nil
}
