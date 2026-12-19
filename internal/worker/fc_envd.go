package worker

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

type fcProcessExit int

func (e fcProcessExit) Error() string { return "envd guest process failed" }

// shell runs bounded root commands through envd's authenticated Connect stream.
// Guest output and command arguments (which can contain credentials) never enter errors.
// The "_system" tag keeps platform commands in envd's root cgroup: they run while
// the workload freezer is set (frozen storage refresh during restore).
func (f *Firecracker) shell(ctx context.Context, i core.Instance, token, script string) error {
	return f.shellWith(ctx, f.w, i, token, script)
}

func (f *Firecracker) shellWith(ctx context.Context, w *Worker, i core.Instance, token, script string) error {
	baseURL, e := w.envdURL(i)
	if e != nil {
		return e
	}
	body, e := json.Marshal(map[string]any{"process": map[string]any{"cmd": "/bin/sh", "args": []string{"-eu", "-c", script}, "envs": map[string]string{}, "cwd": "/", "clearEnv": true}, "tag": "_system", "stdin": false})
	if e != nil {
		return errors.New("cannot encode guest process")
	}
	var header [5]byte
	binary.BigEndian.PutUint32(header[1:], uint32(len(body)))
	req, e := http.NewRequestWithContext(ctx, "POST", baseURL+"/process.Process/Start", io.MultiReader(bytes.NewReader(header[:]), bytes.NewReader(body)))
	if e != nil {
		return e
	}
	req.ContentLength = int64(5 + len(body))
	req.Header.Set("Content-Type", "application/connect+json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set("X-Access-Token", token)
	req.SetBasicAuth("root", "")
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline).Milliseconds()
		if remaining <= 0 {
			return errors.New("guest process deadline expired")
		}
		req.Header.Set("Connect-Timeout-Ms", strconv.FormatInt(remaining, 10))
	}
	response, e := w.client.Do(req)
	if e != nil {
		return errors.New("guest process transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || response.Header.Get("Content-Type") != "application/connect+json" {
		return errors.New("guest process refused")
	}
	started := false
	remaining := 1 << 20
	var data []byte
	for {
		if _, e = io.ReadFull(response.Body, header[:]); e != nil {
			return errors.New("guest process stream interrupted")
		}
		n := int(binary.BigEndian.Uint32(header[1:]))
		if header[0] == 2 && n <= 4096 {
			// Connect end-of-stream: only the fixed error code is surfaced.
			trailer := make([]byte, n)
			_, _ = io.ReadFull(response.Body, trailer)
			var end struct {
				Error *struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if json.Unmarshal(trailer, &end) == nil && end.Error != nil {
				return errors.New("guest process refused by envd: " + end.Error.Code)
			}
			return errors.New("guest process stream ended without result")
		}
		if header[0] != 0 || n > remaining {
			return errors.New("guest process stream exceeded bound")
		}
		remaining -= n
		if cap(data) < n {
			data = make([]byte, n)
		} else {
			data = data[:n]
		}
		if _, e = io.ReadFull(response.Body, data); e != nil {
			return errors.New("guest process frame interrupted")
		}
		var event struct {
			Event struct {
				Start *struct {
					PID uint32 `json:"pid"`
				} `json:"start"`
				End *struct {
					ExitCode int    `json:"exitCode"`
					Exited   bool   `json:"exited"`
					Error    string `json:"error"`
				} `json:"end"`
			} `json:"event"`
		}
		if json.Unmarshal(data, &event) != nil {
			return errors.New("invalid guest process response")
		}
		if event.Event.Start != nil {
			if started || event.Event.Start.PID == 0 {
				return errors.New("invalid guest process identity")
			}
			started = true
		}
		if end := event.Event.End; end != nil {
			if !started || !end.Exited {
				return errors.New("guest process did not complete")
			}
			if end.ExitCode != 0 {
				return fcProcessExit(end.ExitCode)
			}
			if end.Error != "" {
				return errors.New("guest process did not complete")
			}
			return nil
		}
	}
}
func (f *Firecracker) readyStorage(ctx context.Context, i core.Instance, s core.Storage, token string) error {
	if e := f.shell(ctx, i, token, storageReady); e != nil {
		return e
	}
	return f.w.readStorageMarker(ctx, i, s, token)
}
func (f *Firecracker) refreshFrozen(ctx context.Context, i core.Instance, s core.Storage, token string) error {
	current, e := readCredentials(s)
	if e != nil {
		return e
	}
	old, e := f.w.readCapturedCredentials(ctx, i, token)
	if e != nil {
		return e
	}
	if subtle.ConstantTimeCompare(old, current) == 1 {
		return f.readyStorage(ctx, i, s, token)
	}
	encoded := base64.StdEncoding.EncodeToString(current)
	if e = f.shell(ctx, i, token, "umask 077; printf '%s' '"+encoded+"' | base64 -d > /run/platform-storage/passwd.next; chmod 600 /run/platform-storage/passwd.next"); e != nil {
		return e
	}
	e = f.shell(ctx, i, token, `cp /run/platform-storage/passwd /run/platform-storage/passwd.previous
if ! umount /dataset 2>/run/platform-storage/umount.error; then
 if grep -qi busy /run/platform-storage/umount.error; then rm -f /run/platform-storage/umount.error /run/platform-storage/passwd.previous /run/platform-storage/passwd.next; exit 73; fi
 rm -f /run/platform-storage/umount.error /run/platform-storage/passwd.previous /run/platform-storage/passwd.next
 exit 74
fi
rm -f /run/platform-storage/umount.error
mv /run/platform-storage/passwd.next /run/platform-storage/passwd
/bin/sh -eu /run/platform-storage/mount.sh`)
	var exit fcProcessExit
	if errors.As(e, &exit) {
		if exit == 73 {
			return ErrStorageBusy
		}
		if exit == 74 {
			return e
		}
	}
	if e == nil {
		e = f.readyStorage(ctx, i, s, token)
	}
	if e != nil {
		rollback, cancel := f.w.operation(context.Background())
		defer cancel()
		rerr := f.shell(rollback, i, token, `if awk '$2=="/dataset" {found=1} END {exit !found}' /proc/mounts; then
 if cmp -s /run/platform-storage/passwd /run/platform-storage/passwd.previous; then rm -f /run/platform-storage/passwd.previous /run/platform-storage/passwd.next; exit 0; fi
 umount /dataset
fi
mv /run/platform-storage/passwd.previous /run/platform-storage/passwd
/bin/sh -eu /run/platform-storage/mount.sh`)
		if rerr == nil {
			rerr = f.readyStorage(rollback, i, s, token)
		}
		if rerr != nil {
			return errors.Join(e, errors.New("previous storage mount rollback failed"))
		}
		return e
	}
	return f.shell(ctx, i, token, "rm -f /run/platform-storage/passwd.previous")
}
func (f *Firecracker) SyncCredentials(ctx context.Context, i core.Instance, s core.Storage) (err error) {
	if err = f.validateInstance(i); err != nil {
		return
	}
	if err = validateInstanceStorage(i, s); err != nil {
		return
	}
	if i.StorageMode == "none" {
		return ErrStorageNotApplicable
	}
	ctx, cancel := f.w.operation(ctx)
	defer cancel()
	defer func() {
		thaw, c := f.w.operation(context.Background())
		defer c()
		if e := f.Unfreeze(thaw, i); e != nil {
			err = errors.Join(err, ErrStorageThawUncertain, e)
		}
	}()
	if err = f.w.freeze(ctx, i); err != nil {
		return
	}
	return f.refreshFrozen(ctx, i, s, i.AccessToken)
}
