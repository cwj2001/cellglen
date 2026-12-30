package volumes

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type stageIdentity struct {
	sandbox, volume string
	token           uint64
}

func parseStagedImage(name string) (string, uint64, bool) {
	stem, ok := strings.CutSuffix(name, stageSuffix)
	if !ok {
		return "", 0, false
	}
	return parseStageStem(stem)
}

func parseStageStem(stem string) (string, uint64, bool) {
	sep := strings.LastIndex(stem, stageFenceMarker)
	if sep < 0 || ValidateVolumeID(stem[:sep]) != nil {
		return "", 0, false
	}
	tokenText := stem[sep+len(stageFenceMarker):]
	token, err := strconv.ParseUint(tokenText, 10, 64)
	return stem[:sep], token, err == nil && token != 0 && tokenText[0] != '0'
}

func isPinnedStageTemp(name string) bool {
	rest, ok := strings.CutPrefix(name, pinnedStagePrefix)
	sep := strings.LastIndexByte(rest, '-')
	if !ok || sep < 0 || sep == len(rest)-1 {
		return false
	}
	for _, c := range rest[sep+1:] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	_, _, ok = parseStageStem(rest[:sep])
	return ok
}

// DiscardOrphanStages reconciles a node's private stage directory against its
// successful catalog inventory. The caller must hold exclusive local startup
// ownership (no concurrent launches or staging). Every exact lease, including
// expired and suspended bindings, retains custody until the catalog removes it.
// A proveStopped result of fs.SkipDir preserves just that sandbox's stages.
func DiscardOrphanStages(ctx context.Context, root string, leases []Attachment, proveStopped func(context.Context, string) error) error {
	if proveStopped == nil {
		return errors.New("orphan stage cleanup requires native absence proof")
	}
	return discardStages(ctx, root, "", leases, proveStopped)
}

// DiscardSandboxOrphanStages resumes a skipped sweep for one sandbox only.
// The caller must have proven native absence and hold exclusive SID ownership.
// Active and suspended leases still protect their exact working copies.
func DiscardSandboxOrphanStages(ctx context.Context, root, sid string, leases []Attachment) error {
	if err := ValidateSandboxID(sid); err != nil {
		return err
	}
	return discardStages(ctx, root, sid, leases, nil)
}

func discardStages(ctx context.Context, root, sid string, leases []Attachment, proveStopped func(context.Context, string) error) error {
	dir, err := openHostDir(root, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open staged volumes: %w", err)
	}
	defer dir.Close()
	private, err := privateStageDir(dir)
	if err != nil {
		return err
	}
	if !private {
		return invalid("staged volume root is not private")
	}
	owned := make(map[stageIdentity]struct{}, len(leases))
	for _, a := range leases {
		owned[stageIdentity{a.SandboxID, a.VolumeID, a.FenceToken}] = struct{}{}
	}
	if sid != "" {
		return discardSandboxOrphans(ctx, dir, sid, owned, nil)
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || ValidateSandboxID(id) != nil {
			continue
		}
		if err := discardSandboxOrphans(ctx, dir, id, owned, proveStopped); err != nil {
			return fmt.Errorf("reconcile staged volumes for sandbox %s: %w", id, err)
		}
	}
	return nil
}

func privateStageDir(dir *os.File) (bool, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &stat); err != nil {
		return false, err
	}
	return stat.Uid == uint32(os.Geteuid()) && stat.Mode&0077 == 0, nil
}

func discardSandboxOrphans(ctx context.Context, root *os.File, id string, owned map[stageIdentity]struct{}, proveStopped func(context.Context, string) error) error {
	dir, err := openDirAt(root, id, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	private, err := privateStageDir(dir)
	if err != nil || !private {
		return err
	}
	files, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	fd := int(dir.Fd())
	stopped := proveStopped == nil // Only the single-SID path carries prior proof.
	for _, file := range files {
		name := file.Name()
		if !file.Type().IsRegular() {
			continue
		}
		if volume, token, final := parseStagedImage(name); final {
			if _, ok := owned[stageIdentity{id, volume, token}]; ok {
				continue
			}
		} else if !isPinnedStageTemp(name) {
			continue
		}
		// Even with a matching lease, temporary reconstructions are not working copies.
		var stat unix.Stat_t
		if err := unix.Fstatat(fd, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("stat stage %s: %w", name, err)
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) {
			continue
		}
		if !stopped {
			if err := proveStopped(ctx, id); err != nil {
				if err == fs.SkipDir {
					return ctx.Err()
				}
				return fmt.Errorf("prove native VM stopped: %w", err)
			}
			stopped = true
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := unix.Unlinkat(fd, name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("discard orphan stage %s: %w", name, err)
		}
	}
	return nil
}
