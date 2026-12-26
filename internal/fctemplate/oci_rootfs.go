package fctemplate

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/oci"
	"golang.org/x/sys/unix"
)

func buildOCIRootfs(ctx context.Context, o BuildOptions, diskPath string) (digest string, err error) {
	work, err := os.MkdirTemp(filepath.Dir(diskPath), "cellglen-rootfs-work-")
	if err != nil {
		return "", err
	}
	tree := filepath.Join(work, "tree")
	defer func() { err = errors.Join(err, os.RemoveAll(work)) }()
	if err := os.Mkdir(tree, 0700); err != nil {
		return "", err
	}
	size := int64(o.DiskMiB) * MiB
	img, err := o.OCIClient.Pull(ctx, o.BaseImage, tree, oci.PullOptions{
		StagingReadable: true, Limits: oci.Limits{MaxTotalBytes: size},
	})
	if err != nil {
		return "", fmt.Errorf("pull OCI image: %w", err)
	}
	root, err := os.OpenRoot(tree)
	if err != nil {
		return "", err
	}
	defer root.Close()
	defer func() {
		// Restore owner access before descending. WalkDir never traverses
		// symlinks and all names remain relative to the private staging root.
		cleanup := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				return root.Chmod(name, 0700)
			}
			return err
		})
		err = errors.Join(err, cleanup)
	}()
	if err := validateOCIBootDirs(root, img.Ownership); err != nil {
		return "", err
	}
	digest, err = injectOCIEnvd(ctx, root, o.Envd)
	if err != nil {
		return "", fmt.Errorf("inject OCI init: %w", err)
	}
	owners := append(img.Ownership, oci.FileOwnership{Path: oci.EnvdInitFile, Mode: 0755})
	mkfs, err := e2fsTool("mkfs.ext4")
	if err != nil {
		return "", err
	}
	if err := createSparseDisk(diskPath, size); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, mkfs, "-q", "-F", "-O", "^inline_data,^dir_index", "-d", tree, diskPath)
	cmd.Stdout, cmd.Stderr = o.Stdout, o.Stderr
	if err = cmd.Run(); err == nil {
		err = patchExt4Metadata(ctx, diskPath, work, owners)
	}
	if err != nil {
		_ = os.Remove(diskPath)
		return "", fmt.Errorf("populate OCI ext4 rootfs: %w", err)
	}
	return digest, nil
}

func e2fsTool(name string) (string, error) {
	path, err := exec.LookPath(name)
	if errors.Is(err, exec.ErrNotFound) {
		for _, dir := range []string{"/usr/sbin", "/sbin"} {
			if path, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
				return path, nil
			}
		}
	}
	return path, err
}

// guestinit creates /etc if absent. It must be able to trust both parents
// before writing any boot files; host staging modes are not guest modes.
func validateOCIBootDirs(root *os.Root, owners []oci.FileOwnership) error {
	foundRoot := false
	for _, o := range owners {
		switch o.Path {
		case ".":
			foundRoot = true
		case "etc":
			info, err := root.Lstat("etc")
			if err != nil || !info.IsDir() {
				return errors.New("OCI boot directory /etc must be a plain directory")
			}
		default:
			continue
		}
		if o.UID != 0 || o.Mode&0022 != 0 {
			return fmt.Errorf("OCI boot directory %q must be owned by root and not group/world writable", o.Path)
		}
	}
	if !foundRoot {
		return errors.New("missing OCI boot directory ownership for /")
	}
	return nil
}

func injectOCIEnvd(ctx context.Context, root *os.Root, src string) (string, error) {
	in, err := os.OpenFile(src, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("envd must be a regular file")
	}
	// NewFile uses ReadAt, leaving the same descriptor at offset zero.
	binary, err := elf.NewFile(in)
	if err != nil || binary.Class != elf.ELFCLASS64 || binary.Data != elf.ELFDATA2LSB ||
		binary.Machine != elf.EM_X86_64 || binary.Type != elf.ET_EXEC && binary.Type != elf.ET_DYN ||
		binary.OSABI != elf.ELFOSABI_NONE && binary.OSABI != elf.ELFOSABI_LINUX {
		return "", errors.New("envd must be a linux/amd64 ELF64 executable")
	}
	for _, prog := range binary.Progs {
		if prog.Type == elf.PT_INTERP {
			return "", errors.New("envd must be statically linked (no PT_INTERP)")
		}
	}
	out, err := root.OpenFile(oci.EnvdInitFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	buf := hashBuffers.Get().(*[MiB]byte)
	defer hashBuffers.Put(buf)
	_, err = io.CopyBuffer(io.MultiWriter(out, h), contextReader{ctx: ctx, reader: in}, buf[:])
	if err == nil {
		err = out.Chmod(0755)
	}
	if err := errors.Join(err, out.Close()); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
