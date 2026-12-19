package fctemplate

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"math"
	"path"
	"strings"
)

// Re-encode only admitted members, not the untrusted archive's extensions,
// sparse maps or special files. The privileged tar still restores numeric
// ownership and modes, but never sees an over-budget header or a path through
// an earlier link. Charge implicit parent directories as well as named entries.
func copyContainerTree(ctx context.Context, dst io.Writer, src io.Reader, diskBytes int64) error {
	const block = 4096
	entries := min(diskBytes/block, 1<<20)
	overhead := entries*2048 + 1<<20
	input := &io.LimitedReader{R: contextReader{ctx, src}, N: min(diskBytes, math.MaxInt64-overhead) + overhead}
	tr, tw := tar.NewReader(input), tar.NewWriter(dst)
	paths := make(map[string]byte)
	remaining := diskBytes
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			// Drain tar block padding so export can exit normally.
			if _, err := io.Copy(io.Discard, input); err != nil {
				return err
			}
			if input.N == 0 {
				return errors.New("container export exceeds stream limit")
			}
			return tw.Close()
		}
		if err != nil {
			return err
		}
		entries--
		if entries < 0 || h.Size < 0 || h.Size > remaining {
			return errors.New("container export exceeds rootfs byte or entry limit")
		}
		name := path.Clean(h.Name)
		if name == "." && h.Typeflag == tar.TypeDir {
			continue
		}
		if name == "." || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) || len(name) > 4095 || len(h.Linkname) > 4095 {
			return errors.New("unsafe container export path")
		}
		for pos := range name {
			if name[pos] != '/' {
				continue
			}
			parent := name[:pos]
			if kind, exists := paths[parent]; exists {
				if kind != tar.TypeDir {
					return errors.New("container export crosses a non-directory")
				}
			} else {
				remaining -= block
				paths[parent] = tar.TypeDir
			}
		}
		if kind, exists := paths[name]; exists && (kind != tar.TypeDir || h.Typeflag != tar.TypeDir) {
			return errors.New("duplicate container export path")
		}
		switch h.Typeflag {
		case tar.TypeDir, tar.TypeReg, tar.TypeSymlink:
		case tar.TypeLink:
			h.Linkname = path.Clean(h.Linkname)
			if paths[h.Linkname] != tar.TypeReg {
				return errors.New("unsafe container export hard link")
			}
		default:
			return errors.New("unsupported container export entry")
		}
		// A short file, symlink, or directory still costs a filesystem block.
		remaining -= max(block, ((h.Size-1)/block+1)*block)
		if remaining < 0 {
			return errors.New("container export exceeds rootfs block limit")
		}
		paths[name] = h.Typeflag
		clean := tar.Header{Name: name, Typeflag: h.Typeflag, Size: h.Size, Mode: h.Mode & 07777, Uid: h.Uid, Gid: h.Gid, ModTime: h.ModTime, Linkname: h.Linkname}
		if err := tw.WriteHeader(&clean); err != nil {
			return err
		}
		if h.Size > 0 {
			if _, err := io.CopyN(tw, tr, h.Size); err != nil {
				return err
			}
		}
	}
}
