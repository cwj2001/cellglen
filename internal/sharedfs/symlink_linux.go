//go:build linux

package sharedfs

import (
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	beneath     = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV
	maxLinkHops = 40 // Linux MAXSYMLINKS, including links in parent directories.
)

type entry struct {
	path   string // Grant-relative name with no symlinks in its ancestors.
	st     unix.Stat_t
	target string // Only set for a symlink.
}

// Read from the pinned link itself, never a potentially replaced name.
func readLinkFD(fd int) (string, error) {
	var buf [MaxPathSize]byte
	n, err := unix.Readlinkat(fd, "", buf[:])
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

func (g *grant) lstat(p string, readTarget bool) (entry, error) {
	e := entry{path: p}
	fd, err := g.openAt(p, unix.O_PATH|unix.O_NOFOLLOW, 0)
	if err != nil {
		return e, err
	}
	defer unix.Close(fd)
	e.st, err = statFD(fd)
	if err != nil {
		return e, err
	}
	switch e.st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		if g.depth+dirDepth(p) > maxDirDepth {
			return e, unix.EOVERFLOW
		}
	case unix.S_IFLNK:
		if readTarget {
			e.target, err = readLinkFD(fd)
		}
	}
	return e, err
}

func hasParentStep(p string) bool {
	for part := range strings.SplitSeq(p, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// The kernel checks traversal against this grant, not the parent export.
// Never treat a missing component before an unresolved parent step as safe.
func (g *grant) checkTraversal(p string) error {
	fd, err := unix.Openat2(g.root, p, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: beneath})
	if err == unix.ENOENT && !hasParentStep(p) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = statFD(fd)
	return err
}

type linkMode uint8

const (
	inspectLink linkMode = iota // Validate the target before exposing it to the guest.
	followLink
	linkMetadata // Neither read the link (which changes atime) nor visit its target.
)

// The common case needs just one O_PATH lookup. For links we also need the
// resolved name: depth, rename preflight and exclusive creation must operate
// on the actual directory, not the possibly much shorter alias. Every pin in
// the walk and subsequent reopen forbids implicit link traversal.
func (g *grant) lookup(p string, mode linkMode, expected uint64) (entry, error) {
	e, err := g.lstat(p, mode != linkMetadata)
	if err == unix.ELOOP && mode == linkMetadata {
		dir, resolveErr := g.lookup(path.Dir(p), followLink, 0)
		if resolveErr != nil {
			return entry{}, resolveErr
		}
		e, err = g.lstat(path.Join(dir.path, path.Base(p)), false)
	} else if err == unix.ELOOP || err == nil && e.target != "" {
		if check := g.checkTraversal(p); check != nil {
			return entry{}, check
		}
		if err == unix.ELOOP {
			e, err = g.walk(".", p, 0, mode == followLink)
			if err == nil && e.target != "" {
				err = safeLinkTarget(p, e.target)
			}
		} else if err = safeLinkTarget(p, e.target); err == nil && mode == followLink {
			e, err = g.walk(path.Dir(p), e.target, 1, true)
		}
	}
	if err == nil && expected != 0 && e.st.Ino != expected {
		return entry{}, unix.ESTALE
	}
	return e, err
}

func (g *grant) walk(dir, rest string, hops int, follow bool) (entry, error) {
	for {
		part, tail, more := strings.Cut(rest, "/")
		rest = tail
		switch part {
		case "", ".":
		case "..":
			if dir == "." {
				return entry{}, unix.EXDEV
			}
			dir = path.Dir(dir)
		default:
			p := part
			if dir != "." {
				p = dir + "/" + part
			}
			e, err := g.lstat(p, true)
			if err != nil {
				if more {
					if err == unix.ENOENT && hasParentStep(tail) {
						return entry{}, unix.EXDEV
					}
					return entry{}, err // A missing ancestor is not a creatable leaf.
				}
				return e, err
			}
			if e.target != "" {
				if err := safeLinkTarget(p, e.target); err != nil {
					return entry{}, err
				}
				if !more && !follow {
					return e, nil
				}
				hops++
				if hops > maxLinkHops {
					return entry{}, unix.ELOOP
				}
				if !more {
					rest = e.target
				} else {
					if len(e.target)+1+len(rest) >= MaxPathSize {
						return entry{}, unix.ENAMETOOLONG
					}
					rest = e.target + "/" + rest
				}
				continue
			}
			if !more {
				return e, nil
			}
			if e.st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return entry{}, unix.ENOTDIR
			}
			dir = p
		}
		if !more {
			return g.lstat(dir, true)
		}
	}
}

func (g *grant) checkTarget(p, target string) error {
	if err := safeLinkTarget(p, target); err != nil {
		return err
	}
	dir := path.Dir(p)
	// The parent is resolved and all ".." steps are leading. Apply them
	// before the kernel lookup: a moved directory may not exist here yet.
	if err := g.checkTraversal(path.Join(dir, target)); err != nil {
		return err
	}
	_, err := g.walk(dir, target, 1, true)
	if err == unix.ENOENT {
		return nil
	}
	return err
}

func (c *stream) symlink(r request, b *message) error {
	fd, p, err := c.parent(r.path)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := c.checkTarget(p, r.target); err != nil {
		return err
	}
	if err := c.quota.check(0, 1); err != nil {
		return err
	}
	if err := unix.Symlinkat(r.target, fd, path.Base(p)); err != nil {
		return err
	}
	c.quota.charge(0, 1)
	e, err := c.lstat(p, false)
	if err != nil {
		return err
	}
	b.fixed(attr(&e.st))
	return nil
}
