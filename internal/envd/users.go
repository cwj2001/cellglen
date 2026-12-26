// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// UserInfo holds resolved POSIX account details parsed without CGO/nsswitch.
type UserInfo struct {
	Username string
	UID      uint32
	GID      uint32
	HomeDir  string
	Shell    string
	Groups   []uint32
}

type userDB struct {
	passwdPath string
	groupPath  string
}

func defaultUserDB() userDB {
	return userDB{
		passwdPath: "/etc/passwd",
		groupPath:  "/etc/group",
	}
}

func (db userDB) lookupUser(selector string) (UserInfo, error) {
	name, group, explicit := strings.Cut(selector, ":")
	if name == "" || explicit && group == "" || strings.ContainsAny(selector, "\r\n\x00") || strings.Contains(group, ":") {
		return UserInfo{}, fmt.Errorf("invalid user %q", selector)
	}
	uid, numeric := parseUint32Strict(name)
	u, found, err := db.passwdEntry(name, uid, numeric)
	if err != nil {
		if err != os.ErrNotExist {
			return UserInfo{}, err
		}
		// Scratch-like images can select root without an account database.
		switch selector {
		case "root", "root:root", "root:0":
			return UserInfo{Username: "root", HomeDir: "/root", Groups: []uint32{0}}, nil
		}
	}
	if !found {
		// A numeric OCI USER does not require NSS or a passwd entry. Avoid
		// accidentally giving an unmapped non-root UID the root group.
		if !numeric || uid == ^uint32(0) {
			return UserInfo{}, fmt.Errorf("unknown user %q", name)
		}
		u = UserInfo{Username: strconv.FormatUint(uint64(uid), 10), UID: uid, GID: uid, HomeDir: "/"}
	}
	if explicit {
		u.GID, err = db.groupID(group)
		if err != nil {
			return UserInfo{}, err
		}
	}
	if found && !explicit {
		u.Groups, err = db.lookupSupplementalGroups(u.Username, u.GID)
		if err != nil {
			return UserInfo{}, err
		}
	} else {
		// OCI user:group selects only that group, not memberships of a
		// possibly same-named account.
		u.Groups = []uint32{u.GID}
	}
	return u, nil
}

func (db userDB) passwdEntry(name string, numericUID uint32, numeric bool) (UserInfo, bool, error) {
	f, err := os.Open(db.passwdPath)
	if errors.Is(err, os.ErrNotExist) {
		return UserInfo{}, false, os.ErrNotExist
	}
	if err != nil {
		return UserInfo{}, false, fmt.Errorf("read passwd: %w", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		uid, okUID := parseUint32Strict(fields[2])
		gid, okGID := parseUint32Strict(fields[3])
		if !okUID || !okGID || uid == ^uint32(0) || gid == ^uint32(0) {
			continue
		}
		// A numeric-looking username cannot redirect an explicit UID.
		if numeric && uid == numericUID || !numeric && fields[0] == name {
			u := UserInfo{Username: fields[0], UID: uid, GID: gid, HomeDir: fields[5], Shell: fields[6]}
			if u.HomeDir == "" {
				u.HomeDir = "/"
			}
			return u, true, nil
		}
	}
	return UserInfo{}, false, scanner.Err()
}

func (db userDB) groupID(group string) (uint32, error) {
	if gid, ok := parseUint32Strict(group); ok {
		if gid == ^uint32(0) {
			return 0, errors.New("invalid group ID")
		}
		return gid, nil
	}
	f, err := os.Open(db.groupPath)
	if err != nil {
		return 0, fmt.Errorf("read group: %w", err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.SplitN(scanner.Text(), ":", 4)
		if len(fields) == 4 && fields[0] == group {
			if gid, ok := parseUint32Strict(fields[2]); ok && gid != ^uint32(0) {
				return gid, nil
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("unknown group %q", group)
}

func (db userDB) lookupSupplementalGroups(username string, primaryGID uint32) ([]uint32, error) {
	f, err := os.Open(db.groupPath)
	if errors.Is(err, os.ErrNotExist) {
		return []uint32{primaryGID}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read group: %w", err)
	}
	defer f.Close()

	groups := []uint32{primaryGID}
	seen := map[uint32]struct{}{primaryGID: {}}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 || fields[3] == "" {
			continue
		}
		gid, ok := parseUint32Strict(fields[2])
		if !ok || gid == ^uint32(0) {
			continue
		}
		for _, member := range strings.Split(fields[3], ",") {
			if strings.TrimSpace(member) == username {
				if _, ok := seen[gid]; !ok {
					seen[gid] = struct{}{}
					groups = append(groups, gid)
				}
				break
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read group: %w", err)
	}
	return groups, nil
}

func (db userDB) lookupUIDName(uid uint32) string {
	f, err := os.Open(db.passwdPath)
	if err != nil {
		return strconv.FormatUint(uint64(uid), 10)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		v, err := strconv.ParseUint(fields[2], 10, 32)
		if err == nil && uint32(v) == uid {
			return fields[0]
		}
	}
	return strconv.FormatUint(uint64(uid), 10)
}

func (db userDB) lookupGIDName(gid uint32) string {
	f, err := os.Open(db.groupPath)
	if err != nil {
		return strconv.FormatUint(uint64(gid), 10)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		v, err := strconv.ParseUint(fields[2], 10, 32)
		if err == nil && uint32(v) == gid {
			return fields[0]
		}
	}
	return strconv.FormatUint(uint64(gid), 10)
}

func parseUint32Strict(s string) (uint32, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func resolvePath(raw string, baseDir string, homeDir string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("path contains NUL byte")
	}
	if raw == "" {
		if baseDir != "" {
			return filepath.Clean(baseDir), nil
		}
		if homeDir != "" {
			return filepath.Clean(homeDir), nil
		}
		return "/", nil
	}
	if raw == "~" {
		if homeDir == "" {
			return "/", nil
		}
		return filepath.Clean(homeDir), nil
	}
	if strings.HasPrefix(raw, "~/") {
		if homeDir == "" {
			homeDir = "/"
		}
		return filepath.Clean(filepath.Join(homeDir, raw[2:])), nil
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw), nil
	}
	base := baseDir
	if base == "" {
		base = homeDir
	}
	if base == "" {
		base = "/"
	}
	return filepath.Clean(filepath.Join(base, raw)), nil
}

// formatPOSIXPermissions formats a 10-character ls/stat permission string
// matching GNU/BusyBox `stat -c %A` (e.g. "-rw-r-----", "drwxr-x---", "lrwxrwxrwx").
func formatPOSIXPermissions(rawMode uint32) string {
	var buf [10]byte
	switch rawMode & unix.S_IFMT {
	case unix.S_IFDIR:
		buf[0] = 'd'
	case unix.S_IFLNK:
		buf[0] = 'l'
	case unix.S_IFCHR:
		buf[0] = 'c'
	case unix.S_IFBLK:
		buf[0] = 'b'
	case unix.S_IFIFO:
		buf[0] = 'p'
	case unix.S_IFSOCK:
		buf[0] = 's'
	default:
		buf[0] = '-'
	}

	const rwx = "rwxrwxrwx"
	for i := 0; i < 9; i++ {
		if rawMode&(1<<uint(8-i)) != 0 {
			buf[1+i] = rwx[i]
		} else {
			buf[1+i] = '-'
		}
	}
	if rawMode&unix.S_ISUID != 0 {
		if buf[3] == 'x' {
			buf[3] = 's'
		} else {
			buf[3] = 'S'
		}
	}
	if rawMode&unix.S_ISGID != 0 {
		if buf[6] == 'x' {
			buf[6] = 's'
		} else {
			buf[6] = 'S'
		}
	}
	if rawMode&unix.S_ISVTX != 0 {
		if buf[9] == 'x' {
			buf[9] = 't'
		} else {
			buf[9] = 'T'
		}
	}
	return string(buf[:])
}

// mkdirAllChown creates dir and any missing parent directories, chowning only
// newly created directories to uid:gid when running as root.
func mkdirAllChown(dir string, perm fs.FileMode, uid, gid uint32) error {
	clean := filepath.Clean(dir)
	if info, err := os.Stat(clean); err == nil {
		if info.IsDir() {
			return nil
		}
		return fmt.Errorf("path %q exists and is not a directory", clean)
	}
	var toCreate []string
	cur := clean
	for cur != "/" && cur != "." {
		if _, err := os.Lstat(cur); err == nil {
			break
		}
		toCreate = append(toCreate, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	isRoot := os.Geteuid() == 0
	for i := len(toCreate) - 1; i >= 0; i-- {
		p := toCreate[i]
		if err := os.Mkdir(p, perm); err != nil {
			if os.IsExist(err) {
				if info, stErr := os.Stat(p); stErr == nil && info.IsDir() {
					continue
				}
			}
			return err
		}
		if isRoot {
			_ = os.Chown(p, int(uid), int(gid))
		}
	}
	return nil
}

const (
	xattrNamespacePrefix = "user.e2b."
	maxMetadataKeyLen    = 246
	maxMetadataTotalLen  = 4096
)

func readE2BMetadata(path string) map[string]string {
	sz, err := unix.Listxattr(path, nil)
	if err != nil || sz <= 0 {
		return nil
	}
	buf := make([]byte, sz)
	sz, err = unix.Listxattr(path, buf)
	if err != nil || sz <= 0 {
		return nil
	}
	var meta map[string]string
	for _, rawName := range bytes.Split(buf[:sz], []byte{0}) {
		if len(rawName) == 0 {
			continue
		}
		name := string(rawName)
		if !strings.HasPrefix(name, xattrNamespacePrefix) {
			continue
		}
		key := strings.TrimPrefix(name, xattrNamespacePrefix)
		vsz, err := unix.Getxattr(path, name, nil)
		if err != nil || vsz < 0 {
			continue
		}
		vbuf := make([]byte, vsz)
		if vsz > 0 {
			vsz, err = unix.Getxattr(path, name, vbuf)
			if err != nil {
				continue
			}
		}
		if meta == nil {
			meta = make(map[string]string)
		}
		meta[key] = string(vbuf[:vsz])
	}
	return meta
}

func isPrintableASCIIKey(s string) bool {
	if len(s) == 0 || len(s) > maxMetadataKeyLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7E {
			return false
		}
	}
	return true
}

func isPrintableASCIIValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}
