package store

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/cwj2001/cellglen/internal/keyring"
	"golang.org/x/sys/unix"
)

const (
	// SecretsKeyFileLimit is the maximum on-disk size of a vault key file.
	SecretsKeyFileLimit   = keyring.FileLimit
	legacySecretsKeyLimit = 256
	secretsKeyTempPrefix  = ".cellglen-secrets-key-tmp-"
)

// DecodeSecretsKeyBytes accepts 32 raw bytes or 64 hex digits with surrounding whitespace.
func DecodeSecretsKeyBytes(data []byte, key *[32]byte) bool {
	if len(data) > legacySecretsKeyLimit {
		return false
	}
	if len(data) == len(key) {
		copy(key[:], data)
		return true
	}
	if trimmed := bytes.TrimSpace(data); len(trimmed) == hex.EncodedLen(len(key)) {
		if _, err := hex.Decode(key[:], trimmed); err == nil {
			return true
		}
		clear(key[:])
	}
	return false
}

// ParseSecretsKeyring accepts both the legacy key file and the JSON keyring.
func ParseSecretsKeyring(data []byte) (*keyring.Ring, error) {
	return keyring.Parse(data, bytes.TrimSpace, legacySecretsKeyLimit)
}

// ValidSecretsKeyBytes checks the on-disk key format without retaining the key.
func ValidSecretsKeyBytes(data []byte) bool {
	ring, err := ParseSecretsKeyring(data)
	ring.Clear()
	return err == nil
}

// ReadPrivateSecretsKeyBytes reads the bounded contents of a private key file.
// The caller must validate the format and clear the returned bytes.
func ReadPrivateSecretsKeyBytes(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("secret vault key path must be canonical absolute path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, errors.New("cannot open secret vault key file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, errors.New("cannot stat secret vault key file")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !privateSecretsKeyFile(info, st) || st.Nlink != 1 {
		return nil, errors.New("secret vault key file must be a regular single-link 0600 file owned by the current user")
	}
	if info.Size() > SecretsKeyFileLimit {
		return nil, errors.New("secret vault key file exceeds 8 KiB")
	}
	raw, err := io.ReadAll(io.LimitReader(f, SecretsKeyFileLimit+1))
	if err != nil {
		clear(raw)
		return nil, errors.New("cannot read secret vault key file")
	}
	if len(raw) > SecretsKeyFileLimit {
		clear(raw)
		return nil, errors.New("secret vault key file exceeds 8 KiB")
	}
	return raw, nil
}

func privateSecretsKeyFile(info os.FileInfo, st *syscall.Stat_t) bool {
	return info.Mode().IsRegular() && info.Mode().Perm() == 0600 && st.Uid == uint32(os.Geteuid())
}

func isAllowedUnboundDataEntry(dir string, entry os.DirEntry) bool {
	switch entry.Name() {
	case "platform.lock":
		return true
	case "secrets.key":
		raw, err := ReadPrivateSecretsKeyBytes(filepath.Join(dir, "secrets.key"))
		defer clear(raw)
		return err == nil && ValidSecretsKeyBytes(raw)
	default:
		return false
	}
}

// The directory lock serializes temporary-key recovery with named-file publication.
// Close releases the lock; it is separate from the controller's platform.lock.
func lockSecretsKeyDir(dir string) (*os.File, error) {
	d, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("cannot open secret vault key directory")
	}
	for {
		err = unix.Flock(int(d.Fd()), unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		d.Close()
		return nil, errors.New("cannot lock secret vault key directory")
	}
	return d, nil
}

// PublishSecretsKeyFile installs a complete 0600 key in dir without replacing
// any existing path. The returned bool reports whether the final name was
// created, even if cleanup or directory sync fails. The caller owns data.
func PublishSecretsKeyFile(dir string, data []byte) (bool, error) {
	d, err := lockSecretsKeyDir(dir)
	if err != nil {
		return false, err
	}
	defer d.Close()
	f, err := os.CreateTemp(dir, secretsKeyTempPrefix+"*")
	if err != nil {
		return false, errors.New("cannot create temporary secret vault key file")
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if errors.Join(err, f.Close()) != nil {
		return false, errors.New("cannot persist temporary secret vault key file")
	}

	path := filepath.Join(dir, "secrets.key")
	err = unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
		err = os.Link(tmp, path)
		if err == nil && os.Remove(tmp) != nil {
			return true, errors.New("cannot remove temporary secret vault key file")
		}
	}
	if errors.Is(err, os.ErrExist) {
		return false, os.ErrExist
	}
	if err != nil {
		return false, errors.New("cannot publish secret vault key file")
	}
	if d.Sync() != nil {
		return true, errors.New("cannot sync secret vault key directory")
	}
	return true, nil
}

// readVaultDataEntries recovers private key temporaries only during first
// binding. It leaves unknown entries for first-binding checks.
func readVaultDataEntries(dir string) ([]os.DirEntry, error) {
	d, err := lockSecretsKeyDir(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Name() == localPolicyFilename || entry.Name() == "postgres-state.json" {
			return entries, nil
		}
	}
	override := strings.TrimSpace(os.Getenv("CELLGLEN_SECRETS_KEY_FILE"))
	kept := entries[:0]
	for _, entry := range entries {
		suffix, temp := strings.CutPrefix(entry.Name(), secretsKeyTempPrefix)
		if !temp {
			kept = append(kept, entry)
			continue
		}
		n, err := strconv.ParseUint(suffix, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != suffix {
			kept = append(kept, entry)
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if path == override {
			kept = append(kept, entry)
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || info.Size() > SecretsKeyFileLimit || !privateSecretsKeyFile(info, st) {
			kept = append(kept, entry)
			continue
		}
		if st.Nlink != 1 {
			// A crash in the link/unlink fallback can leave both names. Only
			// detach the temporary name if the other link is the final key.
			final, err := os.Lstat(filepath.Join(dir, "secrets.key"))
			if st.Nlink != 2 || err != nil || !os.SameFile(info, final) {
				kept = append(kept, entry)
				continue
			}
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	if len(kept) != len(entries) {
		if err := d.Sync(); err != nil {
			return nil, err
		}
	}
	return kept, nil
}
