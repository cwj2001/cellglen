package cli

import (
	"bytes"
	"crypto/subtle"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
	"golang.org/x/sys/unix"
)

const bundledSecretsKey = "data/secrets.key"

var errJoinBackupTooLarge = errors.New("file exceeds safe backup size")

func clusterJoinErrorHint(code string) string {
	switch code {
	case "legacy_controller_bundle":
		return "regenerate the bundle with the current cellglen cluster controller-bundle"
	case "bundle_ca_mismatch":
		return "restore the target's trusted Cluster Role CA file and use a bundle containing only CAs already trusted by the target"
	case "secrets_key_mismatch":
		return "replica vault key differs from the bundle; inspect with --update --dry-run and use --replace-secrets-key only if intended (existing vault records are not re-encrypted)"
	case "invalid_existing_secrets_key":
		return "restore the original private vault key or explicitly approve a safe replacement with --replace-secrets-key (existing vault records are not re-encrypted)"
	case "oversized_existing_secrets_key":
		return "the existing vault key is too large to back up safely; inspect it and move it to a secure location manually before retrying"
	case "update_rollback_failed":
		return "update rollback was incomplete; keep the service stopped and inspect or restore the deployment from backup"
	default:
		return ""
	}
}

func trustedJoinFile(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}

// readJoinBackup reads from the checked descriptor and preserves the original
// mode, including when an operator explicitly replaces a key with bad permissions.
func readJoinBackup(path string, limit int64) ([]byte, os.FileMode, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ELOOP) {
		return nil, 0, errUnsafeParent
	}
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !trustedJoinFile(info) {
		return nil, 0, errUnsafeParent
	}
	if info.Size() > limit {
		return nil, 0, errJoinBackupTooLarge
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		clear(raw)
		return nil, 0, err
	}
	if int64(len(raw)) > limit {
		clear(raw)
		return nil, 0, errJoinBackupTooLarge
	}
	return raw, info.Mode().Perm(), nil
}

func joinCASubset(existing, incoming []byte) bool {
	parse := func(raw []byte) map[string]struct{} {
		certs := make(map[string]struct{})
		for len(bytes.TrimSpace(raw)) > 0 {
			block, rest := pem.Decode(raw)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil || !cert.IsCA {
				return nil
			}
			certs[string(cert.Raw)] = struct{}{}
			raw = rest
		}
		return certs
	}
	old, next := parse(existing), parse(incoming)
	for der := range next {
		if _, ok := old[der]; !ok {
			return false
		}
	}
	return len(next) != 0
}

func planJoinSecretsKey(opts clusterJoinOptions, incoming []byte) (action, code string) {
	path := filepath.Join(opts.dir, bundledSecretsKey)
	// Check custody first; explicit replacement is never permission to follow a
	// link or to replace a foreign-owned file.
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "installed", ""
	}
	if err != nil || !trustedJoinFile(info) {
		return "", "untrusted_target_parent"
	}
	if info.Size() > store.SecretsKeyFileLimit {
		return "", "oversized_existing_secrets_key"
	}
	current, err := server.ReadPrivateSecretsKey(path)
	defer clear(current)
	if err == nil && subtle.ConstantTimeCompare(current, incoming) == 1 {
		return "unchanged", ""
	}
	if opts.dryRun || opts.replaceSecretsKey {
		return "replaced", ""
	}
	if err != nil {
		return "replaced", "invalid_existing_secrets_key"
	}
	return "replaced", "secrets_key_mismatch"
}

// applyJoinUpdate backs up everything before modifying the deployment and
// restores only changed paths if a write or the post-write self-check fails.
func applyJoinUpdate(dir, role, keyAction string, names []string, files map[string][]byte, modes map[string]os.FileMode, selfCheck func() error) (string, int) {
	type backup struct {
		name, dest string
		mode       os.FileMode
		data       []byte
		existed    bool
	}
	backups := make([]backup, 0, len(names))
	defer func() {
		for _, b := range backups {
			clear(b.data)
		}
	}()
	for _, name := range names {
		dest := filepath.Join(dir, name)
		limit := int64(maxBundleEntryBytes)
		if name == bundledSecretsKey {
			switch keyAction {
			case "unchanged":
				continue
			case "installed":
				backups = append(backups, backup{name: name, dest: dest})
				continue
			}
			limit = store.SecretsKeyFileLimit
		}
		raw, mode, err := readJoinBackup(dest, limit)
		switch {
		case err == nil, errors.Is(err, os.ErrNotExist):
			backups = append(backups, backup{name, dest, mode, raw, err == nil})
		case errors.Is(err, errUnsafeParent):
			return "untrusted_target_parent", 2
		case name == bundledSecretsKey && errors.Is(err, errJoinBackupTooLarge):
			return "oversized_existing_secrets_key", 2
		default:
			return "read_failed", 1
		}
	}

	var created []string
	written := 0
	rollback := func(code string, exit int) (string, int) {
		failed := false
		remove := func(path string) {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				failed = true
			}
		}
		for i := written - 1; i >= 0; i-- {
			b := backups[i]
			if !b.existed {
				remove(b.dest)
			} else if err := writeAtomicFile(b.dest, b.data, b.mode); err != nil {
				failed = true
			}
		}
		for i := len(created) - 1; i >= 0; i-- {
			path := created[i]
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				// A concurrent publisher can populate a newly created data directory.
				// Its key is not ours to remove.
				if code != "secrets_key_mismatch" || path != filepath.Join(dir, "data") || !errors.Is(err, unix.ENOTEMPTY) {
					failed = true
				}
			}
		}
		if failed {
			return "update_rollback_failed", 1
		}
		return code, exit
	}
	for _, sub := range privateJoinSubdirs(role) {
		path := filepath.Join(dir, sub)
		if _, err := os.Lstat(path); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return rollback("join_dir_failed", 1)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			return rollback("join_dir_failed", 1)
		}
		created = append(created, path)
		if err := os.Chmod(path, 0700); err != nil {
			return rollback("join_dir_failed", 1)
		}
	}
	for _, b := range backups {
		if b.name == bundledSecretsKey && keyAction == "installed" {
			published, err := store.PublishSecretsKeyFile(filepath.Dir(b.dest), files[b.name])
			if published {
				written++
			}
			if errors.Is(err, os.ErrExist) {
				return rollback("secrets_key_mismatch", 2)
			}
			if err != nil {
				return rollback("write_failed", 1)
			}
		} else {
			if err := writeAtomicFile(b.dest, files[b.name], modes[b.name]); err != nil {
				return rollback("write_failed", 1)
			}
			written++
		}
	}
	if err := selfCheck(); err != nil {
		return rollback("self_check_failed", 1)
	}
	return "", 0
}
