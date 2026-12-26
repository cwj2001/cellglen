package cli

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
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
		return "use a bundle containing only trusted Cluster Role CAs, or use --allow-ca-rotation with a bridge bundle retaining a trusted CA"
	case "ca_rotation_audit_failed":
		return "unable to save the CA rotation audit receipt; verify that the deployment directory is writable"
	case "secrets_key_mismatch":
		return "replica vault key differs from the bundle; inspect with --update --dry-run and use --replace-secrets-key only if intended (existing vault records are not re-encrypted)"
	case "invalid_existing_secrets_key":
		return "restore the original private vault key or explicitly approve a safe replacement with --replace-secrets-key (existing vault records are not re-encrypted)"
	case "oversized_existing_secrets_key":
		return "the existing vault key is too large to back up safely; inspect it and move it to a secure location manually before retrying"
	case "invalid_stream_signing_key":
		return "check the signing key ID and configured 0600 Ed25519 seed file on the primary controller"
	case "invalid_existing_stream_signing_key":
		return "restore the existing private stream signing seed before updating"
	case "stream_signing_key_mismatch":
		return "use a new stream signer ID and retain the replica's active public key in previousStreamVerifyKeys when rotating"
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

func joinCAFingerprints(raw []byte) []string {
	certs, err := core.ParseTrustBundle(raw)
	if err != nil {
		return nil
	}
	fingerprints := make([]string, 0, len(certs))
	for _, cert := range certs {
		digest := sha256.Sum256(cert.Raw)
		fingerprints = append(fingerprints, hex.EncodeToString(digest[:]))
	}
	slices.Sort(fingerprints)
	return slices.Compact(fingerprints)
}

func joinCASubset(existing, incoming []byte) bool {
	old, next := joinCAFingerprints(existing), joinCAFingerprints(incoming)
	for _, digest := range next {
		if _, ok := slices.BinarySearch(old, digest); !ok {
			return false
		}
	}
	return len(next) != 0
}

type caRotationReceipt struct {
	ClusterID string    `json:"clusterId"`
	Role      string    `json:"role"`
	Identity  string    `json:"identity"`
	ActorUID  int       `json:"actorUid"`
	AppliedAt time.Time `json:"appliedAt"`
	Before    []string  `json:"beforeSha256"`
	After     []string  `json:"afterSha256"`

	oldFileSHA256 [sha256.Size]byte
	path          string
}

func (r *caRotationReceipt) plan(manifest bundleManifest, existing, incoming []byte) bool {
	r.Before, r.After = joinCAFingerprints(existing), joinCAFingerprints(incoming)
	overlap := false
	for _, digest := range r.After {
		if _, found := slices.BinarySearch(r.Before, digest); found {
			overlap = true
			break
		}
	}
	if !overlap {
		return false
	}
	r.ClusterID, r.Role = manifest.ClusterID, manifest.Role
	switch manifest.Role {
	case "controller":
		r.Identity = manifest.ControllerIdentity
	case "node-agent":
		r.Identity = manifest.NodeID
	case "data-gateway":
		r.Identity = manifest.GatewayIdentity
	}
	r.oldFileSHA256 = sha256.Sum256(existing)
	return true
}

func (r *caRotationReceipt) write(dir string) error {
	id, err := randomID()
	if err != nil {
		return err
	}
	r.ActorUID = os.Geteuid()
	r.AppliedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "ca-rotation-audit-"+id+".json")
	if err := writeAtomicFile(path, append(raw, '\n'), 0600); err != nil {
		return err
	}
	f, err := os.Open(dir)
	if err == nil {
		err = f.Sync()
		_ = f.Close()
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	r.path = path
	return nil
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
	raw, err := store.ReadPrivateSecretsKeyBytes(path)
	defer clear(raw)
	if err == nil {
		current, keyErr := store.ParseSecretsKeyring(raw)
		defer current.Clear()
		err = keyErr
		if err == nil {
			next, keyErr := store.ParseSecretsKeyring(incoming)
			defer next.Clear()
			if keyErr != nil {
				return "", "invalid_bundle_secrets_key"
			}
			if current.Equal(next) {
				return "unchanged", ""
			}
		}
	}
	if opts.dryRun || opts.replaceSecretsKey {
		return "replaced", ""
	}
	if err != nil {
		return "replaced", "invalid_existing_secrets_key"
	}
	return "replaced", "secrets_key_mismatch"
}

func planJoinControllerSigning(dir, configPath string, incoming server.Config, seed []byte) (action, code string) {
	existing, err := server.Load(configPath)
	if err != nil {
		return "", "update_target_uninitialized"
	}
	if existing.ClusterID != incoming.ClusterID || existing.ControllerIdentity != incoming.ControllerIdentity ||
		existing.DataDir != incoming.DataDir || existing.SecretsKeyFile != incoming.SecretsKeyFile ||
		existing.PostgresSchema != incoming.PostgresSchema ||
		(existing.StreamSigningKeyFile != "" && existing.StreamSigningKeyFile != incoming.StreamSigningKeyFile) {
		return "", "bundle_custody_mismatch"
	}
	if existing.StreamSigningKeyFile == "" {
		// An unconfigured file has no signer ID to anchor a rotation; do not
		// overwrite it or silently reclassify it as the cluster's signing key.
		if _, err := os.Lstat(filepath.Join(dir, bundledStreamSigningKey)); !errors.Is(err, os.ErrNotExist) {
			return "", "invalid_existing_stream_signing_key"
		}
		if seed != nil {
			return "installed", ""
		}
		return "", ""
	}
	currentSeed, currentKeys, err := loadClusterStreamSigning(existing)
	defer clear(currentSeed)
	if err != nil {
		return "", "invalid_existing_stream_signing_key"
	}
	nextKeys, err := streamVerificationKeys(incoming, seed)
	if err != nil {
		return "", "invalid_bundle_stream_signing_key"
	}
	oldID := streamSignerID(existing)
	if !retainsStreamTrust(currentKeys, nextKeys) || nextKeys[oldID] != currentKeys[oldID] {
		return "", "stream_signing_key_mismatch"
	}
	if subtle.ConstantTimeCompare(currentSeed, seed) == 1 {
		return "unchanged", ""
	}
	return "replaced", ""
}

// applyJoinUpdate backs up everything before modifying the deployment and
// restores only changed paths if a write or the post-write self-check fails.
func applyJoinUpdate(dir string, subdirs []string, keyAction, streamKeyAction string, names []string, files map[string][]byte, modes map[string]os.FileMode, rotation *caRotationReceipt, selfCheck func() error) (string, int) {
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
		if name == bundledStreamSigningKey {
			switch streamKeyAction {
			case "unchanged":
				continue
			case "installed":
				backups = append(backups, backup{name: name, dest: dest})
				continue
			}
		}
		raw, mode, err := readJoinBackup(dest, limit)
		if name == bundledStreamSigningKey && (err != nil || mode != 0600) {
			clear(raw)
			return "invalid_existing_stream_signing_key", 2
		}
		if rotation != nil && name == "tls/cluster-ca.crt" &&
			(err != nil || mode&0022 != 0 || sha256.Sum256(raw) != rotation.oldFileSHA256) {
			return "bundle_ca_mismatch", 2
		}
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
	for _, sub := range subdirs {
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
		} else if b.name == bundledStreamSigningKey && streamKeyAction == "installed" {
			err := writeAtomicFileWith(b.dest, files[b.name], modes[b.name], os.Link)
			if errors.Is(err, os.ErrExist) {
				return rollback("stream_signing_key_mismatch", 2)
			}
			if err != nil {
				return rollback("write_failed", 1)
			}
			written++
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
	if rotation != nil {
		if err := rotation.write(dir); err != nil {
			return rollback("ca_rotation_audit_failed", 1)
		}
	}
	return "", 0
}
