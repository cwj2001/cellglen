package cli

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/server"
)

const (
	// Keep signing material out of the store's initially unbound dataDir.
	bundledStreamSigningKey = "tls/stream-signing.key"
	streamLKGSubdir         = "state/lkg"
	streamIdentityLKGFile   = "identity-lkg.json"
)

func streamSignerID(cfg server.Config) string {
	if cfg.StreamSigningKeyID == "" {
		return controlstreams.DefaultSignerKeyID
	}
	return cfg.StreamSigningKeyID
}

func streamVerificationKeys(cfg server.Config, seed []byte) (map[string]string, error) {
	if cfg.StreamSigningKeyFile == "" {
		if cfg.StreamSigningKeyID != "" || len(cfg.PreviousStreamVerifyKeys) != 0 {
			return nil, errors.New("stream signer configuration requires a signing key file")
		}
		return nil, nil
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid bundled stream signing seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	keys, err := controlstreams.SignerVerifyKeys(streamSignerID(cfg), key.Public().(ed25519.PublicKey), cfg.PreviousStreamVerifyKeys)
	if err != nil {
		return nil, err
	}
	roles := controlstreams.Controllers(cfg.ControllerIdentity, cfg.ControllerIdentities)
	if !controlstreams.AllowsName(roles, cfg.ControllerIdentity) {
		return nil, errors.New("controller certificate identity is not allowed by stream roles")
	}
	if err := controlstreams.ValidateBootstrap(cfg.ControlPlaneURLs, roles, keys); err != nil {
		return nil, err
	}
	return keys, nil
}

// loadClusterStreamSigning reads only the configured signing key, never the
// vault key or an aliased path. The caller owns and clears the returned seed.
func loadClusterStreamSigning(cfg server.Config) ([]byte, map[string]string, error) {
	var seed []byte
	if name := cfg.StreamSigningKeyFile; name != "" {
		if !isCanonicalAbs(name) || name == filepath.Join(cfg.DataDir, "secrets.key") ||
			name == cfg.SecretsKeyFile || name == cfg.PostgresDSNFile ||
			cfg.TLS == nil || name == cfg.TLS.KeyFile {
			return nil, nil, errors.New("invalid stream signing key path")
		}
		topology := controlstreams.IdentityTopologySnapshot{
			ControlPlaneURLs:      cfg.ControlPlaneURLs,
			ControllerIdentities:  controlstreams.Controllers(cfg.ControllerIdentity, cfg.ControllerIdentities),
			DataGatewayIdentities: cfg.DataGatewayIdentities,
			MetricsIdentity:       cfg.MetricsIdentity,
			RevokedSerials:        cfg.RevokedSerials,
		}
		if err := topology.ValidateRoles(); err != nil {
			return nil, nil, err
		}
		// The seed reader pins and validates the file itself. Reject aliased or
		// untrusted parent directories before allowing the configured read.
		for dir := filepath.Dir(name); ; dir = filepath.Dir(dir) {
			info, err := os.Lstat(dir)
			if err != nil || !info.IsDir() || !trustedClusterAncestor(info) {
				return nil, nil, errors.New("unsafe stream signing key directory")
			}
			if dir == "/" {
				break
			}
		}
		var err error
		seed, err = server.ReadStreamSigningSeed(name)
		if err != nil {
			clear(seed)
			return nil, nil, errors.New("cannot read the private Ed25519 signing seed")
		}
	}
	keys, err := streamVerificationKeys(cfg, seed)
	if err != nil {
		clear(seed)
		return nil, nil, err
	}
	return seed, keys, nil
}

func trustedClusterAncestor(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || st.Uid == uint32(os.Geteuid())) &&
		(info.Mode().Perm()&0022 == 0 || info.Mode()&os.ModeSticky != 0)
}

// A verifier rollout needs a shared id/key pair and must not reuse an old id
// for a different key. Once the bridge is installed, old IDs can be retired.
func retainsStreamTrust(existing, incoming map[string]string) bool {
	if len(existing) == 0 {
		return true
	}
	overlap := false
	for id, public := range existing {
		if next, ok := incoming[id]; ok {
			if public != next {
				return false
			}
			overlap = true
		}
	}
	return overlap
}
