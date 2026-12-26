package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/sys/unix"
)

const (
	MaxSpawnDepth          = 4
	MaxSpawnChildrenLimit  = 64
	MaxSpawnTreeSandboxes  = 128
	spawnTokenPrefix       = "cg_spawn_v1."
	spawnTokenHeader       = "X-CellGlen-Spawn-Token"
	spawnMetadataPrefix    = "cellglen.spawn."
	spawnParentMetadata    = spawnMetadataPrefix + "parentID"
	spawnRootMetadata      = spawnMetadataPrefix + "rootID"
	spawnChildMetadata     = spawnMetadataPrefix + "childID"
	maxSpawnClaimBytes     = 32 << 10
	maxSpawnTemplateGrants = 64
)

type SpawnCapabilityClaims struct {
	Version          int            `json:"v"`
	CapabilityID     string         `json:"jti"`
	ParentID         string         `json:"parentID"`
	RootID           string         `json:"rootID"`
	RemainingDepth   int            `json:"remainingDepth"`
	MaxChildren      int            `json:"maxChildren"`
	ParentExpiresAt  time.Time      `json:"parentExpiresAt"`
	AllowedTemplates []string       `json:"allowedTemplates"`
	NetworkCeiling   egress.Ceiling `json:"networkCeiling"`
	IssuedAt         time.Time      `json:"iat"`
}

type spawnCapabilityKeys struct {
	current  [sha256.Size]byte
	previous *[sha256.Size]byte
}

var errInvalidSpawnToken = errors.New("invalid spawn capability")

func loadSpawnCapabilityKeys(current, previous string) (*spawnCapabilityKeys, error) {
	if current == "" {
		if previous != "" {
			return nil, errors.New("previousSpawnCapabilityKeyFile requires spawnCapabilityKeyFile")
		}
		return nil, nil
	}
	key, err := readSpawnKey(current)
	if err != nil {
		return nil, fmt.Errorf("spawnCapabilityKeyFile: %w", err)
	}
	keys := &spawnCapabilityKeys{current: key}
	clear(key[:])
	if previous != "" {
		key, err := readSpawnKey(previous)
		if err != nil {
			clear(keys.current[:])
			return nil, fmt.Errorf("previousSpawnCapabilityKeyFile: %w", err)
		}
		keys.previous = &key
	}
	return keys, nil
}

func readSpawnKey(path string) ([sha256.Size]byte, error) {
	var key [sha256.Size]byte
	// O_NOFOLLOW and fstat validate the same file descriptor we read, not a
	// separate path lookup; O_NONBLOCK prevents opening a FIFO from blocking.
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return key, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return key, err
	}
	if info.Mode() != 0600 || info.Size() != int64(len(key)) {
		return key, errors.New("expected a 0600 regular file containing exactly 32 raw bytes")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return key, errors.New("expected a singly linked file owned by the effective user")
	}
	if _, err := io.ReadFull(file, key[:]); err != nil {
		clear(key[:])
		return key, err
	}
	var extra [1]byte
	if _, err := file.Read(extra[:]); err != io.EOF {
		clear(key[:])
		return key, errors.New("expected exactly 32 raw bytes")
	}
	return key, nil
}

func spawnMAC(key *[sha256.Size]byte, payload []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(spawnTokenPrefix))
	mac.Write(payload)
	return mac.Sum(nil)
}

func (k *spawnCapabilityKeys) sign(claims SpawnCapabilityClaims) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil || len(payload) > maxSpawnClaimBytes {
		return "", errInvalidSpawnToken
	}
	return spawnTokenPrefix + base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(spawnMAC(&k.current, payload)), nil
}

func (k *spawnCapabilityKeys) verify(token string, now time.Time) (SpawnCapabilityClaims, error) {
	if k == nil {
		return SpawnCapabilityClaims{}, errInvalidSpawnToken
	}
	encoded, ok := strings.CutPrefix(token, spawnTokenPrefix)
	if !ok {
		return SpawnCapabilityClaims{}, errInvalidSpawnToken
	}
	payload64, signature64, ok := strings.Cut(encoded, ".")
	if !ok || len(signature64) != base64.RawURLEncoding.EncodedLen(sha256.Size) || len(payload64) > base64.RawURLEncoding.EncodedLen(maxSpawnClaimBytes) || strings.ContainsAny(encoded, "\r\n") {
		return SpawnCapabilityClaims{}, errInvalidSpawnToken
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(payload64)
	if err != nil {
		return SpawnCapabilityClaims{}, errInvalidSpawnToken
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(signature64)
	if err != nil {
		return SpawnCapabilityClaims{}, errInvalidSpawnToken
	}
	valid := hmac.Equal(signature, spawnMAC(&k.current, payload))
	if k.previous != nil {
		previous := hmac.Equal(signature, spawnMAC(k.previous, payload))
		valid = valid || previous
	}
	if !valid {
		return SpawnCapabilityClaims{}, errInvalidSpawnToken
	}
	var claims SpawnCapabilityClaims
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Version != 1 ||
		!identifier.MatchString(claims.CapabilityID) || !identifier.MatchString(claims.ParentID) || !identifier.MatchString(claims.RootID) ||
		claims.RemainingDepth < 1 || claims.RemainingDepth > MaxSpawnDepth || claims.MaxChildren < 1 || claims.MaxChildren > MaxSpawnChildrenLimit ||
		claims.IssuedAt.IsZero() || !claims.ParentExpiresAt.After(claims.IssuedAt) || !now.Before(claims.ParentExpiresAt) || !validSpawnTemplates(claims.AllowedTemplates) {
		return SpawnCapabilityClaims{}, errInvalidSpawnToken
	}
	// Byte-for-byte round trip rejects duplicate, unknown, or alternate names
	// and noncanonical encodings even if signed by a peer controller.
	canonical, err := json.Marshal(claims)
	if err != nil || !bytes.Equal(canonical, payload) {
		return SpawnCapabilityClaims{}, errInvalidSpawnToken
	}
	return claims, nil
}

func validSpawnTemplates(templates []string) bool {
	if len(templates) > maxSpawnTemplateGrants {
		return false
	}
	for _, template := range templates {
		if !identifier.MatchString(template) {
			return false
		}
	}
	return true
}

func (k *spawnCapabilityKeys) mint(options spawnCapabilityOptions, parentID, rootID string, expiry, now time.Time) (string, error) {
	return k.sign(SpawnCapabilityClaims{
		Version: 1, CapabilityID: rand.Text(), ParentID: parentID, RootID: rootID,
		RemainingDepth: options.Depth, MaxChildren: options.MaxChildren, ParentExpiresAt: expiry.UTC(),
		AllowedTemplates: options.AllowedTemplates, NetworkCeiling: options.NetworkCeiling, IssuedAt: now.UTC(),
	})
}
