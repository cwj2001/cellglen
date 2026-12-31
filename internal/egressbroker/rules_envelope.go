package egressbroker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/keyring"
)

// RulesEnvelopeKeySize is the required AES-256 key length in bytes.
const RulesEnvelopeKeySize = keyring.KeySize

const (
	rulesEnvelopeVersionV1 byte = 0x01
	rulesEnvelopeVersionV2 byte = 0x02
	// The suspension journal bounds the entire legacy envelope, including version,
	// standard GCM nonce and authentication tag.
	maxRulesEnvelopeBytes  = 64 << 10
	maxRulesPlaintextBytes = maxRulesEnvelopeBytes - 1 - 12 - 16
	// MaxRulesEnvelopeBytes adds only bounded key-ID framing to the legacy limit.
	MaxRulesEnvelopeBytes = maxRulesEnvelopeBytes - 1 + keyring.MaxHeaderSize
)

var errRulesTooLarge = errors.New("dynamic network rules exceed the sealed envelope limit")

// Admission and sealing must measure the same canonical JSON, including base64 values.
// The canonical routes borrow secrets from routes; callers own the returned plaintext.
func prepareDynamicRoutes(routes []DynamicRoute) ([]DynamicRoute, []byte, error) {
	canonical, err := normalizeDynamicRoutes(routes)
	if err != nil {
		return nil, nil, err
	}
	plaintext, err := json.Marshal(canonical)
	if err != nil || len(plaintext) > maxRulesPlaintextBytes {
		clear(plaintext)
		return nil, nil, errRulesTooLarge
	}
	return canonical, plaintext, nil
}

func rulesEnvelopeCipher(key []byte, clusterID, sandboxID string) (cipher.AEAD, error) {
	if len(key) != RulesEnvelopeKeySize {
		return nil, errors.New("dynamic rules envelope: invalid key length")
	}
	if clusterID == "" || sandboxID == "" {
		return nil, errors.New("dynamic rules envelope: missing cluster or sandbox ID")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: AES setup failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: GCM setup failed")
	}

	return gcm, nil
}

func rulesEnvelopeVersionFor(routes []DynamicRoute) byte {
	if HasSubstitutions(routes) {
		return rulesEnvelopeVersionV2
	}
	return rulesEnvelopeVersionV1
}

func rulesEnvelopeAAD(version byte, clusterID, sandboxID string) []byte {
	const label = "cellglen/egress-rules"
	aad := make([]byte, 0, len(label)+1+2*8+len(clusterID)+len(sandboxID))
	aad = append(aad, label...)
	aad = append(aad, version)
	for _, id := range []string{clusterID, sandboxID} {
		aad = binary.BigEndian.AppendUint64(aad, uint64(len(id)))
		aad = append(aad, id...)
	}
	return aad
}

// SealDynamicRoutes encrypts canonical routes for one sandbox in a cluster.
func SealDynamicRoutes(key []byte, clusterID, sandboxID string, routes []DynamicRoute) ([]byte, error) {
	gcm, err := rulesEnvelopeCipher(key, clusterID, sandboxID)
	if err != nil {
		return nil, err
	}
	canonical, plaintext, err := prepareDynamicRoutes(routes)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: invalid routes")
	}
	defer clear(plaintext)

	version := rulesEnvelopeVersionFor(canonical)
	aad := rulesEnvelopeAAD(version, clusterID, sandboxID)
	headerSize := 1 + gcm.NonceSize()
	envelope := make([]byte, headerSize, headerSize+len(plaintext)+gcm.Overhead())
	envelope[0] = version
	nonce := envelope[1:]
	rand.Read(nonce)
	return gcm.Seal(envelope, nonce, plaintext, aad), nil
}

// OpenDynamicRoutes authenticates an envelope and returns caller-owned canonical routes.
func OpenDynamicRoutes(key []byte, clusterID, sandboxID string, envelope []byte) ([]DynamicRoute, error) {
	gcm, err := rulesEnvelopeCipher(key, clusterID, sandboxID)
	if err != nil {
		return nil, err
	}
	headerSize := 1 + gcm.NonceSize()
	if len(envelope) < headerSize+gcm.Overhead() || len(envelope) > maxRulesEnvelopeBytes {
		return nil, errors.New("dynamic rules envelope: invalid format")
	}
	version := envelope[0]
	if version != rulesEnvelopeVersionV2 && version != rulesEnvelopeVersionV1 {
		return nil, errors.New("dynamic rules envelope: invalid format")
	}
	return openRulesEnvelope(clusterID, sandboxID, version, func(aad []byte) ([]byte, error) {
		return gcm.Open(nil, envelope[1:headerSize], envelope[headerSize:], aad)
	})
}

// SealDynamicRoutesWithKeyring encrypts using the active key, keeping legacy
// single-key writers compatible with nodes running older binaries.
func SealDynamicRoutesWithKeyring(ring *keyring.Ring, clusterID, sandboxID string, routes []DynamicRoute) ([]byte, error) {
	if ring == nil || clusterID == "" || sandboxID == "" {
		return nil, errors.New("dynamic rules envelope: missing keyring, cluster or sandbox ID")
	}
	canonical, plaintext, err := prepareDynamicRoutes(routes)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: invalid routes")
	}
	defer clear(plaintext)
	version := rulesEnvelopeVersionFor(canonical)
	return ring.SealWithLegacyPrefix(plaintext, rulesEnvelopeAAD(version, clusterID, sandboxID), []byte{version})
}

// OpenDynamicRoutesWithKeyring reads both legacy and labeled envelopes.
func OpenDynamicRoutesWithKeyring(ring *keyring.Ring, clusterID, sandboxID string, envelope []byte) ([]DynamicRoute, error) {
	if ring == nil || clusterID == "" || sandboxID == "" || len(envelope) == 0 || len(envelope) > MaxRulesEnvelopeBytes {
		return nil, errors.New("dynamic rules envelope: invalid parameters or format")
	}
	if version := envelope[0]; version == rulesEnvelopeVersionV2 || version == rulesEnvelopeVersionV1 {
		if len(envelope) > maxRulesEnvelopeBytes {
			return nil, errRulesTooLarge
		}
		return openRulesEnvelope(clusterID, sandboxID, version, func(aad []byte) ([]byte, error) {
			return ring.OpenLegacy(envelope[1:], aad)
		})
	}
	return openRulesEnvelope(clusterID, sandboxID, 0, func(aad []byte) ([]byte, error) {
		plaintext, _, err := ring.OpenLabeled(envelope, aad)
		return plaintext, err
	})
}

// Only authentication failure permits fallback. Labeled envelopes have no
// version prefix; where present, it must agree with the authenticated version.
func openRulesEnvelope(clusterID, sandboxID string, prefix byte, open func([]byte) ([]byte, error)) ([]DynamicRoute, error) {
	for _, version := range [...]byte{rulesEnvelopeVersionV2, rulesEnvelopeVersionV1} {
		plaintext, err := open(rulesEnvelopeAAD(version, clusterID, sandboxID))
		if err != nil {
			continue
		}
		if prefix != 0 && prefix != version {
			clear(plaintext)
			break
		}
		return decodeDynamicRoutes(plaintext, version)
	}
	return nil, errors.New("dynamic rules envelope: authentication failed")
}

func decodeDynamicRoutes(plaintext []byte, version byte) (_ []DynamicRoute, err error) {
	if len(plaintext) > maxRulesPlaintextBytes {
		clear(plaintext)
		return nil, errRulesTooLarge
	}
	if !utf8.Valid(plaintext) {
		clear(plaintext)
		return nil, errors.New("dynamic rules envelope: decoding failed")
	}
	var decoded []DynamicRoute
	defer func() {
		if err != nil {
			ClearDynamicRoutes(decoded)
		}
	}()
	err = json.Unmarshal(plaintext, &decoded)
	clear(plaintext)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: decoding failed")
	}
	if version == rulesEnvelopeVersionV1 && HasSubstitutions(decoded) {
		return nil, errors.New("dynamic rules envelope: substitutions require version 2")
	}
	canonical, canonicalJSON, err := prepareDynamicRoutes(decoded)
	clear(canonicalJSON)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: invalid routes")
	}
	// The validated routes take ownership of the decoded secret buffers.
	return canonical, nil
}
