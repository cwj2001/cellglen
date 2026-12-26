package egressbroker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/cwj2001/cellglen/internal/keyring"
)

// RulesEnvelopeKeySize is the required AES-256 key length in bytes.
const RulesEnvelopeKeySize = keyring.KeySize

const (
	rulesEnvelopeVersion byte = 0x01
	// The suspension journal bounds the entire v1 envelope, including version,
	// standard GCM nonce and authentication tag.
	maxRulesEnvelopeBytes  = 64 << 10
	maxRulesPlaintextBytes = maxRulesEnvelopeBytes - 1 - 12 - 16
	// MaxRulesEnvelopeBytes adds only bounded key-ID framing to the legacy limit.
	MaxRulesEnvelopeBytes = maxRulesEnvelopeBytes - 1 + keyring.MaxHeaderSize
)

var errRulesTooLarge = errors.New("dynamic network rules exceed the sealed envelope limit")

// Admission and sealing must measure the same canonical JSON, including base64 values.
func prepareDynamicRoutes(routes []DynamicRoute) ([]DynamicRoute, []byte, error) {
	canonical, err := normalizeDynamicRoutes(routes)
	if err != nil {
		return nil, nil, err
	}
	plaintext, err := json.Marshal(canonical)
	if err != nil || len(plaintext) > maxRulesPlaintextBytes {
		clear(plaintext)
		ClearDynamicRoutes(canonical)
		return nil, nil, errRulesTooLarge
	}
	return canonical, plaintext, nil
}

func rulesEnvelopeParams(key []byte, clusterID, sandboxID string) (cipher.AEAD, []byte, error) {
	if len(key) != RulesEnvelopeKeySize {
		return nil, nil, errors.New("dynamic rules envelope: invalid key length")
	}
	if clusterID == "" || sandboxID == "" {
		return nil, nil, errors.New("dynamic rules envelope: missing cluster or sandbox ID")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, errors.New("dynamic rules envelope: AES setup failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, errors.New("dynamic rules envelope: GCM setup failed")
	}

	return gcm, rulesEnvelopeAAD(clusterID, sandboxID), nil
}

func rulesEnvelopeAAD(clusterID, sandboxID string) []byte {
	const label = "cellglen/egress-rules"
	aad := make([]byte, 0, len(label)+1+2*8+len(clusterID)+len(sandboxID))
	aad = append(aad, label...)
	aad = append(aad, rulesEnvelopeVersion)
	for _, id := range []string{clusterID, sandboxID} {
		aad = binary.BigEndian.AppendUint64(aad, uint64(len(id)))
		aad = append(aad, id...)
	}
	return aad
}

// SealDynamicRoutes encrypts canonical routes for one sandbox in a cluster.
func SealDynamicRoutes(key []byte, clusterID, sandboxID string, routes []DynamicRoute) ([]byte, error) {
	gcm, aad, err := rulesEnvelopeParams(key, clusterID, sandboxID)
	if err != nil {
		return nil, err
	}
	canonical, plaintext, err := prepareDynamicRoutes(routes)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: invalid routes")
	}
	ClearDynamicRoutes(canonical)
	defer clear(plaintext)

	headerSize := 1 + gcm.NonceSize()
	envelope := make([]byte, headerSize, headerSize+len(plaintext)+gcm.Overhead())
	envelope[0] = rulesEnvelopeVersion
	nonce := envelope[1:]
	rand.Read(nonce)
	return gcm.Seal(envelope, nonce, plaintext, aad), nil
}

// OpenDynamicRoutes authenticates an envelope and returns caller-owned canonical routes.
func OpenDynamicRoutes(key []byte, clusterID, sandboxID string, envelope []byte) ([]DynamicRoute, error) {
	gcm, aad, err := rulesEnvelopeParams(key, clusterID, sandboxID)
	if err != nil {
		return nil, err
	}
	headerSize := 1 + gcm.NonceSize()
	if len(envelope) < headerSize+gcm.Overhead() || len(envelope) > maxRulesEnvelopeBytes || envelope[0] != rulesEnvelopeVersion {
		return nil, errors.New("dynamic rules envelope: invalid format")
	}
	plaintext, err := gcm.Open(nil, envelope[1:headerSize], envelope[headerSize:], aad)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: authentication failed")
	}
	return decodeDynamicRoutes(plaintext)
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
	ClearDynamicRoutes(canonical)
	defer clear(plaintext)
	return ring.SealWithLegacyPrefix(plaintext, rulesEnvelopeAAD(clusterID, sandboxID), []byte{rulesEnvelopeVersion})
}

// OpenDynamicRoutesWithKeyring reads both legacy and labeled envelopes.
func OpenDynamicRoutesWithKeyring(ring *keyring.Ring, clusterID, sandboxID string, envelope []byte) ([]DynamicRoute, error) {
	if ring == nil || clusterID == "" || sandboxID == "" || len(envelope) == 0 || len(envelope) > MaxRulesEnvelopeBytes {
		return nil, errors.New("dynamic rules envelope: invalid parameters or format")
	}
	aad := rulesEnvelopeAAD(clusterID, sandboxID)
	var plaintext []byte
	var err error
	if envelope[0] == rulesEnvelopeVersion {
		if len(envelope) > maxRulesEnvelopeBytes {
			return nil, errRulesTooLarge
		}
		plaintext, err = ring.OpenLegacy(envelope[1:], aad)
	} else {
		plaintext, _, err = ring.OpenLabeled(envelope, aad)
	}
	if err != nil {
		return nil, errors.New("dynamic rules envelope: authentication failed")
	}
	return decodeDynamicRoutes(plaintext)
}

func decodeDynamicRoutes(plaintext []byte) ([]DynamicRoute, error) {
	if len(plaintext) > maxRulesPlaintextBytes {
		clear(plaintext)
		return nil, errRulesTooLarge
	}
	var decoded []DynamicRoute
	err := json.Unmarshal(plaintext, &decoded)
	clear(plaintext)
	defer ClearDynamicRoutes(decoded)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: decoding failed")
	}
	canonical, err := ValidateDynamicRoutes(decoded)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: invalid routes")
	}
	return canonical, nil
}
