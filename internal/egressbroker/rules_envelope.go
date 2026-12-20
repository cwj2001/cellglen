package egressbroker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
)

// RulesEnvelopeKeySize is the required AES-256 key length in bytes.
const RulesEnvelopeKeySize = 32

const rulesEnvelopeVersion byte = 0x01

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

	const label = "cellglen/egress-rules"
	aad := make([]byte, 0, len(label)+1+2*8+len(clusterID)+len(sandboxID))
	aad = append(aad, label...)
	aad = append(aad, rulesEnvelopeVersion)
	for _, id := range []string{clusterID, sandboxID} {
		aad = binary.BigEndian.AppendUint64(aad, uint64(len(id)))
		aad = append(aad, id...)
	}
	return gcm, aad, nil
}

// SealDynamicRoutes encrypts canonical routes for one sandbox in a cluster.
func SealDynamicRoutes(key []byte, clusterID, sandboxID string, routes []DynamicRoute) ([]byte, error) {
	gcm, aad, err := rulesEnvelopeParams(key, clusterID, sandboxID)
	if err != nil {
		return nil, err
	}
	canonical, err := ValidateDynamicRoutes(routes)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: invalid routes")
	}
	plaintext, err := json.Marshal(canonical)
	ClearDynamicRoutes(canonical)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: encoding failed")
	}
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
	if len(envelope) < headerSize+gcm.Overhead() || envelope[0] != rulesEnvelopeVersion {
		return nil, errors.New("dynamic rules envelope: invalid format")
	}
	plaintext, err := gcm.Open(nil, envelope[1:headerSize], envelope[headerSize:], aad)
	if err != nil {
		return nil, errors.New("dynamic rules envelope: authentication failed")
	}
	var decoded []DynamicRoute
	err = json.Unmarshal(plaintext, &decoded)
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
