// Package keyring reads private AES-256 keysets and encodes versioned envelopes.
package keyring

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
)

const (
	KeySize     = 32
	FileLimit   = 8192
	maxKeys     = 32
	maxKeyIDLen = 64
	magic       = "CGKR1:"
	nonceSize   = 12
	tagSize     = 16
	// MaxHeaderSize bounds the additional labeled framing over legacy AES-GCM.
	MaxHeaderSize = len(magic) + 2 + 2 + maxKeyIDLen
)

var (
	errFormat   = errors.New("invalid keyring: expected an activeKeyId and an object of named AES-256 hex keys")
	errEnvelope = errors.New("invalid or unauthenticated keyring envelope")
)

// Ring owns key bytes. Clear may only be called when no users remain.
// The zero value is not usable. Read and write operations do not mutate the ring.
type Ring struct {
	active string
	keys   map[string]*entry
	legacy bool
}

type entry struct {
	raw  [KeySize]byte
	aead cipher.AEAD
}

// Legacy constructs a single-key ring that emits the old, unlabeled format so
// upgraded binaries can still share data with older binaries during rollout.
func Legacy(key []byte) (*Ring, error) {
	if len(key) != KeySize {
		return nil, errors.New("invalid AES-256 key length")
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	k := &entry{aead: aead}
	copy(k.raw[:], key)
	return &Ring{active: "legacy", keys: map[string]*entry{"legacy": k}, legacy: true}, nil
}

func (r *Ring) Clone() *Ring {
	if r == nil {
		return nil
	}
	next := &Ring{active: r.active, keys: make(map[string]*entry, len(r.keys)), legacy: r.legacy}
	for id, key := range r.keys {
		next.keys[id] = new(*key)
	}
	return next
}

func (r *Ring) Clear() {
	if r != nil {
		for _, key := range r.keys {
			clear(key.raw[:])
			key.aead = nil
		}
		clear(r.keys)
		r.active = ""
	}
}

// Equal compares encryption and decryption behavior, not file formatting.
func (r *Ring) Equal(other *Ring) bool {
	if r == nil || other == nil || r.active != other.active || r.legacy != other.legacy || len(r.keys) != len(other.keys) {
		return false
	}
	equal := 1
	for id, k := range r.keys {
		if next := other.keys[id]; next != nil {
			equal &= subtle.ConstantTimeCompare(k.raw[:], next.raw[:])
		} else {
			equal = 0
		}
	}
	return equal == 1
}

func validID(s string) bool {
	if len(s) == 0 || len(s) > maxKeyIDLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Parse accepts raw or hex single-key files, or a strict JSON keyring. The
// caller selects its existing whitespace and size rules for legacy hex files.
func Parse(raw []byte, trimLegacy func([]byte) []byte, legacyLimit int) (*Ring, error) {
	if len(raw) == KeySize {
		return Legacy(raw)
	}
	if len(raw) <= legacyLimit {
		text := trimLegacy(raw)
		if len(text) == 2*KeySize {
			var k [KeySize]byte
			defer clear(k[:])
			if _, err := hex.Decode(k[:], text); err == nil {
				return Legacy(k[:])
			}
		}
	}
	if len(raw) > FileLimit || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return nil, errFormat
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errFormat
	}
	r := &Ring{}
	keep := false
	defer func() {
		if !keep {
			r.Clear()
		}
	}()
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, errFormat
		}
		switch t {
		case "activeKeyId":
			if r.active != "" {
				return nil, errFormat
			}
			if r.active, err = stringToken(d); err != nil || !validID(r.active) {
				return nil, errFormat
			}
		case "keys":
			if r.keys != nil {
				return nil, errFormat
			}
			if err := r.parseKeys(d); err != nil {
				return nil, err
			}
		default:
			return nil, errFormat
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') || r.keys[r.active] == nil {
		return nil, errFormat
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errFormat
	}
	keep = true
	return r, nil
}

func stringToken(d *json.Decoder) (string, error) {
	t, err := d.Token()
	if s, ok := t.(string); err == nil && ok {
		return s, nil
	}
	return "", errFormat
}

func (r *Ring) parseKeys(d *json.Decoder) error {
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return errFormat
	}
	r.keys = make(map[string]*entry)
	for d.More() {
		id, err := stringToken(d)
		if err != nil || !validID(id) || r.keys[id] != nil || len(r.keys) == maxKeys {
			return errFormat
		}
		encoded, err := stringToken(d)
		if err != nil || len(encoded) != 2*KeySize {
			return errFormat
		}
		key := new(entry)
		r.keys[id] = key
		if _, err := hex.Decode(key.raw[:], []byte(encoded)); err != nil {
			return errFormat
		}
		key.aead, err = gcm(key.raw[:])
		if err != nil {
			return err
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return errFormat
	}
	return nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, _ := aes.NewCipher(key) // The ring has validated the AES-256 key length.
	return cipher.NewGCM(block)
}

func (r *Ring) overhead() int {
	n := nonceSize + tagSize
	if !r.legacy {
		n += len(magic) + len(strconv.Itoa(len(r.active))) + 2 + len(r.active)
	}
	return n
}

// Seal binds both the labeled envelope header and the caller's associated data.
func (r *Ring) Seal(plaintext, aad []byte) ([]byte, error) {
	return r.SealWithLegacyPrefix(plaintext, aad, nil)
}

// SealWithLegacyPrefix preserves an enclosing legacy framing. The prefix is
// omitted for labeled envelopes; the caller binds the legacy framing via AAD.
func (r *Ring) SealWithLegacyPrefix(plaintext, aad, legacyPrefix []byte) ([]byte, error) {
	if r == nil || r.keys[r.active] == nil {
		return nil, errEnvelope
	}
	if !r.legacy {
		legacyPrefix = nil
	}
	buf := make([]byte, 0, len(legacyPrefix)+len(plaintext)+r.overhead())
	if r.legacy {
		buf = append(buf, legacyPrefix...)
	} else {
		buf = append(buf, magic...)
		buf = strconv.AppendInt(buf, int64(len(r.active)), 10)
		buf = append(buf, ':')
		buf = append(buf, r.active...)
		buf = append(buf, ':')
		aad = envelopeAAD(aad, buf)
	}
	headerLen := len(buf)
	buf = buf[:headerLen+nonceSize]
	nonce := buf[headerLen:]
	for {
		if _, err := rand.Read(nonce); err != nil {
			return nil, errors.New("envelope entropy unavailable")
		}
		// An unlabeled nonce must not be mistaken for the labeled framing.
		if !r.legacy || len(legacyPrefix) != 0 || !bytes.HasPrefix(nonce, []byte(magic)) {
			break
		}
	}
	return r.keys[r.active].aead.Seal(buf, nonce, plaintext, aad), nil
}

func envelopeAAD(aad, header []byte) []byte {
	buf := make([]byte, 0, len(header)+len(aad))
	return append(append(buf, header...), aad...)
}

func envelopeHeader(blob []byte) (id string, end int, ok bool) {
	raw := blob[len(magic):]
	i := bytes.IndexByte(raw, ':')
	if i < 1 || i > 2 || raw[0] == '0' {
		return "", 0, false
	}
	n := 0
	for _, c := range raw[:i] {
		if c < '0' || c > '9' {
			return "", 0, false
		}
		n = 10*n + int(c-'0')
	}
	s := i + 1
	if n == 0 || n > maxKeyIDLen || len(raw) <= s+n || raw[s+n] != ':' {
		return "", 0, false
	}
	id = string(raw[s : s+n])
	return id, len(magic) + s + n + 1, validID(id)
}

// Open authenticates the envelope. The returned boolean reports that it was
// already sealed using the configured write format and active key.
func (r *Ring) Open(blob, aad []byte) (plaintext []byte, current bool, err error) {
	if r == nil {
		return nil, false, errEnvelope
	}
	if !bytes.HasPrefix(blob, []byte(magic)) {
		plain, err := r.OpenLegacy(blob, aad)
		return plain, r.legacy && err == nil, err
	}
	return r.OpenLabeled(blob, aad)
}

// OpenLabeled authenticates only the versioned format, not bare GCM data.
func (r *Ring) OpenLabeled(blob, aad []byte) ([]byte, bool, error) {
	if r == nil || !bytes.HasPrefix(blob, []byte(magic)) {
		return nil, false, errEnvelope
	}
	id, end, ok := envelopeHeader(blob)
	if !ok || r.keys[id] == nil {
		return nil, false, errEnvelope
	}
	plain, err := open(r.keys[id], blob[end:], envelopeAAD(aad, blob[:end]))
	return plain, err == nil && !r.legacy && id == r.active, err
}

// OpenLegacy explicitly opens an envelope without a key header. Try the
// designated legacy key first, then the active key, then retained keys.
func (r *Ring) OpenLegacy(blob, aad []byte) ([]byte, error) {
	if r == nil || len(blob) < nonceSize+tagSize {
		return nil, errEnvelope
	}
	if k := r.keys["legacy"]; k != nil {
		if plain, err := open(k, blob, aad); err == nil {
			return plain, nil
		}
	}
	if r.active != "legacy" {
		if plain, err := open(r.keys[r.active], blob, aad); err == nil {
			return plain, nil
		}
	}
	for id, k := range r.keys {
		if id != "legacy" && id != r.active {
			if plain, err := open(k, blob, aad); err == nil {
				return plain, nil
			}
		}
	}
	return nil, errEnvelope
}

func open(k *entry, blob, aad []byte) ([]byte, error) {
	if k != nil && len(blob) >= nonceSize+tagSize {
		if plain, err := k.aead.Open(nil, blob[:nonceSize], blob[nonceSize:], aad); err == nil {
			return plain, nil
		}
	}
	return nil, errEnvelope
}
