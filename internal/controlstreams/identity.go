package controlstreams

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultSignerKeyID     = "default"
	IdentitySnapshotTTL    = 5 * time.Minute
	MaxIdentitySnapshotTTL = time.Hour
	MaxClockSkew           = 30 * time.Second
)

var (
	ErrIdentitySnapshotNotYetValid = errors.New("identity snapshot issued in the future")
	ErrIdentitySnapshotExpired     = errors.New("identity snapshot expired")
)

var name = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$`)

func (r RoleIdentity) Matches(cert *x509.Certificate) bool {
	if cert == nil || r.NotAfter != 0 && r.NotAfter <= time.Now().Unix() {
		return false
	}
	if r.CommonName != "" && r.CommonName == cert.Subject.CommonName {
		return true
	}
	return r.SPIFFESAN != "" && slices.ContainsFunc(cert.URIs, func(u *url.URL) bool { return u.String() == r.SPIFFESAN })
}

func Matches(roles []RoleIdentity, cert *x509.Certificate) bool {
	return slices.ContainsFunc(roles, func(r RoleIdentity) bool { return r.Matches(cert) })
}

func AllowsName(roles []RoleIdentity, cn string) bool {
	return cn != "" && slices.ContainsFunc(roles, func(r RoleIdentity) bool {
		return (r.CommonName == cn || r.SPIFFESAN == cn) && (r.NotAfter == 0 || time.Now().Unix() < r.NotAfter)
	})
}

// Controllers keeps legacy single-CN deployments working without widening an
// explicit rotation set when a stale legacy name is still present in JSON.
func Controllers(legacy string, roles []RoleIdentity) []RoleIdentity {
	if len(roles) == 0 && legacy != "" {
		return []RoleIdentity{{CommonName: legacy}}
	}
	return roles
}

func (s IdentityTopologySnapshot) Revoked(cert *x509.Certificate) bool {
	if cert == nil {
		return true
	}
	if cert.SerialNumber == nil {
		return len(s.RevokedSerials) != 0
	}
	return slices.Contains(s.RevokedSerials, cert.SerialNumber.String())
}

func (s IdentityTopologySnapshot) ControllerMatches(cert *x509.Certificate) bool {
	if s.Revoked(cert) || !Matches(s.ControllerIdentities, cert) || Matches(s.DataGatewayIdentities, cert) || s.MetricsIdentity != nil && s.MetricsIdentity.Matches(cert) {
		return false
	}
	if _, fenced := s.FencedIncarnations[cert.Subject.CommonName]; fenced {
		return false
	}
	return !slices.ContainsFunc(s.NodeDirectory, func(n NodeDirectoryRow) bool { return cert.Subject.CommonName == n.Identity })
}

func ValidOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawPath != "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	return true
}

func ValidateBootstrap(urls []string, roles []RoleIdentity, keys map[string]string) error {
	if len(urls) == 0 || len(roles) == 0 {
		return errors.New("stream bootstrap requires HTTPS origins and controller roles")
	}
	if err := ValidateVerifyKeys(keys); err != nil {
		return err
	}
	return (IdentityTopologySnapshot{ControlPlaneURLs: urls, ControllerIdentities: roles}).ValidateRoles()
}

// ValidateVerifyKeys checks a complete local trust set, never a wire declaration.
func ValidateVerifyKeys(keys map[string]string) error {
	if len(keys) == 0 {
		return errors.New("missing stream verification keys")
	}
	return validateKeys(keys, nil)
}

func validateKeys(keys map[string]string, active ed25519.PublicKey) error {
	for id, value := range keys {
		key, err := base64.StdEncoding.DecodeString(value)
		if !name.MatchString(id) || err != nil || len(key) != ed25519.PublicKeySize {
			return errors.New("invalid stream verification key")
		}
		if bytes.Equal(key, active) {
			return errors.New("active stream key also listed as a previous signer")
		}
	}
	return nil
}

// ValidateSigner keeps the active ID unambiguous across a rotation.
func ValidateSigner(id string, previous map[string]string) error {
	if _, conflict := previous[id]; conflict || !name.MatchString(id) {
		return errors.New("invalid or overlapping stream signer ID")
	}
	return validateKeys(previous, nil)
}

// SignerVerifyKeys derives the local trust set for a controller or bundle.
// During an in-place rotation the configuration may arrive before the seed:
// never publish an old key under the new ID, making the head unverifiable.
func SignerVerifyKeys(id string, public ed25519.PublicKey, previous map[string]string) (map[string]string, error) {
	if _, conflict := previous[id]; conflict || !name.MatchString(id) || len(public) != ed25519.PublicKeySize {
		return nil, errors.New("invalid or overlapping stream signer")
	}
	if err := validateKeys(previous, public); err != nil {
		return nil, err
	}
	keys := make(map[string]string, len(previous)+1)
	for k, v := range previous {
		keys[k] = v
	}
	keys[id] = base64.StdEncoding.EncodeToString(public)
	return keys, nil
}

func (s IdentityTopologySnapshot) ValidateRoles() error {
	if len(s.ControlPlaneURLs) > 32 {
		return errors.New("too many controller endpoints")
	}
	for _, raw := range s.ControlPlaneURLs {
		if !ValidOrigin(raw) {
			return errors.New("invalid stream HTTPS origin")
		}
	}
	seen := make(map[string]bool)
	for id, inc := range s.FencedIncarnations {
		if !name.MatchString(id) || !name.MatchString(inc) {
			return errors.New("invalid fenced incarnation")
		}
		seen[id] = true
	}
	ids := make(map[string]bool, len(s.NodeDirectory))
	for _, n := range s.NodeDirectory {
		if !name.MatchString(n.NodeID) || !name.MatchString(n.Incarnation) || n.Identity != n.NodeID || !ValidOrigin(n.URL) || ids[n.NodeID] || s.FencedIncarnations[n.NodeID] == n.Incarnation {
			return errors.New("invalid, duplicate or fenced directory row")
		}
		ids[n.NodeID], seen[n.Identity] = true, true
	}
	check := func(r RoleIdentity) bool {
		if r.NotAfter < 0 || r.CommonName == "" && r.SPIFFESAN == "" {
			return false
		}
		if r.CommonName != "" {
			if !name.MatchString(r.CommonName) || seen[r.CommonName] {
				return false
			}
			seen[r.CommonName] = true
		}
		if r.SPIFFESAN != "" {
			u, err := url.Parse(r.SPIFFESAN)
			if err != nil || u.Scheme != "spiffe" || u.Hostname() == "" || u.Port() != "" || u.User != nil || u.Path == "" || u.Fragment != "" || u.RawQuery != "" || seen[r.SPIFFESAN] {
				return false
			}
			seen[r.SPIFFESAN] = true
		}
		return true
	}
	for _, roles := range [][]RoleIdentity{s.ControllerIdentities, s.DataGatewayIdentities} {
		for _, r := range roles {
			if !check(r) {
				return errors.New("invalid or overlapping stream roles")
			}
		}
	}
	if s.MetricsIdentity != nil && !check(*s.MetricsIdentity) {
		return errors.New("invalid metrics role")
	}
	for _, serial := range s.RevokedSerials {
		if serial == "" || len(serial) > 64 || strings.Trim(serial, "0123456789") != "" || serial[0] == '0' {
			return errors.New("invalid revoked certificate serial")
		}
	}
	return nil
}

func (s IdentityTopologySnapshot) signingBytes() ([]byte, error) {
	if s.SchemaVersion != 1 || s.ClusterID == "" || s.Revision == 0 || s.IssuedAt.IsZero() || !name.MatchString(s.SignerKeyID) {
		return nil, errors.New("invalid identity stream envelope")
	}
	if s.ExpiresAt != nil && (!s.ExpiresAt.After(s.IssuedAt) || s.ExpiresAt.Sub(s.IssuedAt) > MaxIdentitySnapshotTTL) {
		return nil, errors.New("invalid identity stream expiry")
	}
	if err := s.ValidateRoles(); err != nil {
		return nil, err
	}
	s.Signature = nil
	return json.Marshal(s)
}

func (s *IdentityTopologySnapshot) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("invalid stream signing key")
	}
	b, err := s.signingBytes()
	if err != nil {
		return err
	}
	s.Signature = ed25519.Sign(key, b)
	return nil
}

// Verify checks authenticity and structure without applying a freshness policy.
func (s IdentityTopologySnapshot) Verify(keys map[string]string, cluster string) error {
	key, err := base64.StdEncoding.DecodeString(keys[s.SignerKeyID])
	if s.ClusterID != cluster || err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("unknown stream signer or cluster")
	}
	b, err := s.signingBytes()
	if err != nil || !ed25519.Verify(key, b, s.Signature) {
		return errors.New("invalid identity stream signature")
	}
	return nil
}

// EffectiveExpiresAt falls back to the signed issuance time for legacy snapshots.
func (s IdentityTopologySnapshot) EffectiveExpiresAt(legacyTTL time.Duration) time.Time {
	if s.ExpiresAt != nil {
		return *s.ExpiresAt
	}
	return s.IssuedAt.Add(legacyTTL)
}

// VerifyFresh authenticates a network snapshot and checks its validity at now.
func (s IdentityTopologySnapshot) VerifyFresh(keys map[string]string, cluster string, now time.Time, maxSkew, legacyTTL time.Duration) error {
	if err := s.Verify(keys, cluster); err != nil {
		return err
	}
	if s.IssuedAt.After(now.Add(maxSkew)) {
		return ErrIdentitySnapshotNotYetValid
	}
	if !now.Before(s.EffectiveExpiresAt(legacyTTL)) {
		return ErrIdentitySnapshotExpired
	}
	return nil
}
