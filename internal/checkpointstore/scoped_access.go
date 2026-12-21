package checkpointstore

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/minio/minio-go/v7"
)

const (
	// DefaultScopedGrantTTL is the suggested lifetime of a sandbox grant.
	DefaultScopedGrantTTL = 15 * time.Minute
	// MaxScopedGrantTTL bounds the lifetime of a sandbox grant.
	MaxScopedGrantTTL = 12 * time.Hour
	maxObjectKeyBytes = 1024
)

var (
	// ErrScopedGrantExpired indicates that the grant is no longer live.
	ErrScopedGrantExpired = errors.New("checkpoint grant expired")
	// ErrScopedKeyOutsidePrefix indicates that the key is not below the sandbox root.
	ErrScopedKeyOutsidePrefix = errors.New("checkpoint key outside sandbox prefix")
	// ErrScopedMethodDenied indicates an unsupported or ungranted operation.
	ErrScopedMethodDenied = errors.New("checkpoint grant method denied")
	// ErrInvalidScopedKey indicates a malformed or unsafe object key.
	ErrInvalidScopedKey = errors.New("invalid scoped checkpoint key")
)

// ScopedPrefix names one sandbox's object subtree, including its trailing slash.
type ScopedPrefix struct {
	Prefix, NodeID, SandboxID string
	Root                      string
	ExpiresAt                 time.Time
}

// ScopedPrefixPolicy scopes a store prefix to one node and sandbox for ttl.
func ScopedPrefixPolicy(prefix, nodeID, sandboxID string, ttl time.Duration) (ScopedPrefix, error) {
	return scopedPrefixPolicyAt(time.Now(), prefix, nodeID, sandboxID, ttl)
}

func scopedPrefixPolicyAt(now time.Time, prefix, nodeID, sandboxID string, ttl time.Duration) (ScopedPrefix, error) {
	if ttl <= 0 || ttl > MaxScopedGrantTTL || prefix == "/" {
		return ScopedPrefix{}, ErrInvalid
	}
	p := ScopedPrefix{
		Prefix: strings.TrimSuffix(prefix, "/"), NodeID: nodeID, SandboxID: sandboxID,
		ExpiresAt: now.Add(ttl),
	}
	if !p.validNames() {
		return ScopedPrefix{}, ErrInvalid
	}
	p.Root = strings.Join(p.rootParts(), "")
	if len(p.Root) >= maxObjectKeyBytes {
		return ScopedPrefix{}, ErrInvalid
	}
	return p, nil
}

func (p ScopedPrefix) validNames() bool {
	if len(p.Prefix) >= maxObjectKeyBytes || !checkpointID.MatchString(p.NodeID) || !checkpointID.MatchString(p.SandboxID) {
		return false
	}
	if p.Prefix != "" {
		for part := range strings.SplitSeq(p.Prefix, "/") {
			// Store prefix segments, unlike scoped IDs, may contain dots.
			if !pinSandboxID.MatchString(part) {
				return false
			}
		}
	}
	return true
}

// Follow Store.key's versioned layout without cleaning any path components.
func (p ScopedPrefix) rootParts() []string {
	prefix, version := objectKeyPrefix(p.Prefix)
	return []string{prefix, version, "nodes/", p.NodeID, "/sandboxes/", p.SandboxID, "/"}
}

func (p ScopedPrefix) valid() bool {
	if p.ExpiresAt.IsZero() || len(p.Root) >= maxObjectKeyBytes || !p.validNames() {
		return false
	}
	// Check the exported root against the scope without rebuilding it per key.
	rest := p.Root
	for _, part := range p.rootParts() {
		var ok bool
		rest, ok = strings.CutPrefix(rest, part)
		if !ok {
			return false
		}
	}
	return rest == ""
}

// GrantMethod is an object operation allowed by a sandbox grant.
type GrantMethod string

const (
	// GrantMethodGET permits reading an object.
	GrantMethodGET GrantMethod = "GET"
	// GrantMethodPUT permits writing an object.
	GrantMethodPUT GrantMethod = "PUT"
)

// PresignedObjectGrant describes trusted signing constraints, not a credential.
type PresignedObjectGrant struct {
	Scope     ScopedPrefix
	Methods   []GrantMethod
	ExpiresAt time.Time
}

// NewPresignedObjectGrant grants distinct methods until the scope expires.
func NewPresignedObjectGrant(scope ScopedPrefix, methods ...GrantMethod) (PresignedObjectGrant, error) {
	if !scope.valid() {
		return PresignedObjectGrant{}, ErrInvalid
	}
	if !validScopedMethods(methods) {
		return PresignedObjectGrant{}, ErrScopedMethodDenied
	}
	return PresignedObjectGrant{Scope: scope, Methods: slices.Clone(methods), ExpiresAt: scope.ExpiresAt}, nil
}

func validScopedMethods(methods []GrantMethod) bool {
	for i, m := range methods {
		if (m != GrantMethodGET && m != GrantMethodPUT) || slices.Contains(methods[:i], m) {
			return false
		}
	}
	return len(methods) != 0
}

// ValidateScopedKey checks a raw S3 key before signing the requested operation.
func ValidateScopedKey(grant PresignedObjectGrant, method GrantMethod, key string, now time.Time) error {
	if grant.ExpiresAt.IsZero() || !now.Before(grant.ExpiresAt) || !now.Before(grant.Scope.ExpiresAt) {
		return ErrScopedGrantExpired
	}
	if !validScopedMethods(grant.Methods) || !slices.Contains(grant.Methods, method) {
		return ErrScopedMethodDenied
	}
	if !grant.Scope.valid() || key == grant.Scope.Root {
		return ErrScopedKeyOutsidePrefix
	}
	if !validScopedPath(key, maxObjectKeyBytes) {
		return ErrInvalidScopedKey
	}
	if !strings.HasPrefix(key, grant.Scope.Root) {
		return ErrScopedKeyOutsidePrefix
	}
	return nil
}

// ObjectKey builds a key from a relative path without resolving traversal.
func (p ScopedPrefix) ObjectKey(rel string) (string, error) {
	if !p.valid() || !validScopedPath(rel, maxObjectKeyBytes-len(p.Root)) {
		return "", ErrInvalidScopedKey
	}
	return p.Root + rel, nil
}

func validScopedPath(path string, limit int) bool {
	if len(path) > limit || !utf8.ValidString(path) {
		return false
	}
	for _, r := range path {
		if r == '\\' || r == '%' || r == '?' || r == '#' || unicode.IsControl(r) {
			return false
		}
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// ScopedObjectAccess constructs keys and signs object operations for one sandbox.
// Its store, scope, allowed methods, and deadline are fixed at creation.
type ScopedObjectAccess struct {
	client *minio.Client
	bucket string
	grant  PresignedObjectGrant
}

// ScopedAccess grants object access below the configured prefix for one node
// and sandbox. The caller must be authorized to grant access to that sandbox.
func (s *Store) ScopedAccess(nodeID, sandboxID string, ttl time.Duration, methods ...GrantMethod) (*ScopedObjectAccess, error) {
	if s.client == nil {
		return nil, ErrInvalid
	}
	scope, err := ScopedPrefixPolicy(s.config.Prefix, nodeID, sandboxID, ttl)
	if err != nil {
		return nil, err
	}
	grant, err := NewPresignedObjectGrant(scope, methods...)
	if err != nil {
		return nil, err
	}
	return &ScopedObjectAccess{client: s.client, bucket: s.config.Bucket, grant: grant}, nil
}

// Grant returns a detached description, not signing authority.
func (a *ScopedObjectAccess) Grant() PresignedObjectGrant {
	grant := a.grant
	grant.Methods = slices.Clone(grant.Methods)
	return grant
}

// ObjectKey constructs a key under the sandbox root from a raw relative path.
func (a *ScopedObjectAccess) ObjectKey(rel string) (string, error) {
	if !time.Now().Before(a.grant.ExpiresAt) {
		return "", ErrScopedGrantExpired
	}
	return a.grant.Scope.ObjectKey(rel)
}

// Presign issues a bearer URL for an allowed operation on a raw S3 key.
// The URL may expire sooner than the grant because S3 uses whole seconds.
func (a *ScopedObjectAccess) Presign(ctx context.Context, method GrantMethod, key string) (*url.URL, error) {
	now := time.Now()
	if err := ValidateScopedKey(a.grant, method, key, now); err != nil {
		return nil, err
	}
	deadline := a.grant.ExpiresAt
	expires := deadline.Sub(now).Truncate(time.Second)
	if expires < time.Second {
		return nil, ErrScopedGrantExpired
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var signed *url.URL
	var err error
	switch method {
	case GrantMethodGET:
		signed, err = a.client.PresignedGetObject(ctx, a.bucket, key, expires, nil)
	case GrantMethodPUT:
		signed, err = a.client.PresignedPutObject(ctx, a.bucket, key, expires)
	default:
		return nil, ErrScopedMethodDenied
	}
	if err != nil {
		return nil, safeError(ctx, err)
	}
	if err := checkScopedPresignExpiry(signed, time.Now(), deadline); err != nil {
		return nil, err
	}
	return signed, nil
}

func checkScopedPresignExpiry(signed *url.URL, now, deadline time.Time) error {
	// MinIO takes its own clock reading. Even a rounded-down duration can
	// overrun the grant if signing crosses a second boundary.
	query := signed.Query()
	signedAt, dateErr := time.Parse("20060102T150405Z", query.Get("X-Amz-Date"))
	seconds, expiresErr := strconv.ParseInt(query.Get("X-Amz-Expires"), 10, 64)
	if dateErr != nil || expiresErr != nil || seconds < 1 || seconds > int64(MaxScopedGrantTTL/time.Second) {
		return ErrUnavailable
	}
	expiresAt := signedAt.Add(time.Duration(seconds) * time.Second)
	if expiresAt.After(deadline) || !now.Before(expiresAt) {
		return ErrScopedGrantExpired
	}
	return nil
}
