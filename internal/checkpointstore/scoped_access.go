package checkpointstore

import (
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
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
	sep := ""
	if p.Prefix != "" {
		sep = "/"
	}
	return []string{p.Prefix, sep, "v1/nodes/", p.NodeID, "/sandboxes/", p.SandboxID, "/"}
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
		if r == '\\' || r == '%' || unicode.IsControl(r) {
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
