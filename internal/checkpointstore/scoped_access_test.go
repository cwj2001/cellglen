package checkpointstore

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestScopedAccessPolicy checks normalization and the store's versioned layout.
func TestScopedAccessPolicy(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for _, tc := range []struct {
		prefix, normalized, root string
		ttl                      time.Duration
	}{
		{"", "", "v1/nodes/N_1/sandboxes/sb-1/", time.Nanosecond},
		{"team.a/checks/", "team.a/checks", "team.a/checks/v1/nodes/N_1/sandboxes/sb-1/", DefaultScopedGrantTTL},
		{"prod", "prod", "prod/v1/nodes/N_1/sandboxes/sb-1/", MaxScopedGrantTTL},
	} {
		p, err := scopedPrefixPolicyAt(now, tc.prefix, "N_1", "sb-1", tc.ttl)
		if err != nil || p.Prefix != tc.normalized || p.Root != tc.root || p.NodeID != "N_1" || p.SandboxID != "sb-1" || !p.ExpiresAt.Equal(now.Add(tc.ttl)) {
			t.Errorf("policy for %q: %+v, %v", tc.prefix, p, err)
		}
	}
	maxID := strings.Repeat("a", 128)
	p, err := ScopedPrefixPolicy(maxID, maxID, maxID, DefaultScopedGrantTTL)
	if err != nil || p.Root != maxID+"/v1/nodes/"+maxID+"/sandboxes/"+maxID+"/" {
		t.Fatalf("128-byte components: %+v, %v", p, err)
	}
}

// TestScopedAccessInvalidPolicy checks rejection rather than path cleanup.
func TestScopedAccessInvalidPolicy(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Nanosecond, MaxScopedGrantTTL + time.Nanosecond} {
		if _, err := ScopedPrefixPolicy("", "n", "s", ttl); !errors.Is(err, ErrInvalid) {
			t.Errorf("ttl %v: %v", ttl, err)
		}
	}
	for _, prefix := range []string{
		"/", "/a", "a//", "a//b", ".", "..", "a/./b", "a/../b", `a\b`, "a b", "a/.hidden", "a/%2e",
		"_a", "a/-b", "a/é", strings.Repeat("a", 129), strings.Repeat("a/", 510),
	} {
		if _, err := ScopedPrefixPolicy(prefix, "n", "s", time.Minute); !errors.Is(err, ErrInvalid) {
			t.Errorf("prefix %q: %v", prefix, err)
		}
	}
	for _, id := range []string{"", ".", "..", "a.b", "/", "a/b", `a\b`, "a b", "a\n", "_a", "-a", "é", strings.Repeat("a", 129)} {
		if _, err := ScopedPrefixPolicy("", id, "s", time.Minute); !errors.Is(err, ErrInvalid) {
			t.Errorf("node %q: %v", id, err)
		}
		if _, err := ScopedPrefixPolicy("", "n", id, time.Minute); !errors.Is(err, ErrInvalid) {
			t.Errorf("sandbox %q: %v", id, err)
		}
	}
}

func scopedAccessGrant(t *testing.T, methods ...GrantMethod) (PresignedObjectGrant, time.Time) {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	p, err := scopedPrefixPolicyAt(now, "prod/", "node-1", "sb-1", DefaultScopedGrantTTL)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := NewPresignedObjectGrant(p, methods...)
	if err != nil || !grant.ExpiresAt.Equal(p.ExpiresAt) {
		t.Fatalf("grant for %v: %+v, %v", methods, grant, err)
	}
	return grant, now
}

// TestScopedAccessMethods checks the allowlist and ownership of the input slice.
func TestScopedAccessMethods(t *testing.T) {
	methods := []GrantMethod{GrantMethodGET}
	grant, now := scopedAccessGrant(t, methods...)
	methods[0] = GrantMethodPUT
	key := grant.Scope.Root + "archive.bin"
	if err := ValidateScopedKey(grant, GrantMethodGET, key, now); err != nil {
		t.Fatalf("caller changed the grant: %v", err)
	}
	for _, method := range []GrantMethod{GrantMethodPUT, "DELETE", "get", ""} {
		if err := ValidateScopedKey(grant, method, key, now); !errors.Is(err, ErrScopedMethodDenied) {
			t.Errorf("GET-only grant with %q: %v", method, err)
		}
	}
	for _, invalid := range [][]GrantMethod{
		nil, {""}, {"get"}, {"DELETE"}, {GrantMethodGET, "HEAD"},
		{GrantMethodGET, GrantMethodGET}, {GrantMethodPUT, GrantMethodGET, GrantMethodPUT},
	} {
		if _, err := NewPresignedObjectGrant(grant.Scope, invalid...); !errors.Is(err, ErrScopedMethodDenied) {
			t.Errorf("grant methods %q: %v", invalid, err)
		}
	}
	grant.Methods[0] = "DELETE"
	if err := ValidateScopedKey(grant, "DELETE", key, now); !errors.Is(err, ErrScopedMethodDenied) {
		t.Errorf("unsupported method in grant: %v", err)
	}
}

// TestScopedAccessObjectKeys exercises raw and relative keys at S3's byte limit.
func TestScopedAccessObjectKeys(t *testing.T) {
	grant, now := scopedAccessGrant(t, GrantMethodGET, GrantMethodPUT)
	p := grant.Scope
	maxRel := strings.Repeat("a", 1024-len(p.Root)-len("é")) + "é"
	for _, rel := range []string{"archive.bin", "blobs/sha256/data", "dir/.hidden/é", maxRel} {
		key, err := p.ObjectKey(rel)
		if err != nil || key != p.Root+rel {
			t.Fatalf("ObjectKey(%q) = %q, %v", rel, key, err)
		}
		for _, method := range []GrantMethod{GrantMethodGET, GrantMethodPUT} {
			if err := ValidateScopedKey(grant, method, key, now); err != nil {
				t.Errorf("%s %q: %v", method, key, err)
			}
		}
	}
	for _, rel := range []string{
		"/x", ".", "..", "./x", "../x", "a/./b", "a/../b", "a/..", "a//b", "a/", `a\b`,
		"%2e%2e/x", "a/%2E%2e/b", "a%2fb", "%252e%252e/x", "a%", "a\x00b", "a\nb", "a\tb",
		"a\x7fb", "a\u0085b", "a\xffb", maxRel + "x",
	} {
		if key, err := p.ObjectKey(rel); key != "" || !errors.Is(err, ErrInvalidScopedKey) {
			t.Errorf("ObjectKey(%q) = %q, %v", rel, key, err)
		}
		if err := ValidateScopedKey(grant, GrantMethodPUT, p.Root+rel, now); !errors.Is(err, ErrInvalidScopedKey) {
			t.Errorf("unsafe path %q: %v", rel, err)
		}
	}
	if _, err := p.ObjectKey(""); !errors.Is(err, ErrInvalidScopedKey) {
		t.Errorf("empty relative key: %v", err)
	}
}

// TestScopedAccessIsolation checks exact node and sandbox boundaries.
func TestScopedAccessIsolation(t *testing.T) {
	grant, now := scopedAccessGrant(t, GrantMethodPUT)
	root := grant.Scope.Root
	for _, tc := range []struct {
		key  string
		want error
	}{
		{"", ErrInvalidScopedKey},
		{"/" + root + "x", ErrInvalidScopedKey},
		{root, ErrScopedKeyOutsidePrefix},
		{strings.TrimSuffix(root, "/"), ErrScopedKeyOutsidePrefix},
		{"prod/v1/nodes/node-1/sandboxes/sb-10/x", ErrScopedKeyOutsidePrefix},
		{"prod/v1/nodes/node-10/sandboxes/sb-1/x", ErrScopedKeyOutsidePrefix},
		{"dev/v1/nodes/node-1/sandboxes/sb-1/x", ErrScopedKeyOutsidePrefix},
		{"prod/v1/manifests/x", ErrScopedKeyOutsidePrefix},
	} {
		if err := ValidateScopedKey(grant, GrantMethodPUT, tc.key, now); !errors.Is(err, tc.want) {
			t.Errorf("key %q: got %v, want %v", tc.key, err, tc.want)
		}
	}
	for _, badRoot := range []string{"", "prod/", strings.TrimSuffix(root, "/")} {
		grant.Scope.Root = badRoot
		if _, err := NewPresignedObjectGrant(grant.Scope, GrantMethodPUT); err == nil {
			t.Errorf("granted malformed root %q", badRoot)
		}
		if err := ValidateScopedKey(grant, GrantMethodPUT, root+"x", now); !errors.Is(err, ErrScopedKeyOutsidePrefix) {
			t.Errorf("altered root %q: %v", badRoot, err)
		}
	}
}

// TestScopedAccessExpiry checks the exclusive deadline of both grant and scope.
func TestScopedAccessExpiry(t *testing.T) {
	grant, now := scopedAccessGrant(t, GrantMethodPUT)
	key := grant.Scope.Root + "x"
	for _, tc := range []struct {
		delta time.Duration
		want  error
	}{
		{-time.Nanosecond, nil},
		{0, ErrScopedGrantExpired},
		{time.Nanosecond, ErrScopedGrantExpired},
	} {
		if err := ValidateScopedKey(grant, GrantMethodPUT, key, grant.ExpiresAt.Add(tc.delta)); !errors.Is(err, tc.want) {
			t.Errorf("expiry %+v: got %v, want %v", tc.delta, err, tc.want)
		}
	}
	if err := ValidateScopedKey(PresignedObjectGrant{}, GrantMethodPUT, key, now); !errors.Is(err, ErrScopedGrantExpired) {
		t.Errorf("zero grant: %v", err)
	}
	grant.ExpiresAt = now
	if err := ValidateScopedKey(grant, GrantMethodPUT, key, now); !errors.Is(err, ErrScopedGrantExpired) {
		t.Errorf("shortened grant: %v", err)
	}
	grant.ExpiresAt = grant.Scope.ExpiresAt.Add(time.Hour)
	if err := ValidateScopedKey(grant, GrantMethodPUT, key, grant.Scope.ExpiresAt); !errors.Is(err, ErrScopedGrantExpired) {
		t.Errorf("grant outlived scope: %v", err)
	}
}
