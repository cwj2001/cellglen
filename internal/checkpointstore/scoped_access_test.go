package checkpointstore

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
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
		"%2e%2e/x", "a/%2E%2e/b", "a%2fb", "%252e%252e/x", "a%", "a?b", "a#b", "a\x00b", "a\nb", "a\tb",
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

func TestStoreScopedAccessPresign(t *testing.T) {
	f := newS3Fixture(t)
	f.config.Prefix = "operator/team"
	f.config.Bucket = "scoped-checkpoints"
	store := f.open(t)
	access, err := store.ScopedAccess("node-1", "sb-1", 35*time.Second+750*time.Millisecond, GrantMethodGET, GrantMethodPUT)
	if err != nil {
		t.Fatal(err)
	}

	// Signing uses the opened Store, not a subsequent change to its input.
	f.config.Prefix, f.config.Bucket = "different-prefix", "different-bucket"
	const rel = "files/.hidden/é +~"
	const wantKey = "operator/team/v1/nodes/node-1/sandboxes/sb-1/" + rel
	key, err := access.ObjectKey(rel)
	if err != nil || key != wantKey {
		t.Fatalf("ObjectKey() = %q, %v; want %q", key, err, wantKey)
	}
	deadline := access.Grant().ExpiresAt
	for _, method := range []GrantMethod{GrantMethodGET, GrantMethodPUT} {
		signed, err := access.Presign(t.Context(), method, key)
		if err != nil {
			t.Fatalf("Presign(%s): %v", method, err)
		}
		if signed.Scheme+"://"+signed.Host != f.server.URL || signed.Path != "/scoped-checkpoints/"+wantKey {
			t.Fatalf("%s signed wrong target: host %q, path %q", method, signed.Host, signed.Path)
		}
		assertScopedFixtureSignature(t, signed, method, deadline)
	}
}

// Verify the fixture's header-free SigV4 request, including its method, without
// network traffic or relying on a second signing call having the same timestamp.
func assertScopedFixtureSignature(t *testing.T, signed *url.URL, method GrantMethod, deadline time.Time) {
	t.Helper()
	q := signed.Query()
	date := q.Get("X-Amz-Date")
	start, dateErr := time.Parse("20060102T150405Z", date)
	seconds, expiresErr := strconv.ParseInt(q.Get("X-Amz-Expires"), 10, 64)
	if dateErr != nil || expiresErr != nil || seconds < 1 || seconds > 35 || start.Add(time.Duration(seconds)*time.Second).After(deadline) {
		t.Fatalf("%s invalid S3 expiry: date %q, seconds %d, deadline %v", method, date, seconds, deadline)
	}
	const algorithm = "AWS4-HMAC-SHA256"
	scope := start.Format("20060102") + "/us-east-1/s3/aws4_request"
	if q.Get("X-Amz-Algorithm") != algorithm || q.Get("X-Amz-Credential") != "operator-test/"+scope || q.Get("X-Amz-SignedHeaders") != "host" {
		t.Fatalf("%s incorrect S3 credential, algorithm or signed headers", method)
	}

	signature := q.Get("X-Amz-Signature")
	q.Del("X-Amz-Signature")
	canonical := string(method) + "\n" + signed.EscapedPath() + "\n" + q.Encode() +
		"\nhost:" + signed.Host + "\n\nhost\nUNSIGNED-PAYLOAD"
	sum := sha256.Sum256([]byte(canonical))
	toSign := algorithm + "\n" + date + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	signingKey := []byte("AWS4operator-test-secret")
	for _, part := range strings.Split(scope, "/") {
		mac := hmac.New(sha256.New, signingKey)
		_, _ = mac.Write([]byte(part))
		signingKey = mac.Sum(nil)
	}
	mac := hmac.New(sha256.New, signingKey)
	_, _ = mac.Write([]byte(toSign))
	if signature != hex.EncodeToString(mac.Sum(nil)) {
		t.Errorf("invalid SigV4 signature for %s", method)
	}
}

func TestStoreScopedAccessIsolation(t *testing.T) {
	store := newS3Fixture(t).open(t)
	methods := []GrantMethod{GrantMethodGET}
	access, err := store.ScopedAccess("node-1", "sb-1", DefaultScopedGrantTTL, methods...)
	if err != nil {
		t.Fatal(err)
	}

	methods[0] = GrantMethodPUT
	description := access.Grant()
	description.Methods[0] = GrantMethodPUT
	description.Scope, err = ScopedPrefixPolicy("dev", "node-2", "sb-2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	description.ExpiresAt = description.Scope.ExpiresAt
	key, err := access.ObjectKey("file")
	const root = "operator/v1/nodes/node-1/sandboxes/sb-1/"
	if err != nil || key != root+"file" {
		t.Fatalf("caller changed access: key %q, %v", key, err)
	}
	if _, err := access.Presign(t.Context(), GrantMethodGET, key); err != nil {
		t.Fatalf("caller changed allowed method: %v", err)
	}
	for _, method := range []GrantMethod{GrantMethodPUT, "HEAD", "DELETE", "get"} {
		if signed, err := access.Presign(t.Context(), method, key); signed != nil || !errors.Is(err, ErrScopedMethodDenied) {
			t.Errorf("Presign(%q) = %v, %v", method, signed != nil, err)
		}
	}
	for _, key := range []string{
		description.Scope.Root + "file",
		"dev/v1/nodes/node-1/sandboxes/sb-1/file",
		"operator/v1/nodes/node-10/sandboxes/sb-1/file",
		"operator/v1/nodes/node-1/sandboxes/sb-10/file",
		"operator/v1/manifests/legacy",
		root,
	} {
		if signed, err := access.Presign(t.Context(), GrantMethodGET, key); signed != nil || !errors.Is(err, ErrScopedKeyOutsidePrefix) {
			t.Errorf("Presign(%q) = %v, %v", key, signed != nil, err)
		}
	}
	for _, rel := range []string{"./file", "../file", "a//b", "/file", "file/", `a\b`, "a%2Fb", "a?versionId=b", "a#b"} {
		if key, err := access.ObjectKey(rel); key != "" || !errors.Is(err, ErrInvalidScopedKey) {
			t.Errorf("ObjectKey(%q) = %q, %v", rel, key, err)
		}
		if signed, err := access.Presign(t.Context(), GrantMethodGET, root+rel); signed != nil || !errors.Is(err, ErrInvalidScopedKey) {
			t.Errorf("Presign(%q) = %v, %v", root+rel, signed != nil, err)
		}
	}
	if _, err := store.ScopedAccess("node-1", "../sb-1", time.Minute, GrantMethodGET); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid sandbox: %v", err)
	}
	if _, err := store.ScopedAccess("node-1", "sb-1", MaxScopedGrantTTL+time.Nanosecond, GrantMethodGET); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid lifetime: %v", err)
	}
	if _, err := store.ScopedAccess("node-1", "sb-1", time.Minute, "DELETE"); !errors.Is(err, ErrScopedMethodDenied) {
		t.Errorf("invalid granted operation: %v", err)
	}
}

func TestStoreScopedAccessExpiry(t *testing.T) {
	store := newS3Fixture(t).open(t)
	access, err := store.ScopedAccess("node-1", "sb-1", time.Nanosecond, GrantMethodPUT)
	if err != nil {
		t.Fatal(err)
	}
	description := access.Grant()
	key := description.Scope.Root + "file"
	description.Scope.ExpiresAt = time.Now().Add(time.Hour)
	description.ExpiresAt = description.Scope.ExpiresAt
	if signed, err := access.Presign(t.Context(), GrantMethodPUT, key); signed != nil || !errors.Is(err, ErrScopedGrantExpired) {
		t.Errorf("subsecond grant yielded URL: %v, %v", signed != nil, err)
	}
}

func TestScopedPresignExpiryRounding(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	signed := &url.URL{RawQuery: "X-Amz-Date=20260101T000001Z&X-Amz-Expires=2"}
	t.Run("rounded duration overran absolute deadline", func(t *testing.T) {
		if err := checkScopedPresignExpiry(signed, start.Add(time.Second), start.Add(2500*time.Millisecond)); !errors.Is(err, ErrScopedGrantExpired) {
			t.Errorf("signature outlived grant: %v", err)
		}
	})
	t.Run("valid until exclusive deadline", func(t *testing.T) {
		deadline := start.Add(3 * time.Second)
		if err := checkScopedPresignExpiry(signed, deadline.Add(-time.Nanosecond), deadline); err != nil {
			t.Errorf("signature expired early: %v", err)
		}
		if err := checkScopedPresignExpiry(signed, deadline, deadline); !errors.Is(err, ErrScopedGrantExpired) {
			t.Errorf("signature survived deadline: %v", err)
		}
	})
}

func TestStoreScopedAccessUnscopedCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, wantNamespace string
	}{
		{"prefixed", "operator/team", "operator/team/v1/"},
		{"unprefixed", "", "v1/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newS3Fixture(t)
			f.config.Prefix = tc.prefix
			store := f.open(t)
			access, err := store.ScopedAccess("node-1", "sb-1", DefaultScopedGrantTTL, GrantMethodGET)
			if err != nil {
				t.Fatal(err)
			}
			if key, err := access.ObjectKey("file"); err != nil || key != tc.wantNamespace+"nodes/node-1/sandboxes/sb-1/file" {
				t.Fatalf("scope key = %q, %v", key, err)
			}
			archive := []byte("legacy archive")
			receipt, err := store.Publish(t.Context(), "legacy", privateArchive(t, archive), forkSpec())
			if err != nil {
				t.Fatal(err)
			}
			if resolved, err := store.Resolve(t.Context(), receipt.ID, receipt.ManifestSHA256); err != nil || resolved != receipt {
				t.Fatalf("unscoped Resolve() = %+v, %v; want %+v", resolved, err, receipt)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.objects[tc.wantNamespace+"manifests/legacy"]) == 0 ||
				string(f.objects[tc.wantNamespace+"archives/"+digest(archive)]) != string(archive) {
				t.Fatal("legacy publication changed object keys")
			}
		})
	}
}
