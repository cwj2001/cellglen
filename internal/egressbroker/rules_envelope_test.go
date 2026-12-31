package egressbroker

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/keyring"
)

func TestRulesEnvelopeRoundTrip(t *testing.T) {
	key := make([]byte, RulesEnvelopeKeySize)
	secret := []byte("Bearer private-header-value")
	routes := []DynamicRoute{{
		Host:    "API.Example.COM",
		Headers: map[string][]byte{"Authorization": secret, "X-Opaque": {0x80, 0xff}},
	}}
	first, err := SealDynamicRoutes(key, "cluster", "sandbox", routes)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SealDynamicRoutes(key, "cluster", "sandbox", routes)
	if err != nil {
		t.Fatal(err)
	}
	if first[0] != 0x01 || bytes.Equal(first[1:13], second[1:13]) {
		t.Fatal("unexpected envelope version or repeated nonce")
	}
	if bytes.Contains(first, secret) || bytes.Contains(first, base64.StdEncoding.AppendEncode(nil, secret)) {
		t.Fatal("envelope exposes header value")
	}
	got, err := OpenDynamicRoutes(key, "cluster", "sandbox", first)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearDynamicRoutes(got)
	if len(got) != 1 || got[0].Host != "api.example.com" || got[0].Port != 443 || !reflect.DeepEqual(got[0].Headers, routes[0].Headers) {
		t.Fatal("canonical route or header bytes did not round-trip")
	}
}

func TestDynamicRoutesEnvelopeLimit(t *testing.T) {
	// 3 * 21808 base64 bytes + 83 bytes of canonical JSON + 29 bytes of framing.
	value := bytes.Repeat([]byte("a"), 16356)
	routes := []DynamicRoute{{
		Host:    "upstream.example.com",
		Headers: map[string][]byte{"X-A": value, "X-B": value, "X-C": value},
	}}
	key := make([]byte, RulesEnvelopeKeySize)
	accepted, err := ValidateDynamicRoutes(routes)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearDynamicRoutes(accepted)
	envelope, err := SealDynamicRoutes(key, "cluster", "sandbox", accepted)
	if err != nil || len(envelope) != 64<<10 {
		t.Fatalf("at limit: sealed size %d, err %v", len(envelope), err)
	}
	raw := []byte(`{"activeKeyId":"next","keys":{"old":"` + strings.Repeat("00", 32) + `","next":"` + strings.Repeat("b1", 32) + `"}}`)
	ring, err := keyring.Parse(raw, bytes.TrimSpace, 256)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Clear()
	rotated, err := SealDynamicRoutesWithKeyring(ring, "cluster", "sandbox", accepted)
	if err != nil || !bytes.HasPrefix(rotated, []byte("CGKR1:4:next:")) || len(rotated) > MaxRulesEnvelopeBytes {
		t.Fatalf("canonical rules at the legacy size limit no longer seal: %v", err)
	}
	for _, blob := range [][]byte{envelope, rotated} {
		got, err := OpenDynamicRoutesWithKeyring(ring, "cluster", "sandbox", blob)
		if err != nil || !reflect.DeepEqual(got, accepted) {
			t.Fatalf("keyring lost legacy or rotated routes: %v", err)
		}
		ClearDynamicRoutes(got)
		if _, err := OpenDynamicRoutesWithKeyring(ring, "cluster", "other-sandbox", blob); err == nil {
			t.Fatal("keyring accepted a replay into another sandbox")
		}
	}
	routes[0].Host = "x" + routes[0].Host
	if _, err := ValidateDynamicRoutes(routes); err == nil {
		t.Fatal("accepted rules one byte over the sealed limit")
	}
	if _, err := SealDynamicRoutes(key, "cluster", "sandbox", routes); err == nil {
		t.Fatal("sealed oversized rules")
	}
}

func TestRulesEnvelopeEmpty(t *testing.T) {
	key := make([]byte, RulesEnvelopeKeySize)
	for _, routes := range [][]DynamicRoute{nil, {}} {
		envelope, err := SealDynamicRoutes(key, "cluster", "sandbox", routes)
		if err != nil {
			t.Fatal(err)
		}
		got, err := OpenDynamicRoutes(key, "cluster", "sandbox", envelope)
		if err != nil || got != nil {
			t.Fatalf("expected canonical nil routes, got %d routes, err=%v", len(got), err)
		}
	}
}

func TestRulesEnvelopeBinding(t *testing.T) {
	key := make([]byte, RulesEnvelopeKeySize)
	envelope, err := SealDynamicRoutes(key, "ab", "c", nil)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(key []byte, cluster, sandbox string) {
		t.Helper()
		if _, err := OpenDynamicRoutes(key, cluster, sandbox, envelope); err == nil {
			t.Error("accepted mismatched key or identity")
		}
	}
	reject(bytes.Repeat([]byte{1}, RulesEnvelopeKeySize), "ab", "c")
	reject(key, "other", "c")
	reject(key, "ab", "other")
	reject(key, "a", "bc")
}

func TestRulesEnvelopeInvalidParameters(t *testing.T) {
	key := make([]byte, RulesEnvelopeKeySize)
	envelope, err := SealDynamicRoutes(key, "cluster", "sandbox", nil)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(key []byte, cluster, sandbox string) {
		t.Helper()
		if _, err := SealDynamicRoutes(key, cluster, sandbox, nil); err == nil {
			t.Error("sealed with invalid key length or missing ID")
		}
		if _, err := OpenDynamicRoutes(key, cluster, sandbox, envelope); err == nil {
			t.Error("opened with invalid key length or missing ID")
		}
	}
	for _, size := range []int{0, 16, 24, 31, 33} {
		reject(make([]byte, size), "cluster", "sandbox")
	}
	reject(key, "", "sandbox")
	reject(key, "cluster", "")
}

func TestBrokerReloadEnvelopeKeyring(t *testing.T) {
	const cluster, sandbox = "cluster", "sandbox"
	makeRing := func(active string) *keyring.Ring {
		t.Helper()
		raw := []byte(`{"activeKeyId":"` + active + `","keys":{"old":"` + strings.Repeat("01", 32) + `","next":"` + strings.Repeat("02", 32) + `"}}`)
		defer clear(raw)
		ring, err := keyring.Parse(raw, bytes.TrimSpace, 256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ring.Clear)
		return ring
	}
	old, next := makeRing("old"), makeRing("next")
	b, err := NewBroker(Config{}, Options{
		AllowEmptyRoutes: true, ClusterID: cluster, EnvelopeKey: bytes.Repeat([]byte{1}, RulesEnvelopeKeySize),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	routes := []DynamicRoute{{Host: "api.example.test", Port: 443, Headers: map[string][]byte{"X-Token": []byte("fixture")}}}
	defer ClearDynamicRoutes(routes)
	seal := func() []byte {
		t.Helper()
		envelope, err := b.SealDynamicRoutes(sandbox, routes)
		if err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	checkOpen := func(envelope []byte) bool {
		t.Helper()
		got, err := b.OpenDynamicRoutes(sandbox, envelope)
		defer ClearDynamicRoutes(got)
		if err != nil || !reflect.DeepEqual(got, routes) {
			t.Errorf("rules envelope did not round-trip: %v", err)
			return false
		}
		return true
	}

	legacyEnvelope, retiredLegacy := seal(), b.envelopeKey
	callerRing := old.Clone()
	b.ReloadEnvelopeKeyring(callerRing)
	callerRing.Clear()
	if !bytes.Equal(retiredLegacy, make([]byte, RulesEnvelopeKeySize)) {
		t.Fatal("reload left retired legacy key bytes intact")
	}
	oldEnvelope := seal()
	if !bytes.HasPrefix(oldEnvelope, []byte("CGKR1:3:old:")) || !checkOpen(legacyEnvelope) {
		t.Fatal("reload did not install an independently owned ring that can read legacy envelopes")
	}
	retired := b.envelopeKeyring
	b.ReloadEnvelopeKeyring(next)
	nextEnvelope := seal()
	if !bytes.HasPrefix(nextEnvelope, []byte("CGKR1:4:next:")) || !checkOpen(oldEnvelope) {
		t.Fatal("rotation failed to switch the write key or retain old reads")
	}
	if got, err := OpenDynamicRoutesWithKeyring(retired, cluster, sandbox, oldEnvelope); err == nil {
		ClearDynamicRoutes(got)
		t.Fatal("the retired broker ring still decrypts envelopes")
	}

	start := make(chan struct{})
	var users sync.WaitGroup
	for range 4 {
		users.Go(func() {
			<-start
			for range 32 {
				envelope, err := b.SealDynamicRoutes(sandbox, routes)
				if err != nil {
					t.Errorf("seal during rotation: %v", err)
					return
				}
				if !checkOpen(envelope) {
					return
				}
			}
		})
	}
	users.Go(func() {
		<-start
		for range 32 {
			b.ReloadEnvelopeKeyring(old)
			b.ReloadEnvelopeKeyring(next)
		}
	})
	close(start)
	users.Wait()

	assertDisabled := func() {
		t.Helper()
		if b.HasEnvelopeKey() {
			t.Error("disabled broker reports an envelope key")
		}
		if _, err := b.SealDynamicRoutes(sandbox, routes); err == nil {
			t.Error("disabled broker sealed an envelope")
		}
		if got, err := b.OpenDynamicRoutes(sandbox, nextEnvelope); err == nil {
			ClearDynamicRoutes(got)
			t.Error("disabled broker opened an envelope")
		}
	}
	b.ReloadEnvelopeKeyring(nil)
	assertDisabled()
	b.ReloadEnvelopeKeyring(next)

	closing := make(chan struct{})
	users.Go(func() {
		<-closing
		for range 32 {
			b.ReloadEnvelopeKeyring(next)
		}
	})
	users.Go(func() {
		<-closing
		for range 32 {
			// Either operation may fail once Close has cleared the keyring.
			_, _ = b.SealDynamicRoutes(sandbox, routes)
			got, _ := b.OpenDynamicRoutes(sandbox, nextEnvelope)
			ClearDynamicRoutes(got)
		}
	})
	users.Go(func() {
		<-closing
		b.Close()
	})
	close(closing)
	users.Wait()

	b.ReloadEnvelopeKeyring(next)
	assertDisabled()
	got, err := OpenDynamicRoutesWithKeyring(next, cluster, sandbox, nextEnvelope)
	defer ClearDynamicRoutes(got)
	if err != nil {
		t.Fatal("closing the broker cleared the caller-owned ring")
	}
}

func TestRulesEnvelopeTamperingAndTruncation(t *testing.T) {
	key := make([]byte, RulesEnvelopeKeySize)
	envelope, err := SealDynamicRoutes(key, "cluster", "sandbox", nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range envelope {
		envelope[i] ^= 1
		if _, err := OpenDynamicRoutes(key, "cluster", "sandbox", envelope); err == nil {
			t.Errorf("accepted modified byte %d", i)
		}
		envelope[i] ^= 1
		if _, err := OpenDynamicRoutes(key, "cluster", "sandbox", envelope[:i]); err == nil {
			t.Errorf("accepted truncation to %d bytes", i)
		}
	}
}

func TestSubstitutionRulesEnvelopeExactLimit(t *testing.T) {
	const wireWithoutSelector = `[{"host":"api.example.test","port":443,"substitutions":[{"placeholder":"fixture-ph-a","secret":"dGVzdA==","surfaces":["query"],"queryParams":[""]}]}]`
	route := tier2FixtureRoute()
	sub := &route.Substitutions[0]
	sub.Secret = []byte("test")
	sub.Surfaces = []PlaceholderSurface{SurfaceQuery}
	// The selector's '<' is encoded as the six-byte sequence \u003c in canonical JSON.
	sub.QueryParams = []string{"<" + strings.Repeat("q", 65_507-len(wireWithoutSelector)-6)}
	routes := []DynamicRoute{route}
	defer ClearDynamicRoutes(routes)
	accepted, err := ValidateDynamicRoutes(routes)
	if err != nil {
		t.Fatal(err)
	}
	defer ClearDynamicRoutes(accepted)
	key := make([]byte, RulesEnvelopeKeySize)
	sealed, err := SealDynamicRoutes(key, "cluster", "sandbox", accepted)
	if err != nil || len(sealed) != 65_536 {
		t.Fatalf("exact byte limit: sealed length %d, error %v", len(sealed), err)
	}
	opened, err := OpenDynamicRoutes(key, "cluster", "sandbox", sealed)
	defer ClearDynamicRoutes(opened)
	if err != nil || !reflect.DeepEqual(opened, accepted) {
		t.Fatalf("failed to open an envelope at the exact byte limit: %v", err)
	}
	sub.QueryParams[0] += "q"
	if out, err := ValidateDynamicRoutes(routes); err == nil || out != nil {
		ClearDynamicRoutes(out)
		t.Fatal("accepted a substitution envelope one byte over the limit")
	}
	if _, err := SealDynamicRoutes(key, "cluster", "sandbox", routes); err == nil {
		t.Fatal("sealed an oversized substitution envelope")
	}
}

func TestSubstitutionRulesEnvelopeVersions(t *testing.T) {
	const cluster, sandbox = "a", "b"
	// Fixed v0.9.3 AAD for these identifiers, independent of the new writer.
	v1AAD := []byte("cellglen/egress-rules\x01\x00\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x00\x00\x00\x00\x00\x01b")
	key := bytes.Repeat([]byte{0x11}, RulesEnvelopeKeySize)
	wrong := bytes.Repeat([]byte{0x22}, RulesEnvelopeKeySize)
	legacyRing, err := keyring.Legacy(key)
	if err != nil {
		t.Fatal(err)
	}
	defer legacyRing.Clear()
	makeLabeled := func(key []byte) *keyring.Ring {
		t.Helper()
		raw := []byte(`{"activeKeyId":"test","keys":{"test":"` + hex.EncodeToString(key) + `"}}`)
		ring, err := keyring.Parse(raw, bytes.TrimSpace, 256)
		clear(raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ring.Clear)
		return ring
	}
	labeled, wrongLabeled := makeLabeled(key), makeLabeled(wrong)

	openLegacyV1 := func(blob []byte) ([]byte, error) { return legacyRing.OpenLegacy(blob[1:], v1AAD) }
	openLabeledV1 := func(blob []byte) ([]byte, error) {
		plaintext, _, err := labeled.OpenLabeled(blob, v1AAD)
		return plaintext, err
	}
	type reader func([]byte) ([]DynamicRoute, error)
	type writer func([]DynamicRoute) ([]byte, error)
	openWithRing := func(ring *keyring.Ring) reader {
		return func(blob []byte) ([]DynamicRoute, error) {
			return OpenDynamicRoutesWithKeyring(ring, cluster, sandbox, blob)
		}
	}
	openWithKey := func(key []byte) reader {
		return func(blob []byte) ([]DynamicRoute, error) { return OpenDynamicRoutes(key, cluster, sandbox, blob) }
	}
	sealWithRing := func(ring *keyring.Ring) writer {
		return func(r []DynamicRoute) ([]byte, error) { return SealDynamicRoutesWithKeyring(ring, cluster, sandbox, r) }
	}

	oldRoutes := []DynamicRoute{{
		Host: "api.example.test", Port: 443, Headers: map[string][]byte{"X-Token": []byte("fixed-token")},
		Substitutions: []PlaceholderSubstitution{}, // Must not trigger v2.
	}}
	v2Route := tier2FixtureRoute()
	v2Route.Host, v2Route.Port, v2Route.SecretHeaders = "tier2.example.test", 443, []string{}
	v2Route.Substitutions[0].Surfaces = []PlaceholderSurface{SurfaceHeader}
	v2Routes := []DynamicRoute{oldRoutes[0], v2Route}
	defer ClearDynamicRoutes(v2Routes)
	tests := []struct {
		name       string
		write      writer
		read       reader
		wrongKey   reader
		missingKey reader
		v1Reader   func([]byte) ([]byte, error)
		labeled    bool
	}{
		{
			name: "single key",
			write: func(r []DynamicRoute) ([]byte, error) {
				return SealDynamicRoutes(key, cluster, sandbox, r)
			},
			read: openWithKey(key), wrongKey: openWithKey(wrong), missingKey: openWithKey(nil), v1Reader: openLegacyV1,
		},
		{
			name:  "legacy keyring",
			write: sealWithRing(legacyRing), read: openWithRing(labeled),
			wrongKey: openWithRing(wrongLabeled), missingKey: openWithRing(nil), v1Reader: openLegacyV1,
		},
		{
			name:  "labeled keyring",
			write: sealWithRing(labeled), read: openWithRing(labeled),
			wrongKey: openWithRing(wrongLabeled), missingKey: openWithRing(nil), v1Reader: openLabeledV1, labeled: true,
		},
	}
	reject := func(t *testing.T, open reader, blob []byte) {
		t.Helper()
		got, err := open(blob)
		defer ClearDynamicRoutes(got)
		if err == nil || got != nil || strings.Contains(err.Error(), "synthetic-key") {
			t.Fatalf("opened an invalid envelope or disclosed a secret: %v", err)
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i, routes := range [][]DynamicRoute{oldRoutes, v2Routes} {
				blob, err := tt.write(routes)
				if err != nil {
					t.Fatal(err)
				}
				version := byte(i + 1)
				if tt.labeled && !bytes.HasPrefix(blob, []byte("CGKR1:4:test:")) || !tt.labeled && blob[0] != version {
					t.Fatalf("incorrect framing for v%d", version)
				}
				plaintext, err := tt.v1Reader(blob)
				clear(plaintext)
				if (err == nil) != (version == 1) {
					t.Fatalf("v0.9.3 reader authentication result for v%d: %v", version, err)
				}
				got, err := tt.read(blob)
				defer ClearDynamicRoutes(got)
				// The input's empty substitutions must be omitted and decoded as nil.
				want := append([]DynamicRoute(nil), routes...)
				want[0].Substitutions = nil
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("v%d route or explicit empty secretHeaders changed: %v", version, err)
				}
				if version == 2 {
					reject(t, tt.wrongKey, blob)
					reject(t, tt.missingKey, blob)
					reject(t, tt.read, blob[:len(blob)-1])
					tampered := bytes.Clone(blob)
					tampered[len(tampered)-1] ^= 1
					reject(t, tt.read, tampered)
					if !tt.labeled {
						tampered = bytes.Clone(blob)
						tampered[0] = 1
						reject(t, tt.read, tampered)
					}
				}
			}

			// Even valid, authenticated v1 plaintext may not carry substitutions.
			plaintext, err := json.Marshal(v2Routes)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(plaintext)
			sealer := legacyRing
			if tt.labeled {
				sealer = labeled
			}
			downgraded, err := sealer.SealWithLegacyPrefix(plaintext, v1AAD, []byte{1})
			if err != nil {
				t.Fatal(err)
			}
			reject(t, tt.read, downgraded)
		})
	}
}

func TestRulesEnvelopeInvalidPayload(t *testing.T) {
	key := make([]byte, RulesEnvelopeKeySize)
	invalid := []DynamicRoute{{Host: "api.example.com", Port: 80, Headers: map[string][]byte{"X-Key": []byte("secret")}}}
	if _, err := SealDynamicRoutes(key, "cluster", "sandbox", invalid); err == nil {
		t.Fatal("sealed an invalid route")
	}
	gcm, err := rulesEnvelopeCipher(key, "cluster", "sandbox")
	if err != nil {
		t.Fatal(err)
	}
	aad := rulesEnvelopeAAD(0x01, "cluster", "sandbox")
	for _, payload := range []string{
		`[{"host":"api.example.com","port":80,"headers":{"X-Key":"c2VjcmV0"}}]`,
		`[{"port":1234567890}]`,
	} {
		header := make([]byte, 1+gcm.NonceSize())
		header[0] = 1
		rand.Read(header[1:])
		envelope := gcm.Seal(header, header[1:], []byte(payload), aad)
		if _, err := OpenDynamicRoutes(key, "cluster", "sandbox", envelope); err == nil || strings.Contains(err.Error(), "1234567890") {
			t.Error("invalid authenticated payload accepted or disclosed in error")
		}
	}
}
