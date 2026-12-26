package egressbroker

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"reflect"
	"strings"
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

func TestRulesEnvelopeInvalidPayload(t *testing.T) {
	key := make([]byte, RulesEnvelopeKeySize)
	invalid := []DynamicRoute{{Host: "api.example.com", Port: 80, Headers: map[string][]byte{"X-Key": []byte("secret")}}}
	if _, err := SealDynamicRoutes(key, "cluster", "sandbox", invalid); err == nil {
		t.Fatal("sealed an invalid route")
	}
	gcm, aad, err := rulesEnvelopeParams(key, "cluster", "sandbox")
	if err != nil {
		t.Fatal(err)
	}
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
