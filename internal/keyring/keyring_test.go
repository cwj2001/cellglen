package keyring

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestKeyringStrictFormat(t *testing.T) {
	key := strings.Repeat("ab", 32)
	for _, raw := range []string{
		`{"activeKeyId":"k1","keys":{"k1":"KEY"}} null`,
		`{"activeKeyId":"k1","keys":{"k1":"KEY"},"extra":true}`,
		`{"activeKeyId":"k1","activeKeyId":"k1","keys":{"k1":"KEY"}}`,
		`{"activeKeyId":"k1","keys":{"k1":"KEY"},"keys":{"k1":"KEY"}}`,
		`{"activeKeyId":"k1","keys":{"k1":"KEY","\u006b1":"KEY"}}`,
		`{"activeKeyId":"k1","keys":{"k2":"KEY"}}`,
		`{"activeKeyId":"k1","keys":{"k1":null,"k2":"KEY"}}`,
		`{"activeKeyId":null,"keys":{"k1":"KEY"}}`,
		`{"activeKeyId":"k1","keys":null,"missing":"KEY"}`,
		`{"activeKeyId":"k:1","keys":{"k:1":"KEY"}}`,
	} {
		raw = strings.ReplaceAll(raw, "KEY", key)
		if ring, err := Parse([]byte(raw), bytes.TrimSpace, 256); err == nil {
			ring.Clear()
			t.Fatal("accepted malformed keyring")
		}
	}
}

func TestKeyringEnvelopeRotation(t *testing.T) {
	const secret = "fixture-secret"
	k1, k2 := strings.Repeat("01", 32), strings.Repeat("02", 32)
	parse := func(active, keys string) *Ring {
		t.Helper()
		raw := fmt.Appendf(nil, `{"activeKeyId":%q,"keys":{%s}}`, active, keys)
		r, err := Parse(raw, bytes.TrimSpace, 256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Clear)
		return r
	}
	keys := fmt.Sprintf(`"k1":%q,"k2":%q,"x2":%q`, k1, k2, k2)
	old := parse("k1", keys)
	active := parse("k2", keys)
	retired := parse("k2", fmt.Sprintf(`"k2":%q`, k2))
	legacy, err := Legacy(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Clear()
	aad := []byte("bound identity")
	checkedOpen := func(r *Ring, blob []byte, wantCurrent bool) {
		t.Helper()
		got, current, err := r.Open(blob, aad)
		defer clear(got)
		if err != nil || string(got) != secret || current != wantCurrent {
			t.Fatalf("envelope not resolved or incorrectly marked current: %v, current=%v", err, current)
		}
	}
	for _, writer := range []*Ring{old, legacy} {
		blob, err := writer.Seal([]byte(secret), aad)
		if err != nil {
			t.Fatal(err)
		}
		checkedOpen(active, blob, false)
		if _, _, err := retired.Open(blob, aad); err == nil {
			t.Fatal("retired key decrypted old data")
		}
	}
	blob, err := active.Seal([]byte(secret), aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(blob, []byte("CGKR1:2:k2:")) {
		t.Fatal("active label missing")
	}
	checkedOpen(retired, blob, true)
	checkedOpen(old, blob, false) // Old active writer can read the staged next key.
	for _, malformed := range [][]byte{
		append([]byte("CGKR1:02:k2:"), blob[len("CGKR1:2:k2:"):]...),
		append([]byte("CGKR1:2:x2:"), blob[len("CGKR1:2:k2:"):]...), // same key, different associated header
		append([]byte("CGKR1:2:x9:"), blob[len("CGKR1:2:k2:"):]...),
		blob[:len(blob)-1],
	} {
		if _, _, err := active.Open(malformed, aad); err == nil {
			t.Fatal("accepted malformed envelope")
		}
	}
	if _, _, err := active.Open(blob, []byte("other identity")); err == nil {
		t.Fatal("changed associated data was accepted")
	}
}
