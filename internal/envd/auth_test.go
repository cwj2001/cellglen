package envd

import (
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func TestVerifyHMACFileSignature(t *testing.T) {
	var tokens tokenStore
	tokens.Set([]byte(testTokenA))
	const path = "/tmp/hello world"
	for _, exp := range []string{"101", "100", "99", "", "+101", "0101", "101 ", "9223372036854775808"} {
		sig := guestproxy.SignFileHMAC(testTokenA, path, "read", "user", exp)
		verify := func(signature string) bool {
			return tokens.VerifyFileSignature(path, "read", "user", signature, exp, time.Unix(100, 0))
		}
		if verify(sig) != (exp == "101") || verify(sig+"x") {
			t.Errorf("wrong expiry or tampering verdict for %q", exp)
		}
	}
	sig := guestproxy.SignFileHMAC(testTokenA, path, "write", "", "101")
	tokens.Set([]byte(testTokenB))
	if tokens.VerifyFileSignature(path, "write", "", sig, "101", time.Unix(100, 0)) {
		t.Fatal("old HMAC survived token rotation")
	}
}
