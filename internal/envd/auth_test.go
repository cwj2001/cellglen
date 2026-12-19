package envd

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

func TestSignedFileHMACWithoutAccessToken(t *testing.T) {
	for _, explicit := range []bool{true, false} {
		t.Run("username="+strconv.FormatBool(explicit), func(t *testing.T) {
			_, h, user := newTestServer(t)
			dir := t.TempDir()
			initTestServer(t, h, testTokenA, user, dir, nil)
			path := filepath.Join(dir, "signed + file.bin")
			expires := strconv.FormatInt(time.Now().Add(time.Minute).Unix(), 10)
			username := ""
			if explicit {
				username = user
			}
			sign := func(token, target, op, exp string) url.Values {
				q := url.Values{
					"path":      {target},
					"signature": {guestproxy.SignFileHMAC(token, target, op, username, exp)},
				}
				if explicit {
					q.Set("username", username)
				}
				if exp != "" {
					q.Set("signature_expiration", exp)
				}
				return q
			}
			checkFile := func(want string) {
				t.Helper()
				if data, err := os.ReadFile(path); err != nil || string(data) != want {
					t.Fatalf("file on disk = %q, want %q: %v", data, want, err)
				}
			}
			// An empty token tells doReq to omit X-Access-Token entirely.
			roundTrip := func(token, payload string) {
				t.Helper()
				write := sign(token, path, "write", expires)
				post := doReq(t, h, http.MethodPost, "/files?"+write.Encode(), "", strings.NewReader(payload), nil)
				if post.Code != http.StatusOK {
					t.Fatalf("signed upload: %d %s", post.Code, post.Body)
				}
				checkFile(payload)
				read := sign(token, path, "read", expires)
				get := doReq(t, h, http.MethodGet, "/files?"+read.Encode(), "", nil, nil)
				if get.Code != http.StatusOK || get.Body.String() != payload {
					t.Fatalf("signed download: %d %q, want %q", get.Code, get.Body, payload)
				}
			}
			const original = "private file bytes\x00\xff\n"
			roundTrip(testTokenA, original)

			reject := func(reason, method string, q url.Values) {
				t.Helper()
				var body io.Reader
				if method == http.MethodPost {
					body = strings.NewReader("unauthorized overwrite")
				}
				r := doReq(t, h, method, "/files?"+q.Encode(), "", body, nil)
				if r.Code != http.StatusUnauthorized || strings.Contains(r.Body.String(), original) {
					t.Errorf("%s %s: expected 401 without file contents, got %d %q", method, reason, r.Code, r.Body)
				}
				checkFile(original)
			}
			for _, tc := range []struct{ method, op, wrongOp string }{
				{http.MethodGet, "read", "write"},
				{http.MethodPost, "write", "read"},
			} {
				expired := strconv.FormatInt(time.Now().Unix(), 10)
				reject("expired", tc.method, sign(testTokenA, path, tc.op, expired))
				reject("missing expiration", tc.method, sign(testTokenA, path, tc.op, ""))
				reject("wrong operation", tc.method, sign(testTokenA, path, tc.wrongOp, expires))

				q := sign(testTokenA, path, tc.op, expires)
				q.Set("signature", q.Get("signature")+"x")
				reject("tampered signature", tc.method, q)

				// Target the existing file and a valid user so neither a missing
				// path nor a failed user lookup can mask an authorization bug.
				q = sign(testTokenA, path+".other", tc.op, expires)
				q.Set("path", path)
				reject("tampered path", tc.method, q)
				q = sign(testTokenA, path, tc.op, expires)
				if explicit {
					q.Del("username")
				} else {
					q.Set("username", user)
				}
				reject("tampered username", tc.method, q)
			}

			oldRead := sign(testTokenA, path, "read", expires)
			oldWrite := sign(testTokenA, path, "write", expires)
			rotate := doReq(t, h, http.MethodPost, "/identity/rotate", testTokenA, strings.NewReader(`{"accessToken":"`+testTokenB+`"}`), map[string]string{"Content-Type": "application/json"})
			if rotate.Code != http.StatusNoContent {
				t.Fatalf("rotate identity: %d %s", rotate.Code, rotate.Body)
			}
			reject("old signing token", http.MethodGet, oldRead)
			reject("old signing token", http.MethodPost, oldWrite)
			roundTrip(testTokenB, "new file bytes after rotation\x00")
		})
	}
}
