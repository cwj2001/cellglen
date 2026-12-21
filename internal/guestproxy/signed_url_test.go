package guestproxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSignedFileWireFormatsAndClaimBinding(t *testing.T) {
	const token = "sandbox-current-token"
	const path = "/tmp/a:b + %/你好.txt"
	now := time.Unix(100, 0)
	for _, expiration := range []string{"", "101"} {
		for _, user := range []string{"", "alice"} {
			for method, op := range map[string]string{"GET": "read", "POST": "write"} {
				prefix := path + ":" + op + ":" + user + ":"
				v1 := prefix + token
				if expiration != "" {
					v1 += ":" + expiration
				}
				sum := sha256.Sum256([]byte(v1))
				mac := hmac.New(sha256.New, []byte(token))
				mac.Write([]byte(prefix + expiration))
				for _, signature := range []string{"v1_" + base64.RawStdEncoding.EncodeToString(sum[:]), "v2_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))} {
					q := url.Values{"path": {path}, "signature": {signature}}
					if user != "" {
						q.Set("username", user)
					}
					if expiration != "" {
						q.Set("signature_expiration", expiration)
					}
					want := SignedFileAuth{Path: path, Operation: op, Username: user, Signature: signature, Expiration: expiration}
					auth, err := ParseSignedFileQuery(method, q.Encode(), now)
					if signature[:3] == "v2_" && expiration == "" {
						if err == nil || err.Status != 401 || VerifySignedFile(token, want, now) {
							t.Fatal("v2 without expiration accepted")
						}
						continue
					}
					if err != nil || auth != want || !VerifySignedFile(token, auth, now) {
						t.Fatalf("wire signature rejected: %s %s %q %q: %v", signature[:3], method, user, expiration, err)
					}
					if VerifySignedFile("", auth, now) || VerifySignedFile("wrong", auth, now) || expiration != "" && VerifySignedFile(token, auth, time.Unix(101, 0)) {
						t.Fatal("bad token or expired signature accepted")
					}
					for name, change := range map[string]func(*SignedFileAuth){
						"other file": func(a *SignedFileAuth) { a.Path += "x" },
						"other operation": func(a *SignedFileAuth) {
							if a.Operation == "read" {
								a.Operation = "write"
							} else {
								a.Operation = "read"
							}
						},
						"other user": func(a *SignedFileAuth) {
							if a.Username == "" {
								a.Username = "alice"
							} else {
								a.Username = ""
							}
						},
						"expiry":  func(a *SignedFileAuth) { a.Expiration = "102" },
						"tamper":  func(a *SignedFileAuth) { a.Signature = a.Signature[:3] + strings.Repeat("0", len(a.Signature)-3) },
						"version": func(a *SignedFileAuth) { a.Signature = "v3_" + a.Signature[3:] },
					} {
						bad := auth
						change(&bad)
						if VerifySignedFile(token, bad, now) {
							t.Fatalf("%s accepted for %s", name, signature[:3])
						}
					}
				}
			}
		}
	}
}

func TestSignedFileQueryStrictParsing(t *testing.T) {
	now := time.Unix(100, 0)
	q := url.Values{"signature": {"v1_test"}, "username": {"u"}, "path": {"file"}, "signature_expiration": {"101"}}
	refuse := func(method, query string, status int) {
		t.Helper()
		auth, problem := ParseSignedFileQuery(method, query, now)
		if problem == nil || problem.Status != status || auth != (SignedFileAuth{}) {
			t.Fatalf("expected %d for %s %.160s, got %v", status, method, query, problem)
		}
	}
	for key := range q {
		refuse("GET", q.Encode()+"&"+key+"=", 401)
	}
	for _, query := range []string{"", "path=file", "signature=v1_a", "path=file&signature=", "path=file&signature=v3_x", q.Encode() + ";x=1", q.Encode() + "&x=%zz", q.Encode() + "&%70ath=other"} {
		refuse("GET", query, 401)
	}
	refuse("PUT", q.Encode(), 401)
	for _, exp := range []string{"+101", "-1", "0", "0101", " 101", "101 ", "101.0", "١٠١", "9223372036854775808", "99", "100"} {
		q.Set("signature_expiration", exp)
		refuse("POST", q.Encode(), 401)
	}
	q.Del("signature_expiration")
	for _, user := range []string{"u:r", "u\n", "u\r", "u\x00", strings.Repeat("a", 129)} {
		q.Set("username", user)
		refuse("GET", q.Encode(), 401)
	}
	q.Del("username")
	for _, path := range []string{"..", "../a", "/a/..", `/a\..\b`, `..\b`, "/a/../b", "a\x00", "x\r", "a\n", strings.Repeat("x", 4097)} {
		q.Set("path", path)
		refuse("GET", q.Encode(), 400)
		if VerifySignedFile("token", SignedFileAuth{Path: path, Operation: "read", Signature: SignFileV1("token", path, "read", "", "")}, now) {
			t.Fatal("valid signature bypassed path restrictions")
		}
	}
	q.Set("path", strings.Repeat("a", 4096))
	q.Set("username", strings.Repeat("a", 128))
	if _, err := ParseSignedFileQuery("GET", q.Encode(), now); err != nil {
		t.Fatalf("valid boundary rejected: %v", err)
	}
}

func TestSignedFileInspectionRejectsArchiveExtraction(t *testing.T) {
	r := request(http.MethodPost, "/files")
	key := r.Header.Get("X-Access-Token")
	r.Header.Del("X-Access-Token")
	q := url.Values{"path": {"/tmp/files"}, "signature": {SignFileV1(key, "/tmp/files", "write", "", "")}}.Encode()
	r.URL.RawQuery = q
	if selected, problem := Inspect(r, "/files"); problem != nil || selected.SignedFile == nil {
		t.Fatalf("ordinary signed write denied: %+v, %v", selected, problem)
	}
	for _, extract := range []string{"extract=tar", "%65xtract=tar", "extract=", "extract", "extract=tar&extract="} {
		r.URL.RawQuery = q + "&" + extract
		if _, problem := Inspect(r, "/files"); problem == nil || problem.Status != http.StatusUnauthorized {
			t.Errorf("signed write authorized extraction query %q: %v", extract, problem)
		}
	}
	r.Header.Set("X-Access-Token", key)
	r.URL.RawQuery = "path=%2Ftmp%2Ffiles&extract=tar"
	if selected, problem := Inspect(r, "/files"); problem != nil || selected.SignedFile != nil {
		t.Fatalf("full token did not preserve authenticated extraction: %+v, %v", selected, problem)
	}
}

func TestSignedFileInspectionIsRestrictedToFiles(t *testing.T) {
	r := request(http.MethodGet, "/files")
	r.Header.Del("X-Access-Token")
	r.URL.RawQuery = "path=f&signature=v2_example&signature_expiration=101"
	opts := InspectOptions{Now: func() time.Time { return time.Unix(100, 0) }}
	got, err := InspectWithOptions(r, "/tmp/../%66iles", opts)
	if err != nil || got.Path != "/files" || got.Token != "" || got.SignedFile == nil || got.SignedFile.Operation != "read" {
		t.Fatalf("signed selection lost: %+v, %v", got, err)
	}
	for _, route := range []string{"/health", "/files/compose", "/process.Process/Start", "/init"} {
		if _, err := InspectWithOptions(r, route, opts); err == nil || err.Status != 401 {
			t.Errorf("signed URL authorized %s", route)
		}
	}
	r.SetBasicAuth("other", "")
	if _, err := InspectWithOptions(r, "/files", opts); err == nil || err.Status != 401 {
		t.Fatal("Basic auth overrode signed user")
	}
	r.Header.Del("Authorization")
	for _, tokens := range [][]string{nil, {""}, {"token", "token"}} {
		r.Header["X-Access-Token"] = tokens
		if _, err := InspectWithOptions(r, "/files", opts); err == nil || err.Status != 401 {
			t.Fatal("bad token downgraded to signature")
		}
	}
	r.Header.Set("X-Access-Token", "token")
	if got, err := Inspect(r, "/files"); err != nil || got.SignedFile != nil || got.Token != "token" {
		t.Fatal("token did not take precedence over expired query")
	}
}
