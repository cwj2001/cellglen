package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egressbroker"
)

func TestSubstitutionReceiptRequiresAllFourSurfaces(t *testing.T) {
	const value = `synthetic +"&?#`
	mux := http.NewServeMux()
	mux.HandleFunc("POST /substitution/{token}", echoSubstitution)
	uri := "/substitution/" + url.PathEscape(value) + "?token=" + url.QueryEscape(value)
	for _, tc := range []struct{ media, body string }{
		{"application/json", `{"token":"synthetic +\"&?#"}`},
		{"application/x-www-form-urlencoded", "token=" + url.QueryEscape(value)},
	} {
		for _, key := range []string{value, "stale"} {
			r := httptest.NewRequest("POST", uri, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.media)
			r.Header.Set("X-CellGlen-Token", key)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if key != value {
				if w.Code != 400 || w.Body.Len() != 0 {
					t.Fatal("fixture accepted mismatched credential surfaces")
				}
				continue
			}
			want := fmt.Sprintf("%x\n%s\n/substitution/%s\ntoken=%s\n%s\n", sha256.Sum256([]byte(value)), value, url.PathEscape(value), url.QueryEscape(value), tc.body)
			if w.Code != 200 || w.Body.String() != want {
				t.Fatal("missing raw or encoded receipt")
			}
		}
	}
}

func TestEchoReceiptSurvivesBrokerRedaction(t *testing.T) {
	const value = "Bearer synthetic-rotated-value"
	r := httptest.NewRequest("GET", "https://api.mock.test/echo", nil)
	r.Header.Set("X-CellGlen-Injected", value)
	w := httptest.NewRecorder()
	echoHeaders(w, r)
	guest := egressbroker.RedactingReader(w.Body, []string{value}, "[REDACTED]")
	var result struct {
		Headers  map[string]string `json:"headers"`
		Receipts map[string]string `json:"headerSHA256"`
	}
	decoder := json.NewDecoder(guest)
	if err := decoder.Decode(&result); err != nil || decoder.Decode(&result) != io.EOF {
		t.Fatal("invalid redacted echo response")
	}
	if result.Headers["X-Cellglen-Injected"] != "[REDACTED]" || result.Receipts["x-cellglen-injected"] != fmt.Sprintf("%x", sha256.Sum256([]byte(value))) {
		t.Fatal("redacted response did not preserve the upstream receipt")
	}
}
