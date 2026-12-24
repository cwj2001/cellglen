package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/cwj2001/cellglen/internal/egressbroker"
)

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
