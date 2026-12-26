package firecracker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleDNSReceipt() NetworkReceipt {
	return NetworkReceipt{
		Version:           1,
		Birth:             "birth-dns-1",
		BootID:            "00000000-0000-0000-0000-000000000001",
		NamespaceDevice:   7,
		NamespaceInode:    42,
		PolicyDigest:      strings.Repeat("a", 64),
		CompilerVersion:   1,
		PlanDigest:        strings.Repeat("b", 64),
		EnforcementDigest: strings.Repeat("c", 64),
		Generation:        1,
	}
}

func TestSlotDNSBindingDeterministicAndBounded(t *testing.T) {
	b1, err := SlotDNSBindingFor(1)
	if err != nil {
		t.Fatal(err)
	}
	if b1.Device != "cgv1" || b1.ListenAddr.String() != "10.200.0.2:15353" || b1.PeerAddr.String() != "10.200.0.3" {
		t.Fatalf("unexpected slot 1 binding: %+v", b1)
	}
	b200, err := SlotDNSBindingFor(200)
	if err != nil {
		t.Fatal(err)
	}
	if b200.Device != "cgv200" || b200.ListenAddr.String() != "10.200.1.144:15353" || b200.PeerAddr.String() != "10.200.1.145" {
		t.Fatalf("unexpected slot 200 binding: %+v", b200)
	}
	for _, bad := range []int{0, -1, 32768} {
		if _, err := SlotDNSBindingFor(bad); err == nil {
			t.Fatalf("accepted invalid slot %d", bad)
		}
	}
}

func TestDecodeDomainDNSRequestRejectsCallerGrantsAndMalformedPayloads(t *testing.T) {
	valid := DomainDNSRequest{
		Version:         1,
		Receipt:         sampleDNSReceipt(),
		ExecutionCutoff: time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC),
		Query:           make([]byte, 24),
		TCP:             true,
	}
	raw, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeDomainDNSRequest(raw)
	if err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	if decoded.Receipt != valid.Receipt || !decoded.TCP || len(decoded.Query) != 24 {
		t.Fatalf("decoded mismatch: %+v", decoded)
	}

	// Caller-supplied IP grants, leases, domains, rules, duplicates, short queries, or bad receipts MUST be rejected.
	qB64 := base64.StdEncoding.EncodeToString(make([]byte, 24))
	recJSON, _ := json.Marshal(valid.Receipt)
	for name, bad := range map[string]string{
		"caller_addresses": `{"version":1,"receipt":` + string(recJSON) + `,"executionCutoff":"2026-12-05T13:00:00Z","query":"` + qB64 + `","addresses":["198.51.100.1"]}`,
		"caller_leases":    `{"version":1,"receipt":` + string(recJSON) + `,"executionCutoff":"2026-12-05T13:00:00Z","query":"` + qB64 + `","leases":[]}`,
		"caller_domains":   `{"version":1,"receipt":` + string(recJSON) + `,"executionCutoff":"2026-12-05T13:00:00Z","query":"` + qB64 + `","domains":["api.example.com"]}`,
		"wrong_version":    `{"version":2,"receipt":` + string(recJSON) + `,"executionCutoff":"2026-12-05T13:00:00Z","query":"` + qB64 + `"}`,
		"missing_cutoff":   `{"version":1,"receipt":` + string(recJSON) + `,"query":"` + qB64 + `"}`,
		"short_query":      `{"version":1,"receipt":` + string(recJSON) + `,"executionCutoff":"2026-12-05T13:00:00Z","query":"` + base64.StdEncoding.EncodeToString(make([]byte, 11)) + `"}`,
		"duplicate_field":  `{"version":1,"version":1,"receipt":` + string(recJSON) + `,"executionCutoff":"2026-12-05T13:00:00Z","query":"` + qB64 + `"}`,
		"null_tcp":         `{"version":1,"receipt":` + string(recJSON) + `,"executionCutoff":"2026-12-05T13:00:00Z","query":"` + qB64 + `","tcp":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeDomainDNSRequest([]byte(bad)); err == nil {
				t.Fatalf("accepted invalid domain DNS request %s", name)
			}
		})
	}
}

func TestQueryDomainDNSClientRoundTripAndIntegrityClassification(t *testing.T) {
	replyWire := []byte{0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}
	respRaw, err := json.Marshal(DomainDNSResponse{Version: 1, Reply: replyWire, RCode: 0})
	if err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	helper := filepath.Join(bin, "vmm-helper")
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nshift\nexec \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
if [ "$1" != "net-dns" ]; then
  echo "wrong verb" >&2
  exit 1
fi
cat >/dev/null
if [ -n "$DNS_HELPER_ERR" ]; then
  printf '%s\n' "$DNS_HELPER_ERR" >&2
  exit 1
fi
printf '%s' "$DNS_HELPER_RESP"
`
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("DNS_HELPER_RESP", string(respRaw))
	t.Setenv(HelperDaemonSocketEnv, "off")

	req := DomainDNSRequest{
		Version:         1,
		Receipt:         sampleDNSReceipt(),
		ExecutionCutoff: time.Now().UTC().Add(time.Minute),
		Query:           make([]byte, 24),
	}
	got, err := QueryDomainDNS(context.Background(), helper, "sbx-1", 1, req)
	if err != nil {
		t.Fatalf("QueryDomainDNS failed: %v", err)
	}
	if got.Version != 1 || got.RCode != 0 || len(got.Reply) != len(replyWire) {
		t.Fatalf("unexpected response: %+v", got)
	}

	// Recognized integrity errors from helper stderr MUST map to ErrNetworkIntegrity.
	t.Setenv("DNS_HELPER_ERR", "installed network policy mismatch")
	if _, err := QueryDomainDNS(context.Background(), helper, "sbx-1", 1, req); !errors.Is(err, ErrNetworkIntegrity) {
		t.Fatalf("expected ErrNetworkIntegrity, got %v", err)
	}

	t.Setenv("DNS_HELPER_ERR", "domain_set_full")
	if _, err := QueryDomainDNS(context.Background(), helper, "sbx-1", 1, req); !errors.Is(err, ErrDomainSetFull) || errors.Is(err, ErrNetworkIntegrity) {
		t.Fatalf("expected non-fencing ErrDomainSetFull, got %v", err)
	}

	// Unknown/raw helper stderr MUST NOT leak into returned error text.
	t.Setenv("DNS_HELPER_ERR", "/secret/private/path exploded")
	if _, err := QueryDomainDNS(context.Background(), helper, "sbx-1", 1, req); err == nil || strings.Contains(err.Error(), "/secret/private/path") || errors.Is(err, ErrNetworkIntegrity) {
		t.Fatalf("unexpected raw stderr error: %v", err)
	}
}

func TestQueryDomainDNSDaemonDomainSetFull(t *testing.T) {
	marker := installFailingSudoSentinel(t)
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	req := DomainDNSRequest{
		Version: 1, Receipt: sampleDNSReceipt(),
		ExecutionCutoff: time.Now().Add(time.Minute), Query: make([]byte, 12),
	}
	for _, tc := range []struct {
		name, diagnostic string
		wantFull         bool
	}{
		{"fixed", "domain_set_full", true},
		{"extended", "domain_set_full\nunexpected diagnostic", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, _ := startMockHelperDaemon(t, func(rpc HelperRPCRequest, input []byte) mockRPCResult {
				dns, err := DecodeDomainDNSRequest(input)
				if rpc.Verb != "net-dns" || err != nil || dns.Receipt != req.Receipt {
					t.Errorf("bad net-dns request: verb=%q err=%v", rpc.Verb, err)
				}
				return mockRPCResult{resp: HelperRPCResponse{Error: tc.diagnostic}}
			})
			t.Setenv(HelperDaemonSocketEnv, path)
			_, err := QueryDomainDNS(t.Context(), auditTestHelper, "owned", 7, req)
			if err == nil || errors.Is(err, ErrDomainSetFull) != tc.wantFull || errors.Is(err, ErrNetworkIntegrity) ||
				strings.Contains(err.Error(), "unexpected diagnostic") {
				t.Fatalf("unexpected daemon error: %v", err)
			}
		})
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("daemon refusal fell back to sudo: %v", err)
	}
}
