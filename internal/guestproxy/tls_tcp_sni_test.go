package guestproxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestTCPSNIWireFormat(t *testing.T) {
	const id = "s7777777-aaaaaaaaaaaaaaaaaaaaaaaaaa"
	const domain = "tcp.example"
	exp := time.Date(2025, 1, 1, 0, 0, 42, 0, time.UTC)
	now := exp.Add(-time.Second)
	host, err := MintTCPSNIHost("secret", id, 6379, "TCP.Example", exp)
	if err != nil {
		t.Fatal(err)
	}
	var wire [40]byte
	wire[0] = 1
	binary.BigEndian.PutUint16(wire[1:3], 6379)
	copy(wire[3:8], []byte{255, 255, 255, 255, 224})
	wire[27] = 42
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte("tcp_sni_v1\x00" + id + ":6379:1735689642"))
	copy(wire[28:], mac.Sum(nil))
	encode := func(raw [40]byte) string { return "t" + new(big.Int).SetBytes(raw[:]).Text(36) + "." + domain }
	if host != encode(wire) {
		t.Fatal("non-interoperable SNI wire format")
	}
	label, suffix, _ := strings.Cut(host, ".")
	if len(label) > 63 || suffix != domain || strings.Contains(label, "-") {
		t.Fatal("not a single wildcard label")
	}
	if _, _, ok := ParseSandboxHost(host, domain); ok {
		t.Fatal("SNI claim selected HTTP routing")
	}
	auth, err := ParseTCPSNIHost(host, domain, now)
	if err != nil || auth.SandboxID != id || auth.Port != 6379 || auth.ExpUnix != exp.Unix() || VerifyTCPSNI("secret", auth, now) != nil {
		t.Fatalf("invalid decoded claim: %v", err)
	}
	if VerifyTCPSNI("rotated", auth, now) == nil || VerifyTCPSNI("secret", auth, exp) == nil {
		t.Fatal("stale SNI claim verified")
	}
	if _, err := ParseTCPSNIHost(host, domain, exp); err == nil {
		t.Fatal("expired SNI parsed")
	}
	for _, bad := range []string{"", "t." + domain, "t0" + host[1:], "x" + host[1:], "t-" + host[1:], "t" + strings.Repeat("z", 62) + "." + domain, "t" + strings.Repeat("a", 63) + "." + domain, strings.ToUpper(host), host + ".", host + ":443", host + ".evil", "extra." + host, label + ".wrong.example"} {
		if _, err := ParseTCPSNIHost(bad, domain, now); err == nil {
			t.Error("accepted malformed hostname")
		}
	}
	for _, mutate := range []func(*[40]byte){
		func(b *[40]byte) { b[0] = 2 }, func(b *[40]byte) { b[7] |= 1 },
		func(b *[40]byte) { binary.BigEndian.PutUint16(b[1:3], core.EnvdPort) },
		func(b *[40]byte) { binary.BigEndian.PutUint16(b[1:3], 0) },
	} {
		bad := wire
		mutate(&bad)
		if _, err := ParseTCPSNIHost(encode(bad), domain, now); err == nil {
			t.Fatal("accepted invalid packed claim")
		}
	}
	for _, index := range []int{2, 3, 8, 27, 28, 39} {
		bad := wire
		bad[index] ^= 1
		forged, err := ParseTCPSNIHost(encode(bad), domain, now)
		if err != nil || VerifyTCPSNI("secret", forged, now) == nil {
			t.Fatalf("claim byte %d not authenticated", index)
		}
	}
}

func TestTCPSNIBoundsAndExecutionIdentity(t *testing.T) {
	const domain = "tcp.example"
	id, err := core.ExecutionIDForOperation("bz2x7zt", false, "operation")
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []int64{tcpSNIEpoch, tcpSNIEpoch + math.MaxUint32} {
		for _, port := range []uint16{1, 5432, 65535} {
			host, err := MintTCPSNIHost("key", id, port, domain, time.Unix(sec, 0))
			now := time.Unix(sec-1, 0)
			auth, parseErr := ParseTCPSNIHost(host, domain, now)
			if err != nil || parseErr != nil || auth.SandboxID != id || auth.Port != port || VerifyTCPSNI("key", auth, now) != nil {
				t.Fatalf("round trip: %v, %v", err, parseErr)
			}
		}
	}
	for _, tc := range []struct {
		token, id, domain string
		port              uint16
		exp               int64
	}{
		{"", id, domain, 1, tcpSNIEpoch}, {"key", "p" + id[1:], domain, 1, tcpSNIEpoch}, {"key", "invalid", domain, 1, tcpSNIEpoch},
		{"key", id, domain, 0, tcpSNIEpoch}, {"key", id, domain, core.EnvdPort, tcpSNIEpoch}, {"key", id, "", 1, tcpSNIEpoch},
		{"key", id, "*.test", 1, tcpSNIEpoch}, {"key", id, domain, 1, tcpSNIEpoch - 1}, {"key", id, domain, 1, tcpSNIEpoch + 1<<32},
	} {
		if _, err := MintTCPSNIHost(tc.token, tc.id, tc.port, tc.domain, time.Unix(tc.exp, 0)); err == nil {
			t.Fatal("minted invalid SNI claim")
		}
	}
}

func TestTCPSNIOnlyAuthorizesPinnedTCP(t *testing.T) {
	id, _ := core.ExecutionIDForOperation("abcdefg", false, "test")
	const key = "current-token"
	i := core.Instance{ID: id, AccessToken: key, Ports: []core.PortMapping{{GuestPort: 8080}, {GuestPort: core.EnvdPort}}, Metadata: map[string]string{TCPPortsMetadata: id + `:[8080]`}}
	host, err := MintTCPSNIHost(key, id, 8080, "tcp.example", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	auth, err := ParseTCPSNIHost(host, "tcp.example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithTCPSNIAuth(t.Context(), auth)
	selected := TargetSelection(ctx, id, "", 8080)
	if !selected.IsTCPTunnel() || selected.CheckAccess(&i, nil) != nil {
		t.Fatal("valid TCP claim denied")
	}
	for _, bad := range []Request{TargetSelection(ctx, id, key, 8080), TargetSelection(ctx, id, "", 8081), TargetSelection(ctx, id, "", core.EnvdPort), TargetSelection(ctx, "other", "", 8080)} {
		if bad.CheckAccess(&i, []int{8080}) == nil {
			t.Fatal("claim changed selectors or credentials")
		}
	}
	r := tcpTestRequest()
	r.Header.Del("X-Access-Token")
	r.Header.Set("E2b-Sandbox-Id", id)
	r.Header.Set(HeaderTCPSNIExp, strconv.FormatInt(auth.ExpUnix, 10))
	r.Header.Set(HeaderTCPSNISig, hex.EncodeToString(auth.Signature[:]))
	policy := TCPTunnelPolicy{Instance: &i, TCPPorts: []uint16{8080}}
	if _, problem := InspectTCPTunnel(r, ""); problem == nil {
		t.Fatal("public headers became authority")
	}
	if _, problem := ValidateTCPTunnelRequest(r, policy); problem == nil {
		t.Fatal("untrusted SNI headers authenticated")
	}
	for _, key := range []string{HeaderTCPSNIExp, HeaderTCPSNISig} {
		bad := r.Clone(t.Context())
		bad.Header.Add(key, bad.Header.Get(key))
		if _, problem := InspectWithOptions(bad, "/", InspectOptions{AllowPublicAppHeader: true}); problem == nil {
			t.Fatal("ambiguous relay credentials")
		}
	}
	relay, problem := InspectWithOptions(r, "/", InspectOptions{AllowPublicAppHeader: true})
	if problem != nil || relay.CheckAccess(&i, nil) != nil {
		t.Fatalf("internal relay refused: %v", problem)
	}
	if _, problem := ValidateTCPTunnelRequest(r, policy); problem != nil {
		t.Fatal(problem)
	}
	for _, grant := range []string{"", "other:[8080]", id + `:[8081]`, id + `:[49983]`} {
		i.Metadata[TCPPortsMetadata] = grant
		if relay.CheckAccess(&i, nil) == nil {
			t.Fatal("missing TCP opt-in accepted")
		}
		if _, problem := ValidateTCPTunnelRequest(r, policy); problem == nil {
			t.Fatal("missing live grant ignored")
		}
	}
	i.Metadata[TCPPortsMetadata] = id + `:[8080]`
	i.AccessToken = "new-token"
	if _, problem := ValidateTCPTunnelRequest(r, policy); problem == nil || problem.Status != http.StatusUnauthorized {
		t.Fatal("stale MAC accepted")
	}
	StripPrivateHeaders(r.Header, nil)
	if r.Header.Get(HeaderTCPSNIExp) != "" || r.Header.Get(HeaderTCPSNISig) != "" {
		t.Fatal("private claim leaked")
	}
}
