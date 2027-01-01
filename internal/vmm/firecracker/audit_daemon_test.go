package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/sys/unix"
)

const auditTestHelper = "/usr/local/bin/vmm-helper"

func auditTestRules() []egress.RuleIdentity {
	rules := []egress.RuleIdentity{{Number: 0, ID: "terminal-deny", Class: "deny"}}
	for i, class := range []string{"workload", "dns", "infrastructure", "broker"} {
		rules = append(rules, egress.RuleIdentity{Number: i + 1, ID: strings.Repeat(string("abcd"[i]), 64), Class: class})
	}
	return rules
}

func auditTestReply(t *testing.T, receipt NetworkReceipt) []byte {
	t.Helper()
	b, err := json.Marshal(AuditOpenResponse{Version: 1, Receipt: receipt, Rules: auditTestRules()})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mockAuditDaemon(t *testing.T, verb string, result mockRPCResult) {
	t.Helper()
	setDaemonExpectedUIDForTest(t, uint32(os.Geteuid()))
	path, _ := startMockHelperDaemon(t, func(req HelperRPCRequest, input []byte) mockRPCResult {
		if req.Verb != verb || !slices.Equal(req.Args, []string{"--id", "owned", "--slot", "7"}) || len(input) != 0 {
			t.Errorf("unexpected audit RPC: %+v input=%q", req, input)
		}
		return result
	})
	t.Setenv(HelperDaemonSocketEnv, path)
}

func TestDecodeAuditOpenResponseStrict(t *testing.T) {
	receipt := policyReceipt(t)
	wire := string(auditTestReply(t, receipt))
	got, err := DecodeAuditOpenResponse([]byte(wire))
	if err != nil || got.Receipt != receipt || !slices.Equal(got.Rules, auditTestRules()) {
		t.Fatalf("valid reply: %+v %v", got, err)
	}
	published := receipt
	published.Generation, published.EgressGeneration = 3, 1
	if got, err := DecodeAuditOpenResponse(auditTestReply(t, published)); err != nil || got.Receipt != published {
		t.Fatalf("published audit receipt: %+v %v", got, err)
	}
	for _, tc := range []struct{ from, to string }{
		{`"generation":1`, `"generation":1,"egressGeneration":2`},
		{`"generation":1`, `"generation":2,"egressGeneration":1,"egressGeneration":1`},
		{`"version":1,`, ``}, {`"version":1`, `"version":2`}, {`"version":1`, `"version":null`},
		{`"version":1`, `"Version":1`}, {`"version":1`, `"version":1,"version":1`},
		{`"receipt":`, `"extra":0,"receipt":`}, {`"receipt":`, `"receipt":{},"receipt":`},
		{`"rules":`, `"rules":null,"rules":`}, {`"rules":`, `"Rules":`},
		{`"namespaceDevice":4,`, ``}, {`"namespaceDevice":4`, `"namespaceDevice":null`},
		{`"birth":`, `"birth":"other","birth":`}, {`"birth":`, `"bad":1,"birth":`},
		{`"generation":1`, `"generation":0`}, {`"generation":1`, `"generation":1,"generation":1`},
		{`"Number":1`, `"Number":3`}, {`"Number":0`, `"Number":1`},
		{`"terminal-deny"`, `"other"`}, {`"deny"`, `"dns"`}, {`"workload"`, `"deny"`},
		{strings.Repeat("a", 64), strings.Repeat("A", 64)}, {`"broker"`, `"unknown"`},
	} {
		bad := strings.Replace(wire, tc.from, tc.to, 1)
		if _, err := DecodeAuditOpenResponse([]byte(bad)); err == nil {
			t.Errorf("accepted %q replaced by %q", tc.from, tc.to)
		}
	}
	prefix := wire[:strings.Index(wire, `,"rules":`)]
	for _, bad := range []string{wire + ` {}`, prefix + `}`, prefix + `,"rules":null}`, prefix + `,"rules":[]}`, `{"version":1,"rules":[]}`} {
		if _, err := DecodeAuditOpenResponse([]byte(bad)); err == nil {
			t.Errorf("accepted invalid envelope: %s", bad)
		}
	}
	rules := make([]egress.RuleIdentity, egress.MaxExpansion+1)
	rules[0] = got.Rules[0]
	for i := 1; i < len(rules); i++ {
		rules[i] = got.Rules[1]
		rules[i].Number = i
	}
	if validateAuditRules(rules[:egress.MaxExpansion]) != nil || validateAuditRules(rules) == nil {
		t.Fatal("incorrect expansion boundary")
	}
}

func TestAuditDaemonInputValidation(t *testing.T) {
	r := policyReceipt(t)
	for _, tc := range []struct {
		helper, id string
		slot       int
		receipt    NetworkReceipt
	}{
		{"relative", "owned", 7, r}, {"/opt/../helper", "owned", 7, r}, {"/helper", "../id", 7, r},
		{"/helper", "owned", 0, r}, {"/helper", "owned", 32768, r}, {"/helper", "owned", 7, NetworkReceipt{}},
	} {
		_, openErr := OpenAudit(t.Context(), tc.helper, "", tc.id, tc.slot, tc.receipt)
		_, rulesErr := RefreshAuditRules(t.Context(), tc.helper, tc.id, tc.slot, tc.receipt)
		if !errors.Is(openErr, ErrNetworkIntegrity) || !errors.Is(rulesErr, ErrNetworkIntegrity) {
			t.Errorf("invalid attachment: open=%v rules=%v", openErr, rulesErr)
		}
	}
}

func TestOpenAuditDaemonRejectsAndClosesFD(t *testing.T) {
	receipt := policyReceipt(t)
	other := receipt
	other.Generation++
	valid := auditTestReply(t, receipt)
	for _, tc := range []struct {
		name      string
		output    []byte
		integrity bool
	}{
		{"not_netlink", valid, false}, {"wrong_receipt", auditTestReply(t, other), true},
		{"malformed", []byte(`{"version":1}`), true}, {"bad_rules", []byte(strings.Replace(string(valid), "terminal-deny", "other", 1)), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			mockAuditDaemon(t, "net-audit-open", mockRPCResult{resp: HelperRPCResponse{OK: true}, output: tc.output, fd: w})
			stream, err := OpenAudit(t.Context(), auditTestHelper, "", "owned", 7, receipt)
			if stream != nil || err == nil || errors.Is(err, ErrNetworkIntegrity) != tc.integrity {
				t.Fatalf("open: stream=%v err=%v", stream, err)
			}
			_ = r.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := r.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("leaked SCM_RIGHTS writer: %v", err)
			}
		})
	}
	t.Run("missing_fd", func(t *testing.T) {
		mockAuditDaemon(t, "net-audit-open", mockRPCResult{resp: HelperRPCResponse{OK: true}, output: valid})
		_, err := OpenAudit(t.Context(), auditTestHelper, "", "owned", 7, receipt)
		if err == nil || err.Error() != "audit attachment receipt mismatch or unavailable" || errors.Is(err, ErrNetworkIntegrity) {
			t.Fatalf("missing FD: %v", err)
		}
	})
	t.Run("wrong_netlink_protocol", func(t *testing.T) {
		file := auditNetlinkFile(t, unix.NETLINK_ROUTE)
		_, err := openInProcessAuditStream(t.Context(), "owned", receipt, auditTestRules(), file)
		if err == nil || err.Error() != "NFLOG protocol required" || file.Fd() != ^uintptr(0) {
			t.Fatalf("routing socket accepted or leaked: %v", err)
		}
	})
}

func TestAuditDaemonErrorsAreSanitized(t *testing.T) {
	marker := installFailingSudoSentinel(t)
	receipt := policyReceipt(t)
	for _, tc := range []struct {
		message, reason string
		integrity       bool
	}{
		{"egress_not_permitted", "egress_not_permitted", false},
		{"egress_restore_incompatible", "egress_restore_incompatible", true},
		{"egress_expansion_limit", "egress_expansion_limit", false},
		{"network policy receipt missing or incompatible", "network_policy_receipt_invalid", true},
		{"network namespace identity mismatch", "network_namespace_mismatch", true},
		{"compiled network receipt mismatch", "network_plan_mismatch", true},
		{"installed network policy mismatch", "network_enforcement_mismatch", true},
		{"nft projection inspection unavailable", "nft_inspection_unavailable", true},
		{"audit reader already attached", "audit_reader_already_attached", false},
		{"installed network policy mismatch\n/private/path", "", false},
		{strings.Repeat(" ", 1024) + "egress_restore_incompatible", "", false},
		{"private helper diagnostic", "", false},
	} {
		for _, verb := range []string{"net-audit-open", "net-audit-rules"} {
			t.Run(verb+"/"+tc.reason, func(t *testing.T) {
				mockAuditDaemon(t, verb, mockRPCResult{resp: HelperRPCResponse{Error: tc.message}})
				var err error
				if verb == "net-audit-open" {
					_, err = OpenAudit(t.Context(), auditTestHelper, "", "owned", 7, receipt)
				} else {
					_, err = RefreshAuditRules(t.Context(), auditTestHelper, "owned", 7, receipt)
				}
				want := "audit attachment receipt mismatch or unavailable"
				if tc.reason != "" {
					want = "audit attachment failed: " + tc.reason
				}
				if err == nil || err.Error() != want || errors.Is(err, ErrNetworkIntegrity) != tc.integrity {
					t.Fatalf("got %v, want %s (integrity=%v)", err, want, tc.integrity)
				}
			})
		}
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("daemon refusal fell back to sudo: %v", err)
	}
}

func TestRefreshAuditRules(t *testing.T) {
	receipt := policyReceipt(t)
	mockAuditDaemon(t, "net-audit-rules", mockRPCResult{resp: HelperRPCResponse{OK: true}, output: auditTestReply(t, receipt)})
	rules, err := RefreshAuditRules(t.Context(), auditTestHelper, "owned", 7, receipt)
	if err != nil || !slices.Equal(rules, auditTestRules()) {
		t.Fatalf("refresh: %+v %v", rules, err)
	}
	receipt.Generation++
	if _, err := RefreshAuditRules(t.Context(), auditTestHelper, "owned", 7, receipt); !errors.Is(err, ErrNetworkIntegrity) {
		t.Fatalf("stale refresh: %v", err)
	}
}

func TestOpenAuditLegacyFallback(t *testing.T) {
	receipt := policyReceipt(t)
	attached := AuditMessage{Version: 1, SandboxID: "owned", Kind: "attached", Reason: "attach", Birth: receipt.Birth, BootID: receipt.BootID, PolicyDigest: receipt.PolicyDigest, Generation: receipt.Generation, Receipt: &receipt, ReceivedAt: time.Now().UTC()}
	b, err := json.Marshal(attached)
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := `#!/bin/sh
[ "$#" = 7 ] && [ "$*" = "-n /usr/local/bin/vmm-helper net-audit --id owned --slot 7" ] || exit 42
printf '%s\n' "$ATTACHED"
`
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("ATTACHED", string(b))
	setDaemonAutoSocketPathForTest(t, filepath.Join(shortSocketDir(t), "absent.sock"))
	for _, mode := range []string{"off", "absent"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv(HelperDaemonSocketEnv, "off")
			if mode == "absent" {
				if err := os.Unsetenv(HelperDaemonSocketEnv); err != nil {
					t.Fatal(err)
				}
			}
			stream, err := OpenAudit(t.Context(), auditTestHelper, "", "owned", 7, receipt)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			first, err := stream.Next()
			if stream.IsInProcess() || err != nil || first.Kind != "attached" || first.Receipt == nil || *first.Receipt != receipt {
				t.Fatalf("legacy attach: %+v %v", first, err)
			}
			if stream.UpdateReceipt(receipt, auditTestRules()) == nil {
				t.Fatal("updated a CLI stream")
			}
			if _, err := RefreshAuditRules(t.Context(), auditTestHelper, "owned", 7, receipt); err == nil || err.Error() != "audit helper daemon unavailable" {
				t.Fatalf("legacy refresh: %v", err)
			}
		})
	}
}

func TestLegacyAuditAuthenticatesNativeIDBeforeTranslation(t *testing.T) {
	const nativeID, logicalID = "sb-11111111111111111111111111111111", "logical-sandbox"
	receipt := policyReceipt(t)
	bin := t.TempDir()
	script := `#!/bin/sh
[ "$*" = "-n /usr/local/bin/vmm-helper net-audit --id $AUDIT_NATIVE_ID --slot 7" ] || exit 42
printf '%s\n' "$AUDIT_MESSAGES"
`
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv(HelperDaemonSocketEnv, "off")
	t.Setenv("AUDIT_NATIVE_ID", nativeID)
	encode := func(t *testing.T, messages ...AuditMessage) {
		t.Helper()
		var lines []string
		for _, m := range messages {
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, string(b))
		}
		t.Setenv("AUDIT_MESSAGES", strings.Join(lines, "\n"))
	}
	attached := AuditMessage{Version: 1, SandboxID: nativeID, Kind: "attached", Reason: "attach",
		Birth: receipt.Birth, BootID: receipt.BootID, PolicyDigest: receipt.PolicyDigest,
		Generation: receipt.Generation, Receipt: &receipt, ReceivedAt: time.Now().UTC()}
	heartbeat := attached
	heartbeat.Kind, heartbeat.Reason, heartbeat.Receipt = "heartbeat", "", nil
	logicalAttached := attached
	logicalAttached.SandboxID = logicalID
	foreignHeartbeat := heartbeat
	foreignHeartbeat.SandboxID = "sb-22222222222222222222222222222222"

	t.Run("invalid logical ID", func(t *testing.T) {
		encode(t, attached)
		stream, err := OpenAudit(t.Context(), auditTestHelper, nativeID, "../logical", 7, receipt)
		if stream != nil {
			_ = stream.Close()
		}
		if err == nil {
			t.Fatal("accepted invalid logical identity for an authenticated native run")
		}
	})
	t.Run("logical ID in handshake is not proof", func(t *testing.T) {
		encode(t, logicalAttached)
		stream, err := OpenAudit(t.Context(), auditTestHelper, nativeID, logicalID, 7, receipt)
		if stream != nil {
			_ = stream.Close()
		}
		if !errors.Is(err, ErrNetworkIntegrity) {
			t.Fatalf("accepted pretranslated handshake identity: %v", err)
		}
	})
	t.Run("native observations translated but foreign native rejected", func(t *testing.T) {
		encode(t, attached, heartbeat, foreignHeartbeat)
		stream, err := OpenAudit(t.Context(), auditTestHelper, nativeID, logicalID, 7, receipt)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		for _, kind := range []string{"attached", "heartbeat"} {
			m, err := stream.Next()
			if err != nil || m.Kind != kind {
				t.Fatalf("legacy %s: %+v %v", kind, m, err)
			}
			checkAuditScope(t, m, logicalID, receipt)
		}
		if m, err := stream.Next(); m != (AuditMessage{}) || !errors.Is(err, ErrNetworkIntegrity) {
			t.Fatalf("accepted foreign helper identity: %+v %v", m, err)
		}
	})
}

func auditNetlinkFile(t *testing.T, protocol int) *os.File {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, protocol)
	if err == unix.EPERM || err == unix.EAFNOSUPPORT {
		t.Skipf("netlink unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "test-netlink")
	t.Cleanup(func() { _ = file.Close() })
	return file
}

func TestOpenAuditDaemonNetlinkLifecycle(t *testing.T) {
	receipt := policyReceipt(t)
	file := auditNetlinkFile(t, unix.NETLINK_NETFILTER)
	link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	mockAuditDaemon(t, "net-audit-open", mockRPCResult{resp: HelperRPCResponse{OK: true}, output: auditTestReply(t, receipt), fd: file})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s, err := OpenAudit(ctx, auditTestHelper, "owned", "logical", 7, receipt)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.IsInProcess() {
		t.Fatal("not in process")
	}
	next := receipt
	next.Generation++
	next.PolicyDigest = strings.Repeat("f", 64)
	if err := s.UpdateReceipt(next, auditTestRules()); err != nil {
		t.Fatal(err)
	}
	first, err := s.Next()
	if err != nil || first.Kind != "attached" || first.Reason != "attach" || first.Receipt == nil || *first.Receipt != receipt || first.LostCountKnown {
		t.Fatalf("attachment: %+v %v", first, err)
	}
	checkAuditScope(t, first, "logical", receipt)
	select {
	case m, ok := <-s.events:
		t.Fatalf("idle stream woke: message=%+v open=%t", m, ok)
	case <-time.After(1150 * time.Millisecond):
	}
	if current, _ := s.auditSnapshot(); current != next {
		t.Fatal("idle reader lost the updated receipt")
	}
	start := time.Now()
	if err := s.Close(); err != nil || time.Since(start) >= 10*time.Millisecond {
		t.Fatalf("idle close took %s: %v", time.Since(start), err)
	}
	if _, err := s.Next(); err != io.EOF {
		t.Fatalf("after Close: %v", err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if target, _ := os.Readlink("/proc/self/fd/" + entry.Name()); target == link {
			t.Fatalf("socket still open as fd %s", entry.Name())
		}
	}
}

func TestOpenAuditNetpollerDoesNotPinOSThreads(t *testing.T) {
	const count = 64
	receipt := policyReceipt(t)
	rules := auditTestRules()
	beforeThreads := pprof.Lookup("threadcreate").Count()
	streams := make([]*AuditStream, 0, count)
	links := make(map[string]bool, count)
	defer func() {
		for _, s := range streams {
			_ = s.Close()
		}
	}()
	for range count {
		file := auditNetlinkFile(t, unix.NETLINK_NETFILTER)
		link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", file.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		links[link] = true
		s, err := openInProcessAuditStream(t.Context(), "owned", receipt, rules, file)
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, s)
	}
	time.Sleep(50 * time.Millisecond)
	afterThreads := pprof.Lookup("threadcreate").Count()
	if delta := afterThreads - beforeThreads; delta >= count/2 {
		t.Fatalf("64 idle in-process audit streams created %d OS threads (before=%d after=%d)", delta, beforeThreads, afterThreads)
	}
	start := time.Now()
	for _, s := range streams {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	streams = nil
	if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
		t.Fatalf("closing %d streams waited for heartbeat: %s", count, elapsed)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if target, _ := os.Readlink("/proc/self/fd/" + entry.Name()); links[target] {
			t.Fatalf("leaked netlink socket %s as fd %s", target, entry.Name())
		}
	}
}

func TestAuditNetlinkCancelAndClose(t *testing.T) {
	for _, concurrent := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		file := auditNetlinkFile(t, unix.NETLINK_NETFILTER)
		link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", file.Fd()))
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		s, err := openInProcessAuditStream(ctx, "owned", policyReceipt(t), auditTestRules(), file)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		if concurrent {
			for range 16 {
				wg.Go(func() { _ = s.Close() })
			}
		}
		cancel()
		select {
		case <-s.done:
		case <-time.After(10 * time.Millisecond):
			t.Fatal("lifetime cancellation failed to wake poll")
		}
		wg.Wait()
		if err := s.Close(); err != nil {
			t.Fatalf("close error: %v", err)
		}
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if target, _ := os.Readlink("/proc/self/fd/" + entry.Name()); target == link {
				t.Fatalf("close did not release netlink FD %s", entry.Name())
			}
		}
	}
}
