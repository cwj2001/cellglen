package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func auditAuthority(t *testing.T) (*authority, state, []egress.RuleIdentity) {
	t.Helper()
	slots, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	s := state{ID: "owned", Index: 7, Receipt: firecracker.NetworkReceipt{
		Version: 1, Birth: "birth-7", BootID: "01234567-89ab-cdef-0123-456789abcdef",
		NamespaceDevice: 1, NamespaceInode: 7, CompilerVersion: egress.CompilerVersion,
		Generation: 1, PolicyDigest: digest, PlanDigest: digest, EnforcementDigest: digest,
	}}
	rules := []egress.RuleIdentity{{Number: 0, ID: "terminal-deny", Class: "deny"}, {Number: 1, ID: digest, Class: "broker"}}
	h := &authority{config: testDaemonConfig(os.Geteuid()), slots: slots, bootID: s.Receipt.BootID, gid: os.Getegid(), slotFileCheck: allowSlotFile}
	t.Cleanup(h.close)
	h.inspectNet = func(got state) ([]netip.Addr, egress.RulesetPlan, error) {
		if got.Receipt != s.Receipt {
			return nil, egress.RulesetPlan{}, errors.New("installed network policy mismatch")
		}
		return nil, egress.RulesetPlan{Rules: rules}, nil
	}
	writeAuditState(t, h, s)
	return h, s, rules
}

func writeAuditState(t *testing.T, h *authority, s state) {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	atomicWriteFile(t, filepath.Join(h.slots.Name(), stateName(s.Index)), raw)
}

func startAuditDaemon(t *testing.T, h *authority) string {
	t.Helper()
	if os.Getegid() == 0 {
		t.Skip("daemon rejects all peers with GID zero")
	}
	policy := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policy, []byte(`{}`))
	srv := newDaemonServer(filepath.Join(shortSocketDir(t), "audit.sock"), policy, nil)
	srv.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
	srv.openAuth = func(*pidfdReaper) (*authority, error) { return h, nil }
	return startTestDaemonServer(t, srv)
}

func auditDaemonRPC(t *testing.T, path, verb string, args ...string) (firecracker.HelperRPCResponse, []byte, *os.File) {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := firecracker.WriteHelperRPCRequest(conn, firecracker.HelperRPCRequest{Verb: verb, Args: args}, nil); err != nil {
		t.Fatal(err)
	}
	resp, out, fd, err := firecracker.ReadHelperRPCResponse(conn)
	if fd != nil {
		t.Cleanup(func() { _ = fd.Close() })
	}
	if err != nil {
		t.Fatal(err)
	}
	// The connection is closed after the daemon's copy of the descriptor.
	var extra [1]byte
	if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
		t.Fatalf("trailing RPC data or no completion: %d, %v", n, err)
	}
	return resp, out, fd
}

func TestAuditDaemonPassesExclusiveFDAndRefreshesRules(t *testing.T) {
	h, s, rules := auditAuthority(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	var opens atomic.Int32
	h.openAuditFD = func(slot int, group uint16) (*os.File, error) {
		if slot != s.Index || group != h.config.AuditSettings().Group || opens.Add(1) != 1 {
			return nil, errors.New("unexpected group bind")
		}
		return w, nil
	}
	path := startAuditDaemon(t, h)
	for _, verb := range []string{"net-audit-open", "net-audit-rules"} {
		resp, out, fd := auditDaemonRPC(t, path, verb, "--id", s.ID, "--slot", "7")
		payload, err := firecracker.DecodeAuditOpenResponse(out)
		if !resp.OK || err != nil || payload.Receipt != s.Receipt || !slices.Equal(payload.Rules, rules) {
			t.Fatalf("%s: %+v payload=%+v err=%v", verb, resp, payload, err)
		}
		if verb == "net-audit-rules" {
			if fd != nil || resp.HasFD || opens.Load() != 1 {
				t.Fatal("refresh acquired a second reader")
			}
			continue
		}
		if fd == nil || !resp.HasFD {
			t.Fatal("open did not transfer an FD")
		}
		if _, err := fd.WriteString("nflog"); err != nil {
			t.Fatal(err)
		}
		_ = fd.Close()
		_ = r.SetReadDeadline(time.Now().Add(time.Second))
		if data, err := io.ReadAll(r); string(data) != "nflog" || err != nil {
			t.Fatalf("wrong descriptor or daemon kept a writer: %q, %v", data, err)
		}
	}
	if got, err := h.load(s.Index); err != nil || got.Audit.PID != 0 {
		t.Fatalf("daemon recorded a legacy process: %+v, %v", got.Audit, err)
	}
}

func TestAuditDaemonRejectsUnauthorizedPeer(t *testing.T) {
	for _, verb := range []string{"net-audit-open", "net-audit-rules"} {
		t.Run(verb, func(t *testing.T) {
			h, _, _ := auditAuthority(t)
			h.config.NodeUID++
			var inspected atomic.Bool
			h.inspectNet = func(state) ([]netip.Addr, egress.RulesetPlan, error) {
				inspected.Store(true)
				return nil, egress.RulesetPlan{}, errors.New("unauthorized inspection")
			}
			resp, out, fd := auditDaemonRPC(t, startAuditDaemon(t, h), verb, "--id", "owned", "--slot", "7")
			if resp.OK || !strings.Contains(resp.Error, "peer UID") || fd != nil || len(out) != 0 || inspected.Load() {
				t.Fatalf("unauthorized audit RPC: %+v", resp)
			}
		})
	}
}

func TestAuditDaemonRejectsUnsafeAttachments(t *testing.T) {
	h, s, _ := auditAuthority(t)
	var opens atomic.Int32
	h.openAuditFD = func(int, uint16) (*os.File, error) {
		opens.Add(1)
		return nil, errors.New("unexpected group bind")
	}
	path := startAuditDaemon(t, h)
	reject := func(verb, want string, args ...string) {
		t.Helper()
		resp, out, fd := auditDaemonRPC(t, path, verb, args...)
		if resp.OK || resp.Error == "" || (want != "" && resp.Error != want) || len(out) != 0 || fd != nil || opens.Load() != 0 {
			t.Fatalf("%s %q: got %+v, fd=%v, want refusal %q", verb, args, resp, fd, want)
		}
	}
	args := []string{"--id", s.ID, "--slot", "7"}
	reject("net-audit", `unknown verb "net-audit"`, args...)
	for _, verb := range []string{"net-audit-open", "net-audit-rules"} {
		for _, bad := range [][]string{
			append(args, "--snapshot", "x"), append(args, "--mode", "cold"), append(args, "trailing"),
			{"--id", "../other", "--slot", "7"}, {"--id", s.ID}, {"--slot", "7"},
			{"--id", s.ID, "--slot", "0"}, {"--id", s.ID, "--slot", "32768"},
			{"--id", s.ID, "--slot", "8"}, {"--id", "other", "--slot", "7"},
		} {
			reject(verb, "", bad...)
		}
	}
	identity, alive, err := firecracker.ProcessIdentity(os.Getpid())
	if err != nil || !alive {
		t.Fatalf("live identity: %v %v", alive, err)
	}
	s.Audit = identity
	writeAuditState(t, h, s)
	reject("net-audit-open", "audit reader already attached", args...)
	s.Receipt.EnforcementDigest = strings.Repeat("b", 64)
	writeAuditState(t, h, s)
	for _, verb := range []string{"net-audit-open", "net-audit-rules"} {
		reject(verb, "installed network policy mismatch", args...)
	}
}

func TestAuditOpenCLIAndErrorOwnership(t *testing.T) {
	h, s, _ := auditAuthority(t)
	args := []string{"--id", s.ID, "--slot", "7"}
	if err := h.dispatchVerb(t.Context(), h.gid, "net-audit-open", args, nil, io.Discard); err == nil || err.Error() != "net-audit-open requires vmm-helper daemon" {
		t.Fatalf("CLI open: %v", err)
	}
	if err := h.dispatchVerb(t.Context(), h.gid, "net-audit-rules", args, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, failOpen := range []bool{true, false} {
		file, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		h.openAuditFD = func(int, uint16) (*os.File, error) {
			if failOpen {
				return file, errors.New("namespace restore failed")
			}
			return file, nil
		}
		// A read-only file forces the response encoder to fail after open.
		fd, err := h.dispatchAuditOpen(args, file)
		if err == nil || fd != nil {
			t.Fatal("dispatch returned an FD after failure")
		}
		if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
			_ = file.Close()
			t.Fatalf("failure leaked a descriptor: %v", err)
		}
	}
	h.inspectNet = nil
	if _, err := h.handleAuditRules(s.ID, s.Index); err == nil || err.Error() != "network policy receipt missing or incompatible" {
		t.Fatalf("production inspection accepted missing policy: %v", err)
	}
}

func TestAuditDaemonOversizedReplyClosesFD(t *testing.T) {
	h, _, _ := auditAuthority(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	h.openAuditFD = func(int, uint16) (*os.File, error) { return w, nil }
	h.inspectNet = func(state) ([]netip.Addr, egress.RulesetPlan, error) {
		longID := strings.Repeat("a", firecracker.MaxHelperRPCOutputBytes)
		return nil, egress.RulesetPlan{Rules: []egress.RuleIdentity{{ID: longID}}}, nil
	}
	resp, out, fd := auditDaemonRPC(t, startAuditDaemon(t, h), "net-audit-open", "--id", "owned", "--slot", "7")
	if resp.OK || resp.Error != "helper RPC output exceeds bound" || fd != nil || len(out) != 0 {
		t.Fatalf("oversize response: %+v, fd=%v", resp, fd)
	}
	_ = r.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("daemon retained descriptor: %v", err)
	}
}

func TestNFLOGConfigResultDistinguishesBusyGroup(t *testing.T) {
	for _, tc := range []struct {
		code      int32
		bindGroup bool
		want      string
	}{
		{0, false, ""},
		{0, true, ""},
		{-int32(unix.EBUSY), false, "audit reader already attached"},
		{-int32(unix.EBUSY), true, "audit reader already attached"},
		{-int32(unix.EPERM), true, "audit reader already attached"},
		{-int32(unix.EPERM), false, "NFLOG configuration refused"},
		{-int32(unix.EINVAL), true, "NFLOG configuration refused"},
	} {
		var payload [4]byte
		binary.NativeEndian.PutUint32(payload[:], uint32(tc.code))
		err := nflogConfigResult(payload[:], tc.bindGroup)
		if (err == nil) != (tc.want == "") || err != nil && err.Error() != tc.want {
			t.Fatalf("ack code %d (bindGroup=%t): got %v, want %q", tc.code, tc.bindGroup, err, tc.want)
		}
	}
	if err := nflogConfigResult([]byte{0, 0, 0}, true); err == nil {
		t.Fatal("short acknowledgement accepted")
	}
}
