package firecracker

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"golang.org/x/sys/unix"
)

func auditFrame(typ uint16, payload []byte) []byte {
	n := 16 + len(payload)
	data := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint32(data, uint32(n))
	binary.NativeEndian.PutUint16(data[4:], typ)
	copy(data[16:], payload)
	return data
}

func auditPacketFrame(generation, rule, sequence uint32) []byte {
	body := []byte{unix.AF_INET, 0, 0, 42}
	attr := func(typ uint16, data []byte) {
		n := 4 + len(data)
		a := make([]byte, (n+3)&^3)
		binary.NativeEndian.PutUint16(a, uint16(n))
		binary.NativeEndian.PutUint16(a[2:], typ)
		copy(a[4:], data)
		body = append(body, a...)
	}
	if sequence != 0 {
		attr(12, binary.BigEndian.AppendUint32(nil, sequence))
	}
	attr(10, fmt.Appendf(nil, "cg1:%d:%d\x00", generation, rule))
	attr(9, []byte{0x45, 0, 0, 24, 0, 0, 0, 0, 64, 6, 0, 0, 172, 30, 0, 2, 203, 0, 113, 7, 0x30, 0x39, 1, 0xbb})
	return auditFrame(4<<8, body)
}

func checkAuditScope(t *testing.T, m AuditMessage, id string, receipt NetworkReceipt) {
	t.Helper()
	if m.Version != 1 || m.SandboxID != id || m.Birth != receipt.Birth || m.BootID != receipt.BootID || m.Generation != receipt.Generation || m.PolicyDigest != receipt.PolicyDigest || m.ReceivedAt.IsZero() || m.ReceivedAt.Location() != time.UTC {
		t.Fatalf("wrong audit scope: %+v, want id=%q receipt=%+v", m, id, receipt)
	}
}

func decoderStream(t *testing.T) *AuditStream {
	t.Helper()
	return &AuditStream{inProcess: true, id: "owned", receipt: policyReceipt(t), rules: auditTestRules(), events: make(chan AuditMessage, 32), stopCh: make(chan struct{})}
}

func takeAuditEvent(t *testing.T, s *AuditStream) AuditMessage {
	t.Helper()
	select {
	case m := <-s.events:
		return m
	default:
		t.Fatal("missing audit event")
		return AuditMessage{}
	}
}

func TestInProcessAuditPackets(t *testing.T) {
	s := decoderStream(t)
	s.helperID = "sb-11111111111111111111111111111111"
	// A non-word-sized, ignored message tests the nlmsghdr alignment step.
	data := auditFrame(unix.NLMSG_NOOP, []byte{1})
	for i := range s.rules {
		data = append(data, auditPacketFrame(1, uint32(i), uint32(i+1))...)
	}
	if err := s.processAuditRead(new(nflog.SequenceTracker), data, len(data), 0, &unix.SockaddrNetlink{}, nil); err != nil {
		t.Fatal(err)
	}
	for i, rule := range s.rules {
		m := takeAuditEvent(t, s)
		checkAuditScope(t, m, "owned", s.receipt)
		verdict := "allow"
		if i == 0 {
			verdict = "deny"
		}
		want := nflog.Packet{
			Family: 4, Protocol: "tcp", ProtocolNumber: 6, Generation: 1, Rule: uint32(i), Sequence: uint32(i + 1), HasSequence: true,
			SourceIP: netip.MustParseAddr("172.30.0.2"), DestinationIP: netip.MustParseAddr("203.0.113.7"),
			Ports: &nflog.Ports{Source: 12345, Destination: 443},
		}
		if m.Kind != "packet" || m.Class != rule.Class || m.RuleID != rule.ID || m.Verdict != verdict || m.Reason != "" || m.Receipt != nil || m.LostCountKnown || m.Count != 0 || !reflect.DeepEqual(m.Packet, &want) {
			t.Fatalf("rule %d: %+v packet=%+v", i, m, m.Packet)
		}
	}
	if len(s.events) != 0 {
		t.Fatal("spurious events after multi-message datagram")
	}
}

func TestInProcessAuditLossAndPeerFiltering(t *testing.T) {
	s := decoderStream(t)
	var sequence nflog.SequenceTracker
	kernel := &unix.SockaddrNetlink{}
	read := func(data []byte, flags int, from unix.Sockaddr, recvErr error) {
		t.Helper()
		if err := s.processAuditRead(&sequence, data, len(data), flags, from, recvErr); err != nil {
			t.Fatal(err)
		}
	}
	loss := func(reason string, count uint64) {
		t.Helper()
		m := takeAuditEvent(t, s)
		checkAuditScope(t, m, "owned", s.receipt)
		if m.Kind != "loss" || m.Reason != reason || m.Count != count || m.LostCountKnown != (count != 0) || m.Packet != nil || m.RuleID != "" {
			t.Fatalf("want loss %q count=%d, got %+v", reason, count, m)
		}
	}
	packet := func(seq uint32) {
		t.Helper()
		if m := takeAuditEvent(t, s); m.Kind != "packet" || m.Packet.Sequence != seq {
			t.Fatalf("expected packet %d, got %+v", seq, m)
		}
	}
	for _, err := range []error{unix.EAGAIN, unix.EINTR, unix.EWOULDBLOCK} {
		read(nil, 0, nil, err)
	}
	read(auditPacketFrame(1, 1, 100), 0, &unix.SockaddrNetlink{Pid: 42}, nil)
	read(auditPacketFrame(1, 1, 100), unix.MSG_TRUNC, &unix.SockaddrUnix{}, nil)
	read(auditFrame(unix.NLMSG_ERROR, make([]byte, 4)), 0, kernel, nil)
	if len(s.events) != 0 {
		t.Fatal("transient error, acknowledgement or untrusted peer generated an event")
	}
	read(nil, 0, nil, unix.ENOBUFS)
	loss("netlink_overrun", 0)
	read(auditFrame(unix.NLMSG_OVERRUN, nil), 0, kernel, nil)
	loss("netlink_overrun", 0)
	read(auditPacketFrame(1, 1, 1), unix.MSG_TRUNC, kernel, nil)
	loss("framing", 0)
	for _, n := range []uint32{0, 15, 17, ^uint32(0)} {
		bad := auditFrame(unix.NLMSG_NOOP, nil)
		binary.NativeEndian.PutUint32(bad, n)
		read(bad, 0, kernel, nil)
		loss("framing", 0)
	}
	read([]byte{1, 2, 3}, 0, kernel, nil)
	loss("framing", 0)
	for _, payload := range [][]byte{nil, {1, 0, 0, 0}} {
		read(auditFrame(unix.NLMSG_ERROR, payload), 0, kernel, nil)
		loss("counter_discontinuity", 0)
	}
	read(auditPacketFrame(1, 1, 1), 0, kernel, nil)
	packet(1)
	read(auditPacketFrame(1, 1, 4), 0, kernel, nil)
	loss("kernel_sequence", 2)
	packet(4)
	read(append(auditPacketFrame(2, 1, 5), auditPacketFrame(1, 99, 6)...), 0, kernel, nil)
	loss("decode", 1)
	loss("decode", 1)
	read(auditPacketFrame(0, 1, 7), 0, kernel, nil)
	loss("decode", 1)
	// A decoded but unsanitizable identity must not reach the collector.
	s.rules[1].ID = "private"
	read(auditPacketFrame(1, 1, 8), 0, kernel, nil)
	loss("decode", 1)
	read(auditPacketFrame(1, 0, 0), 0, kernel, nil)
	loss("sequence_unavailable", 0)
	packet(0)
	read(auditPacketFrame(1, 0, 12), 0, kernel, nil)
	packet(12)
	if len(s.events) != 0 {
		t.Fatal("double counted a lost or malformed position")
	}
}

func TestAuditPublicationKeepsFilterEpoch(t *testing.T) {
	s := decoderStream(t)
	next := s.receipt
	next.Generation, next.EgressGeneration = 3, 1
	if err := s.UpdateReceipt(next, s.rules); err != nil {
		t.Fatal(err)
	}
	var sequence nflog.SequenceTracker
	for i, epoch := range []uint32{1, 3} {
		frame := auditPacketFrame(epoch, 1, uint32(i+1))
		if err := s.processAuditRead(&sequence, frame, len(frame), 0, &unix.SockaddrNetlink{}, nil); err != nil {
			t.Fatal(err)
		}
		m := takeAuditEvent(t, s)
		checkAuditScope(t, m, "owned", next)
		if epoch == 1 {
			if m.Kind != "packet" || m.Packet.Generation != next.Generation || m.RuleID != s.rules[1].ID {
				t.Fatalf("retained filter lost attribution: %+v", m)
			}
		} else if m.Kind != "loss" || m.Reason != "decode" {
			t.Fatalf("accepted a prefix not installed in the namespace: %+v", m)
		}
	}
	next.Generation++
	next.PolicyDigest = strings.Repeat("f", 64)
	if !errors.Is(s.UpdateReceipt(next, s.rules), ErrNetworkIntegrity) {
		t.Fatal("reattributed old filter epoch to a new policy")
	}
}

func TestInProcessAuditUpdateReceipt(t *testing.T) {
	s := decoderStream(t)
	initial := s.receipt
	var sequence nflog.SequenceTracker
	decode := func(frame []byte) AuditMessage {
		t.Helper()
		if err := s.processAuditRead(&sequence, frame, len(frame), 0, &unix.SockaddrNetlink{}, nil); err != nil {
			t.Fatal(err)
		}
		return takeAuditEvent(t, s)
	}
	before := decode(auditPacketFrame(1, 1, 1))
	checkAuditScope(t, before, "owned", initial)
	if before.RuleID != s.rules[1].ID || before.Kind != "packet" {
		t.Fatalf("before: %+v", before)
	}
	next := initial
	next.Generation = 2
	next.PolicyDigest = strings.Repeat("e", 64)
	rules := auditTestRules()
	rules[1].ID = strings.Repeat("f", 64)
	if err := s.UpdateReceipt(next, rules); err != nil {
		t.Fatal(err)
	}
	rules[1].ID = "mutated after publication"
	after := decode(auditPacketFrame(2, 1, 2))
	checkAuditScope(t, after, "owned", next)
	if after.RuleID != strings.Repeat("f", 64) || after.Kind != "packet" {
		t.Fatalf("after: %+v", after)
	}
	wrongBirth, wrongBoot, invalid := next, next, next
	wrongBirth.Birth = "reused-slot"
	wrongBoot.BootID = "00000000-0000-0000-0000-000000000002"
	invalid.Generation = 0
	for _, bad := range []NetworkReceipt{initial, wrongBirth, wrongBoot, invalid} {
		if err := s.UpdateReceipt(bad, auditTestRules()); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if s.UpdateReceipt(next, rules) == nil || (*AuditStream)(nil).UpdateReceipt(next, auditTestRules()) == nil {
		t.Fatal("accepted invalid rules or nil stream")
	}
	// Equal generation is allowed only for an identical idempotent snapshot.
	sameRules := auditTestRules()
	sameRules[1].ID = strings.Repeat("f", 64)
	if err := s.UpdateReceipt(next, sameRules); err != nil {
		t.Fatalf("rejected identical equal-generation receipt: %v", err)
	}
	conflictDigest := next
	conflictDigest.PolicyDigest = strings.Repeat("b", 64)
	if err := s.UpdateReceipt(conflictDigest, sameRules); !errors.Is(err, ErrNetworkIntegrity) {
		t.Fatalf("accepted conflicting digest at equal generation: %v", err)
	}
	conflictRules := auditTestRules()
	conflictRules[1].ID = strings.Repeat("b", 64)
	if err := s.UpdateReceipt(next, conflictRules); !errors.Is(err, ErrNetworkIntegrity) {
		t.Fatalf("accepted conflicting rules at equal generation: %v", err)
	}
	if m := decode(auditPacketFrame(1, 1, 3)); m.Kind != "loss" || m.Reason != "decode" || m.Generation != 2 {
		t.Fatalf("old generation attributed to new policy: %+v", m)
	}

	// Advancing generations concurrently must never expose a torn (receipt, rules) pair.
	setGen := func(gen uint32) error {
		r := next
		r.Generation = gen
		r.PolicyDigest = fmt.Sprintf("%064x", gen)
		rs := auditTestRules()
		rs[1].ID = r.PolicyDigest
		return s.UpdateReceipt(r, rs)
	}
	if err := setGen(3); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for gen := uint32(4); gen <= 253; gen++ {
			if err := setGen(gen); err != nil {
				t.Errorf("valid monotonic update gen=%d rejected: %v", gen, err)
				return
			}
		}
	})
	defer wg.Wait()
	for seq := uint32(4); seq < 504; seq++ {
		snap, _ := s.auditSnapshot()
		m := decode(auditPacketFrame(snap.Generation, 1, seq))
		if m.Kind == "packet" && m.RuleID != m.PolicyDigest {
			t.Fatalf("torn snapshot: %+v", m)
		}
	}
}

func TestInProcessAuditBackpressureCancelAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		s := decoderStream(t)
		s.events = make(chan AuditMessage)
		s.done = make(chan struct{})
		s.wakeClosed = true // injecting a datagram, not polling a socket
		s.stopCancel = context.AfterFunc(ctx, s.triggerStop)
		frame := auditPacketFrame(1, 1, 1)
		go func() {
			defer close(s.done)
			if err := s.processAuditRead(new(nflog.SequenceTracker), frame, len(frame), 0, &unix.SockaddrNetlink{}, nil); err != context.Canceled {
				t.Errorf("blocked send: %v", err)
			}
		}()
		synctest.Wait() // no consumer: the packet send is now durably blocked
		var wg sync.WaitGroup
		wg.Go(cancel)
		for range 16 {
			wg.Go(func() { _ = s.Close() })
		}
		wg.Wait()
		select {
		case <-s.done:
		default:
			t.Fatal("Close returned before reader exit")
		}
	})
}

type observedAuditConn struct {
	syscall.RawConn
	reads chan struct{}
}

func (c observedAuditConn) Read(fn func(uintptr) bool) error {
	return c.RawConn.Read(func(fd uintptr) bool {
		select {
		case c.reads <- struct{}{}:
		default:
		}
		return fn(fd)
	})
}

func TestIdleAuditParksUntilCancellation(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	file := os.NewFile(uintptr(pair[0]), "idle-audit")
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := decoderStream(t)
	s.done = make(chan struct{})
	s.polledFile = file
	s.stopCancel = context.AfterFunc(ctx, s.triggerStop)
	conn := observedAuditConn{raw, make(chan struct{}, 2)}
	go s.readAudit(file, conn)
	defer s.Close()
	select {
	case <-conn.reads:
	case <-time.After(time.Second):
		t.Fatal("reader did not enter poll")
	}
	select {
	case <-conn.reads:
		t.Fatal("idle poll retried recvmsg without an event")
	case m := <-s.events:
		t.Fatalf("unexpected idle event: %+v", m)
	case <-time.After(1150 * time.Millisecond):
	}
	cancel()
	select {
	case <-s.done:
	case <-time.After(10 * time.Millisecond):
		t.Fatal("cancellation failed to interrupt an idle poll")
	}
}

func TestInProcessAuditTerminalErrors(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		rawFD := int(r.Fd())
		if err := unix.SetNonblock(rawFD, true); err != nil {
			_ = r.Close()
			t.Fatal(err)
		}
		dupFD, err := unix.FcntlInt(uintptr(rawFD), unix.F_DUPFD_CLOEXEC, 0)
		_ = r.Close()
		if err != nil {
			t.Fatal(err)
		}
		polled := os.NewFile(uintptr(dupFD), "test-pipe")
		rawConn, err := polled.SyscallConn()
		if err != nil {
			_ = polled.Close()
			t.Fatal(err)
		}
		want := "NFLOG receive unavailable"
		if invalid {
			_ = polled.Close()
			want = "NFLOG poll unavailable"
		}
		s := decoderStream(t)
		s.done = make(chan struct{})
		s.polledFile = polled
		s.stopCancel = context.AfterFunc(t.Context(), s.triggerStop)
		go s.readAudit(polled, rawConn)
		if _, err := s.Next(); err == nil || err.Error() != want {
			t.Fatalf("terminal error = %v, want %q", err, want)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("terminal cleanup: %v", err)
		}
	}
}
