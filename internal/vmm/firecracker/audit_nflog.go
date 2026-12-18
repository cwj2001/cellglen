package firecracker

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"golang.org/x/sys/unix"
)

// The daemon has already bound the group. Ownership of the descriptor and
// decoded rule table transfers here, then exclusively to the reader.
func openInProcessAuditStream(ctx context.Context, id string, receipt NetworkReceipt, rules []egress.RuleIdentity, sockFile *os.File) (_ *AuditStream, err error) {
	defer func() {
		if err != nil {
			_ = sockFile.Close()
		}
	}()
	fd := int(sockFile.Fd())
	domain, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
	if err != nil || domain != unix.AF_NETLINK {
		return nil, errors.New("NFLOG socket required")
	}
	protocol, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
	if err != nil || protocol != unix.NETLINK_NETFILTER {
		return nil, errors.New("NFLOG protocol required")
	}
	var probe [1]byte
	if _, _, _, _, err = unix.Recvmsg(fd, probe[:], nil, unix.MSG_PEEK|unix.MSG_DONTWAIT); err != nil && !retryAuditRead(err) {
		return nil, errors.New("unprivileged NFLOG receive unavailable")
	}
	// Mark the open file description non-blocking BEFORE dup + os.NewFile so Go
	// registers the netlink FD in its shared runtime epoll netpoller instead of
	// pinning one OS thread per idle sandbox.
	if err = unix.SetNonblock(fd, true); err != nil {
		return nil, errors.New("nonblocking NFLOG receive unavailable")
	}
	dupFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("nonblocking NFLOG receive unavailable")
	}
	polledFile := os.NewFile(uintptr(dupFD), "nflog")
	_ = sockFile.Close()
	sockFile = polledFile
	rawConn, err := polledFile.SyscallConn()
	if err != nil {
		return nil, errors.New("nonblocking NFLOG receive unavailable")
	}
	if err = polledFile.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return nil, errors.New("nonblocking NFLOG receive unavailable")
	}
	s := &AuditStream{
		id: id, receipt: receipt, rules: rules, inProcess: true,
		events: make(chan AuditMessage), done: make(chan struct{}), stopCh: make(chan struct{}),
		polledFile: polledFile,
	}
	attached := s.stampAudit(receipt, AuditMessage{Kind: "attached", Receipt: &receipt, Reason: "attach"})
	s.pending = &attached
	s.stopCancel = context.AfterFunc(ctx, s.triggerStop)
	go s.readAudit(polledFile, rawConn)
	return s, nil
}

func retryAuditRead(err error) bool {
	return err == unix.EINTR || err == unix.EAGAIN || err == unix.EWOULDBLOCK
}

// Close and lifetime cancellation can race with each other and with an
// independent receive failure. Synchronize deadline wakeups against Close.
func (s *AuditStream) triggerStop() {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	select {
	case <-s.stopCh:
		return
	default:
		close(s.stopCh)
	}
	if !s.wakeClosed && s.polledFile != nil {
		_ = s.polledFile.SetReadDeadline(time.Unix(1, 0))
	}
}

func (s *AuditStream) readAudit(polledFile *os.File, rawConn syscall.RawConn) {
	defer func() {
		s.stopCancel()
		s.wakeMu.Lock()
		s.wakeClosed = true
		_ = polledFile.Close()
		s.wakeMu.Unlock()
		close(s.events)
		close(s.done)
	}()
	if err := s.pollAudit(polledFile, rawConn); err != context.Canceled {
		s.streamErr = err
	}
}

func (s *AuditStream) pollAudit(polledFile *os.File, rawConn syscall.RawConn) error {
	var sequence nflog.SequenceTracker
	var buffer []byte
	for {
		s.wakeMu.Lock()
		select {
		case <-s.stopCh:
			s.wakeMu.Unlock()
			return nil
		default:
		}
		if err := polledFile.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			s.wakeMu.Unlock()
			return errors.New("NFLOG poll unavailable")
		}
		s.wakeMu.Unlock()

		var (
			n, flags int
			from     unix.Sockaddr
			recvErr  error
			gotEvent bool
		)
		pollErr := rawConn.Read(func(fd uintptr) bool {
			if buffer == nil {
				// Avoid allocating 64 KiB for idle sandboxes before traffic arrives.
				var peek [1]byte
				if _, _, _, _, pe := unix.Recvmsg(int(fd), peek[:], nil, unix.MSG_PEEK|unix.MSG_DONTWAIT); pe != nil {
					if pe == unix.EAGAIN || pe == unix.EWOULDBLOCK {
						return false
					}
					recvErr = pe
					gotEvent = true
					return true
				}
				buffer = make([]byte, 65536)
			}
			// EPOLLERR on ENOBUFS wakes Read; recvmsg retrieves and clears it.
			n, _, flags, from, recvErr = unix.Recvmsg(int(fd), buffer, nil, 0)
			if recvErr == unix.EAGAIN || recvErr == unix.EWOULDBLOCK {
				return false
			}
			gotEvent = true
			return true
		})
		select {
		case <-s.stopCh:
			return nil
		default:
		}
		if errors.Is(pollErr, os.ErrDeadlineExceeded) {
			receipt, _ := s.auditSnapshot()
			if err := s.sendAudit(receipt, AuditMessage{Kind: "heartbeat"}); err != nil {
				return err
			}
			continue
		}
		if pollErr != nil {
			return errors.New("NFLOG poll unavailable")
		}
		if !gotEvent {
			continue
		}
		if err := s.processAuditRead(&sequence, buffer, n, flags, from, recvErr); err != nil {
			return err
		}
	}
}

func (s *AuditStream) auditSnapshot() (NetworkReceipt, []egress.RuleIdentity) {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.receipt, s.rules
}

func (s *AuditStream) stampAudit(receipt NetworkReceipt, m AuditMessage) AuditMessage {
	m.Version, m.SandboxID = 1, s.id
	m.Birth, m.BootID = receipt.Birth, receipt.BootID
	m.PolicyDigest, m.Generation = receipt.PolicyDigest, receipt.Generation
	m.ReceivedAt = time.Now().UTC()
	return m
}

func (s *AuditStream) sendAudit(receipt NetworkReceipt, m AuditMessage) error {
	if m.Kind == "packet" && validateAuditPacket(m) != nil {
		m = AuditMessage{Kind: "loss", Reason: "decode", Count: 1, LostCountKnown: true}
	}
	select {
	case s.events <- s.stampAudit(receipt, m):
		return nil
	case <-s.stopCh:
		return context.Canceled
	}
}

func (s *AuditStream) processAuditRead(sequence *nflog.SequenceTracker, buffer []byte, n, flags int, from unix.Sockaddr, err error) error {
	if retryAuditRead(err) {
		return nil
	}
	if err == unix.ENOBUFS {
		receipt, _ := s.auditSnapshot()
		return s.sendAudit(receipt, AuditMessage{Kind: "loss", Reason: "netlink_overrun"})
	}
	if err != nil {
		return errors.New("NFLOG receive unavailable")
	}
	peer, ok := from.(*unix.SockaddrNetlink)
	if !ok || peer.Pid != 0 {
		return nil
	}
	receipt, rules := s.auditSnapshot()
	if flags&unix.MSG_TRUNC != 0 {
		return s.sendAudit(receipt, AuditMessage{Kind: "loss", Reason: "framing"})
	}
	return DecodeAuditDatagram(buffer[:n], sequence, receipt.Generation, rules, func(m AuditMessage) error {
		return s.sendAudit(receipt, m)
	})
}

// DecodeAuditDatagram applies identical framing, sequence accounting and rule
// attribution to the CLI reader and the in-process reader. The sequence tracker
// belongs to the socket, not the policy generation.
func DecodeAuditDatagram(data []byte, sequence *nflog.SequenceTracker, generation uint32, rules []egress.RuleIdentity, emit func(AuditMessage) error) error {
	loss := func(reason string, count uint64) error {
		return emit(AuditMessage{Kind: "loss", Reason: reason, Count: count, LostCountKnown: count != 0})
	}
	for offset := 0; offset < len(data); {
		if len(data)-offset < 16 {
			return loss("framing", 0)
		}
		length := int(binary.NativeEndian.Uint32(data[offset:]))
		if length < 16 || length > len(data)-offset {
			return loss("framing", 0)
		}
		switch binary.NativeEndian.Uint16(data[offset+4:]) {
		case 4 << 8:
			packet, decodeErr := nflog.Decode(data[offset+16 : offset+length])
			gap, unknown := sequence.Observe(packet.Sequence, packet.HasSequence)
			if gap > 0 {
				if err := loss("kernel_sequence", gap); err != nil {
					return err
				}
			}
			if unknown {
				if err := loss("sequence_unavailable", 0); err != nil {
					return err
				}
			}
			if decodeErr != nil || packet.Generation != generation || int(packet.Rule) >= len(rules) || rules[packet.Rule].Number != int(packet.Rule) {
				if err := loss("decode", 1); err != nil {
					return err
				}
				break
			}
			rule := rules[packet.Rule]
			verdict := "allow"
			if packet.Rule == 0 {
				verdict = "deny"
			}
			if err := emit(AuditMessage{Kind: "packet", Packet: &packet, RuleID: rule.ID, Class: rule.Class, Verdict: verdict}); err != nil {
				return err
			}
		case unix.NLMSG_OVERRUN:
			if err := loss("netlink_overrun", 0); err != nil {
				return err
			}
		case unix.NLMSG_ERROR:
			if length < 20 || int32(binary.NativeEndian.Uint32(data[offset+16:])) != 0 {
				if err := loss("counter_discontinuity", 0); err != nil {
					return err
				}
			}
		}
		offset += (length + 3) &^ 3
	}
	return nil
}
