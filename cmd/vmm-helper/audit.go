package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type auditSpec struct {
	UID, GID int
	ID       string
	Receipt  firecracker.NetworkReceipt
	Rules    []egress.RuleIdentity
}

func netlinkAttribute(typ uint16, value []byte) []byte {
	n := 4 + len(value)
	result := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(result, uint16(n))
	binary.NativeEndian.PutUint16(result[2:], typ)
	copy(result[4:], value)
	return result
}

func nflogConfigPacket(sequence uint32, group uint16, family uint8, attributes ...[]byte) []byte {
	length := 20
	for _, a := range attributes {
		length += len(a)
	}
	message := make([]byte, length)
	binary.NativeEndian.PutUint32(message, uint32(length))
	binary.NativeEndian.PutUint16(message[4:], 4<<8|1)
	binary.NativeEndian.PutUint16(message[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(message[8:], sequence)
	message[16] = family
	binary.BigEndian.PutUint16(message[18:], group)
	offset := 20
	for _, a := range attributes {
		copy(message[offset:], a)
		offset += len(a)
	}
	return message
}

func nflogConfig(fd int, buffer []byte, sequence uint32, group uint16, family uint8, attributes ...[]byte) error {
	message := nflogConfigPacket(sequence, group, family, attributes...)
	if unix.Sendto(fd, message, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return errors.New("NFLOG configuration unavailable")
	}
	for range 64 {
		n, _, flags, from, err := unix.Recvmsg(fd, buffer, nil, 0)
		if err != nil || flags&unix.MSG_TRUNC != 0 {
			return errors.New("NFLOG acknowledgement unavailable")
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 {
			continue
		}
		for offset := 0; offset+16 <= n; {
			size := int(binary.NativeEndian.Uint32(buffer[offset:]))
			if size < 16 || size > n-offset {
				return errors.New("invalid NFLOG acknowledgement")
			}
			if binary.NativeEndian.Uint16(buffer[offset+4:]) == unix.NLMSG_ERROR && binary.NativeEndian.Uint32(buffer[offset+8:]) == sequence {
				if size < 20 || int32(binary.NativeEndian.Uint32(buffer[offset+16:])) != 0 {
					return errors.New("NFLOG configuration refused")
				}
				return nil
			}
			offset += (size + 3) &^ 3
		}
	}
	return errors.New("NFLOG acknowledgement budget exhausted")
}

func openNFLOG(group uint16) (_ *os.File, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "nflog")
	buffer := make([]byte, 65536)
	defer func() {
		if err != nil {
			file.Close()
		}
	}()
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 65536); err != nil {
		return nil, err
	}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		return nil, err
	}
	// PF and group binding affect only this proved owned network namespace.
	for i, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		sequence := uint32(i*2 + 1)
		if err = nflogConfig(fd, buffer, sequence, 0, family, netlinkAttribute(1, []byte{4})); err != nil {
			return nil, err
		}
		if err = nflogConfig(fd, buffer, sequence+1, 0, family, netlinkAttribute(1, []byte{3})); err != nil {
			return nil, err
		}
	}
	if err = nflogConfig(fd, buffer, 5, group, unix.AF_UNSPEC, netlinkAttribute(1, []byte{1})); err != nil {
		return nil, err
	}
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode, nflog.HeaderBytes)
	mode[4] = 2
	timeout := make([]byte, 4)
	binary.BigEndian.PutUint32(timeout, 10)
	threshold := make([]byte, 4)
	binary.BigEndian.PutUint32(threshold, 1)
	flags := make([]byte, 2)
	binary.BigEndian.PutUint16(flags, 1) // per-group sequence metadata
	if err = nflogConfig(fd, buffer, 6, group, unix.AF_UNSPEC, netlinkAttribute(2, mode), netlinkAttribute(4, timeout), netlinkAttribute(5, threshold), netlinkAttribute(6, flags)); err != nil {
		return nil, err
	}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return nil, err
	}
	return file, nil
}

func prepareAudit(id string, index int) (auditSpec, *os.File, error) {
	var spec auditSpec
	var socket *os.File
	group, err := unix.Getpgid(0)
	if err != nil {
		return spec, nil, err
	}
	if group != os.Getpid() {
		if _, err = unix.Setsid(); err != nil {
			return spec, nil, err
		}
	}
	err = withID(id, index, func(s state) error {
		if err := inspectNetwork(s); err != nil {
			return err
		}
		if s.Audit.PID != 0 {
			alive, err := live(s.Audit)
			if err != nil {
				return err
			}
			if alive {
				return errors.New("audit reader already attached")
			}
		}
		inventory, err := hostAddresses()
		if err != nil {
			return err
		}
		plan, err := recordedNetworkPlan(current.config, s, inventory)
		if err != nil {
			return err
		}
		if err = inNetworkNamespace(namespace(index), func() error {
			var err error
			socket, err = openNFLOG(current.config.AuditSettings().Group)
			return err
		}); err != nil {
			return err
		}
		identity, alive, err := firecracker.ProcessIdentity(os.Getpid())
		if err != nil {
			return err
		}
		if !alive {
			return errors.New("audit process identity unavailable")
		}
		s.Audit = identity
		if err = save(s); err != nil {
			return err
		}
		spec = auditSpec{UID: current.config.NodeUID, GID: current.gid, ID: id, Receipt: s.Receipt, Rules: plan.Rules}
		return nil
	})
	if err != nil {
		if socket != nil {
			socket.Close()
		}
		return auditSpec{}, nil, err
	}
	// The unprivileged reader cannot rewrite root custody on exit. Its exact
	// stale process identity is retained and proved dead before reattachment.
	return spec, socket, nil
}

func runAuditReader(spec auditSpec, fd int) error {
	if spec.UID <= 0 || spec.GID <= 0 || !identifier.MatchString(spec.ID) || spec.Receipt.Version != 1 || spec.Receipt.Birth == "" || len(spec.Rules) == 0 || len(spec.Rules) > egress.MaxExpansion {
		return errors.New("invalid audit reader authority")
	}
	domain, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
	if err != nil || domain != unix.AF_NETLINK {
		return errors.New("NFLOG socket required")
	}
	protocol, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
	if err != nil || protocol != unix.NETLINK_NETFILTER {
		return errors.New("NFLOG protocol required")
	}
	parent := os.Getppid()
	if err = syscall.Setgroups([]int{}); err != nil {
		return err
	}
	if err = syscall.Setgid(spec.GID); err != nil {
		return err
	}
	if err = syscall.Setuid(spec.UID); err != nil {
		return err
	}
	if err = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	// setuid clears PDEATHSIG; restore it only after all credential transitions.
	if err = unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return err
	}
	if os.Getppid() != parent {
		return errors.New("audit parent exited")
	}
	var probe [1]byte
	if _, _, _, _, err = unix.Recvmsg(fd, probe[:], nil, unix.MSG_PEEK|unix.MSG_DONTWAIT); err != nil && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
		return errors.New("unprivileged NFLOG receive unavailable")
	}
	encoder := json.NewEncoder(os.Stdout)
	emit := func(message firecracker.AuditMessage) error {
		message.Version = 1
		message.SandboxID = spec.ID
		message.Birth = spec.Receipt.Birth
		message.BootID = spec.Receipt.BootID
		message.PolicyDigest = spec.Receipt.PolicyDigest
		message.Generation = spec.Receipt.Generation
		message.ReceivedAt = time.Now().UTC()
		return encoder.Encode(message)
	}
	if err = emit(firecracker.AuditMessage{Kind: "attached", Receipt: &spec.Receipt, Reason: "attach", LostCountKnown: false}); err != nil {
		return err
	}
	buffer := make([]byte, 65536)
	var sequence nflog.SequenceTracker
	loss := func(reason string, count uint64, known bool) error {
		return emit(firecracker.AuditMessage{Kind: "loss", Reason: reason, Count: count, LostCountKnown: known})
	}
	for {
		n, _, flags, from, err := unix.Recvmsg(fd, buffer, nil, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			if err = emit(firecracker.AuditMessage{Kind: "heartbeat"}); err != nil {
				return err
			}
			continue
		}
		if errors.Is(err, unix.ENOBUFS) {
			if err = loss("netlink_overrun", 0, false); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return errors.New("NFLOG receive unavailable")
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 {
			continue
		}
		if flags&unix.MSG_TRUNC != 0 {
			if err = loss("framing", 0, false); err != nil {
				return err
			}
			continue
		}
		for offset := 0; offset < n; {
			if n-offset < 16 {
				if err = loss("framing", 0, false); err != nil {
					return err
				}
				break
			}
			length := int(binary.NativeEndian.Uint32(buffer[offset:]))
			typ := binary.NativeEndian.Uint16(buffer[offset+4:])
			if length < 16 || length > n-offset {
				if err = loss("framing", 0, false); err != nil {
					return err
				}
				break
			}
			switch typ {
			case 4 << 8:
				packet, decodeErr := nflog.Decode(buffer[offset+16 : offset+length])
				gap, unknown := sequence.Observe(packet.Sequence, packet.HasSequence)
				if gap > 0 {
					if err = loss("kernel_sequence", gap, true); err != nil {
						return err
					}
				}
				if unknown {
					if err = loss("sequence_unavailable", 0, false); err != nil {
						return err
					}
				}
				if decodeErr != nil || packet.Generation != spec.Receipt.Generation || int(packet.Rule) >= len(spec.Rules) || spec.Rules[packet.Rule].Number != int(packet.Rule) {
					if err = loss("decode", 1, true); err != nil {
						return err
					}
					break
				}
				rule := spec.Rules[packet.Rule]
				verdict := "allow"
				if packet.Rule == 0 {
					verdict = "deny"
				}
				if err = emit(firecracker.AuditMessage{Kind: "packet", Packet: &packet, RuleID: rule.ID, Class: rule.Class, Verdict: verdict}); err != nil {
					return err
				}
			case unix.NLMSG_OVERRUN:
				if err = loss("netlink_overrun", 0, false); err != nil {
					return err
				}
			case unix.NLMSG_ERROR:
				if length < 20 || int32(binary.NativeEndian.Uint32(buffer[offset+16:])) != 0 {
					if err = loss("counter_discontinuity", 0, false); err != nil {
						return err
					}
				}
			}
			offset += (length + 3) &^ 3
		}
	}
}
