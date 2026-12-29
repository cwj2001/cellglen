package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"io"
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

func nflogConfig(fd int, buffer []byte, sequence uint32, group uint16, family uint8, bindGroup bool, attributes ...[]byte) error {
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
				return nflogConfigResult(buffer[offset+16:offset+size], bindGroup)
			}
			offset += (size + 3) &^ 3
		}
	}
	return errors.New("NFLOG acknowledgement budget exhausted")
}

func nflogConfigResult(payload []byte, bindGroup bool) error {
	if len(payload) >= 4 {
		switch int32(binary.NativeEndian.Uint32(payload)) {
		case 0:
			return nil
		case -int32(unix.EBUSY):
			return errors.New("audit reader already attached")
		case -int32(unix.EPERM):
			if bindGroup {
				return errors.New("audit reader already attached")
			}
		}
	}
	return errors.New("NFLOG configuration refused")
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
		if err = nflogConfig(fd, buffer, sequence, 0, family, false, netlinkAttribute(1, []byte{4})); err != nil {
			return nil, err
		}
		if err = nflogConfig(fd, buffer, sequence+1, 0, family, false, netlinkAttribute(1, []byte{3})); err != nil {
			return nil, err
		}
	}
	// PF_UNBIND/PF_BIND above already proved CAP_NET_ADMIN; Linux nfnetlink_log
	// returns -EPERM when a different netlink socket already owns the group.
	if err = nflogConfig(fd, buffer, 5, group, unix.AF_UNSPEC, true, netlinkAttribute(1, []byte{1})); err != nil {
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
	if err = nflogConfig(fd, buffer, 6, group, unix.AF_UNSPEC, false, netlinkAttribute(2, mode), netlinkAttribute(4, timeout), netlinkAttribute(5, threshold), netlinkAttribute(6, flags)); err != nil {
		return nil, err
	}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return nil, err
	}
	return file, nil
}

func parseSlotArgs(verb string, args []string) (string, int, error) {
	f := flag.NewFlagSet(verb, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	id := f.String("id", "", "")
	slot := f.Int("slot", 0, "")
	if err := f.Parse(args); err != nil {
		return "", 0, err
	}
	if f.NArg() != 0 {
		return "", 0, errors.New("unexpected arguments")
	}
	invalidFlag := false
	f.Visit(func(value *flag.Flag) {
		if !helperFlagAllowed(verb, value.Name) {
			invalidFlag = true
		}
	})
	if invalidFlag {
		return "", 0, errors.New("flag not supported by helper verb")
	}
	if !identifier.MatchString(*id) {
		return "", 0, errors.New("invalid id")
	}
	if *slot < 1 || *slot > 32767 {
		if verb == "net-dns" {
			return "", 0, errors.New("exact DNS slot required")
		}
		return "", 0, errors.New("exact audit slot required")
	}
	return *id, *slot, nil
}

func (h *authority) dispatchAuditOpen(args []string, out io.Writer) (*os.File, error) {
	id, slot, err := parseSlotArgs("net-audit-open", args)
	if err != nil {
		return nil, err
	}
	resp, fd, err := h.handleAuditOpen(id, slot)
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(out).Encode(resp); err != nil {
		_ = fd.Close()
		return nil, err
	}
	return fd, nil
}

// inspectAudit runs under the slot lock for both attachment and refresh.
func (h *authority) inspectAudit(s state) (firecracker.AuditOpenResponse, error) {
	inspect := h.inspectNet
	if inspect == nil {
		inspect = h.inspectNetworkWithInventory
	}
	_, plan, err := inspect(s)
	if err != nil {
		return firecracker.AuditOpenResponse{}, err
	}
	return firecracker.AuditOpenResponse{Version: 1, Receipt: s.Receipt, Rules: plan.Rules}, nil
}

func (h *authority) handleAuditRules(id string, index int) (firecracker.AuditOpenResponse, error) {
	var resp firecracker.AuditOpenResponse
	if !identifier.MatchString(id) || index < 1 || index > 32767 {
		return resp, errors.New("exact audit slot required")
	}
	err := h.withID(id, index, func(s state) error {
		var err error
		resp, err = h.inspectAudit(s)
		return err
	})
	return resp, err
}

func openSlotNFLOG(index int, group uint16) (*os.File, error) {
	var socket *os.File
	err := inNetworkNamespace(namespace(index), func() error {
		var err error
		socket, err = openNFLOG(group)
		return err
	})
	return socket, err
}

func (h *authority) handleAuditOpen(id string, index int) (firecracker.AuditOpenResponse, *os.File, error) {
	return h.openAudit(id, index, false)
}

// Only the legacy CLI becomes a reader process. For SCM_RIGHTS the kernel's
// exclusive group bind is the ownership record, lasting until the last close.
func (h *authority) openAudit(id string, index int, recordPID bool) (firecracker.AuditOpenResponse, *os.File, error) {
	var resp firecracker.AuditOpenResponse
	if !identifier.MatchString(id) || index < 1 || index > 32767 {
		return resp, nil, errors.New("exact audit slot required")
	}
	var socket *os.File
	err := h.withID(id, index, func(s state) error {
		var err error
		resp, err = h.inspectAudit(s)
		if err != nil {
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
		open := h.openAuditFD
		if open == nil {
			open = openSlotNFLOG
		}
		socket, err = open(index, s.withInstalledAudit(h.config).AuditSettings().Group)
		if err != nil || !recordPID {
			return err
		}
		identity, alive, err := firecracker.ProcessIdentity(os.Getpid())
		if err != nil {
			return err
		}
		if !alive {
			return errors.New("audit process identity unavailable")
		}
		// The unprivileged CLI reader cannot rewrite root custody on exit.
		// Its stale process identity is proved dead before reattachment.
		s.Audit = identity
		return h.save(s)
	})
	if err != nil {
		if socket != nil {
			_ = socket.Close()
		}
		return firecracker.AuditOpenResponse{}, nil, err
	}
	return resp, socket, nil
}

func (h *authority) prepareAudit(peerGID int, id string, index int) (auditSpec, *os.File, error) {
	group, err := unix.Getpgid(0)
	if err != nil {
		return auditSpec{}, nil, err
	}
	if group != os.Getpid() {
		if _, err = unix.Setsid(); err != nil {
			return auditSpec{}, nil, err
		}
	}
	resp, socket, err := h.openAudit(id, index, true)
	if err != nil {
		return auditSpec{}, nil, err
	}
	spec := auditSpec{UID: h.config.NodeUID, GID: peerGID, ID: id, Receipt: resp.Receipt, Rules: resp.Rules}
	return spec, socket, nil
}

func prepareAudit(id string, index int) (auditSpec, *os.File, error) {
	return current.prepareAudit(current.gid, id, index)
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
		if err := firecracker.DecodeAuditDatagram(buffer[:n], &sequence, spec.Receipt, spec.Rules, emit); err != nil {
			return err
		}
	}
}
