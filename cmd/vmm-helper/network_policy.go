package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func networkInput() ([]byte, error) {
	reader := deadlineInput{fds: [1]unix.PollFd{{Fd: int32(os.Stdin.Fd()), Events: unix.POLLIN}}, expires: time.Now().Add(5 * time.Second)}
	b, err := io.ReadAll(io.LimitReader(&reader, firecracker.NetworkInputLimit+1))
	if err != nil || len(b) > firecracker.NetworkInputLimit {
		return nil, errors.New("network input limit or deadline")
	}
	return b, nil
}

type deadlineInput struct {
	fds     [1]unix.PollFd
	expires time.Time
}

func (r *deadlineInput) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		left := time.Until(r.expires)
		if left <= 0 {
			return 0, errors.New("helper input deadline")
		}
		n, err := unix.Poll(r.fds[:], int((left+time.Millisecond-1)/time.Millisecond))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			return 0, errors.New("helper input unavailable or expired")
		}
		if r.fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return 0, errors.New("helper input unavailable")
		}
		n, err = unix.Read(int(r.fds[0].Fd), p)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if n == 0 && err == nil {
			return 0, io.EOF
		}
		return n, err
	}
}

func networkTopology(c firecracker.JailConfig, index int, hostAddresses []netip.Addr) (egress.Topology, error) {
	if _, err := c.VMMUID(index); err != nil {
		return egress.Topology{}, err
	}
	return c.NetworkTopology(index, hostAddresses)
}

func isSlotVethName(name string) bool {
	if !strings.HasPrefix(name, "cgv") || len(name) <= 3 {
		return false
	}
	for i := 3; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

func addrContainedIn(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

type hostInterfaceAddr struct {
	ifaceName string
	addr      netip.Addr
}

// netlinkDump performs one RTNETLINK dump using a 64 KiB receive buffer (vs
// syscall.NetlinkRIB's 4 KiB page buffer) to minimize recvfrom syscalls and
// kernel dump duration on high-density hosts with hundreds of cgv interfaces.
func netlinkDump(proto, family uint16) ([]byte, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	lsa, err := unix.Getsockname(fd)
	if err != nil {
		return nil, err
	}
	lsanl, ok := lsa.(*unix.SockaddrNetlink)
	if !ok {
		return nil, syscall.EINVAL
	}
	const seq = 1
	var req [syscall.NLMSG_HDRLEN + syscall.SizeofRtGenmsg]byte
	hdr := (*syscall.NlMsghdr)(unsafe.Pointer(&req[0]))
	hdr.Len = uint32(len(req))
	hdr.Type = proto
	hdr.Flags = syscall.NLM_F_DUMP | syscall.NLM_F_REQUEST
	hdr.Seq = seq
	gen := (*syscall.RtGenmsg)(unsafe.Pointer(&req[syscall.NLMSG_HDRLEN]))
	gen.Family = uint8(family)
	if err := unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	buf := make([]byte, 64<<10)
	var tab []byte
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		if n < syscall.NLMSG_HDRLEN {
			return nil, syscall.EINVAL
		}
		chunk := buf[:n]
		tab = append(tab, chunk...)
		msgs, err := syscall.ParseNetlinkMessage(chunk)
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Seq != seq || m.Header.Pid != lsanl.Pid {
				return nil, syscall.EINVAL
			}
			if m.Header.Type == syscall.NLMSG_DONE {
				return tab, nil
			}
			if m.Header.Type == syscall.NLMSG_ERROR {
				return nil, syscall.EINVAL
			}
		}
	}
}

func dumpHostInterfaceAddrsOnce(allowUnknownIface bool, slotIfIndexes map[int]bool) ([]hostInterfaceAddr, bool, error) {
	linkTab, err := netlinkDump(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		retry := errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN)
		return nil, retry, errors.New("host interface inventory unavailable")
	}
	linkMsgs, err := syscall.ParseNetlinkMessage(linkTab)
	if err != nil {
		return nil, false, errors.New("host interface inventory unavailable")
	}
	ifNames := make(map[int]string, len(linkMsgs))
	for _, m := range linkMsgs {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, true, errors.New("host interface dump interrupted")
		}
		if m.Header.Type == syscall.NLMSG_DONE {
			break
		}
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		ifim := (*syscall.IfInfomsg)(unsafe.Pointer(&m.Data[0]))
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return nil, false, errors.New("host interface inventory unavailable")
		}
		for _, a := range attrs {
			if a.Attr.Type == syscall.IFLA_IFNAME {
				ifNames[int(ifim.Index)] = string(bytes.TrimRight(a.Value, "\x00"))
				break
			}
		}
	}

	addrTab, err := netlinkDump(syscall.RTM_GETADDR, syscall.AF_UNSPEC)
	if err != nil {
		retry := errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN)
		return nil, retry, errors.New("host address inventory unavailable")
	}
	addrMsgs, err := syscall.ParseNetlinkMessage(addrTab)
	if err != nil {
		return nil, false, errors.New("host address inventory unavailable")
	}
	entries := make([]hostInterfaceAddr, 0, len(addrMsgs))
	for _, m := range addrMsgs {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, true, errors.New("host address dump interrupted")
		}
		if m.Header.Type == syscall.NLMSG_DONE {
			break
		}
		if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		ifam := (*syscall.IfAddrmsg)(unsafe.Pointer(&m.Data[0]))
		if ifam.Family != syscall.AF_INET && ifam.Family != syscall.AF_INET6 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return nil, false, errors.New("host address inventory unavailable")
		}
		var dst, local []byte
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.IFA_LOCAL:
				local = a.Value
			case syscall.IFA_ADDRESS:
				dst = a.Value
			}
		}
		raw := local
		if len(raw) == 0 {
			raw = dst
		}
		var addr netip.Addr
		switch ifam.Family {
		case syscall.AF_INET:
			if len(raw) != 4 {
				return nil, false, errors.New("invalid host address inventory")
			}
			addr = netip.AddrFrom4([4]byte(raw))
		case syscall.AF_INET6:
			if len(raw) != 16 {
				return nil, false, errors.New("invalid host address inventory")
			}
			addr = netip.AddrFrom16([16]byte(raw)).Unmap()
		}
		name, ok := ifNames[int(ifam.Index)]
		if !ok && !allowUnknownIface {
			return nil, true, errors.New("host interface table changed during dump")
		}
		entries = append(entries, hostInterfaceAddr{ifaceName: name, addr: addr})
	}
	if slotIfIndexes != nil {
		// Include links with no addresses. A later rename from a non-slot
		// interface to cgv<n> must not masquerade as a new slot.
		for index, name := range ifNames {
			slotIfIndexes[index] = isSlotVethName(name)
		}
	}
	return entries, false, nil
}

// listHostInterfaceAddrs reads every host IPv4/IPv6 address with its owning
// interface name in O(N) using one RTM_GETLINK dump and one RTM_GETADDR dump
// coordinated under host-if.lock (LOCK_SH) against sibling slot veth add/del.
func (h *authority) listHostInterfaceAddrs(slotIfIndexes map[int]bool) ([]hostInterfaceAddr, error) {
	const maxAttempts = 10
	for attempt := range maxAttempts {
		var entries []hostInterfaceAddr
		var retry bool
		var err error
		lockErr := h.withHostIFLock(unix.LOCK_SH, func() error {
			entries, retry, err = dumpHostInterfaceAddrsOnce(attempt == maxAttempts-1, slotIfIndexes)
			return nil
		})
		if lockErr != nil {
			return nil, lockErr
		}
		if err == nil {
			return entries, nil
		}
		if !retry || attempt == maxAttempts-1 {
			return nil, err
		}
		time.Sleep(time.Duration(min(50, 5*(attempt+1))) * time.Millisecond)
	}
	return nil, errors.New("host address inventory unavailable")
}

func filterHostAddresses(entries []hostInterfaceAddr, protected []netip.Prefix) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, min(len(entries), egress.MaxRules))
	for _, entry := range entries {
		addr := entry.addr.Unmap()
		if !addr.IsValid() {
			return nil, errors.New("invalid host address inventory")
		}
		// Slot veths (cgv<n>) carry only already-protected slot/link-local
		// addresses (covered by SlotNetworks + ProtectedPrefixes). Omitting
		// those keeps host inventory bounded at high sandbox density while
		// still protecting any unexpected non-protected address.
		if isSlotVethName(entry.ifaceName) && addrContainedIn(addr, protected) {
			continue
		}
		out = append(out, addr)
	}
	if len(out) == 0 || len(out) > egress.MaxRules {
		return nil, errors.New("host address inventory outside bounds")
	}
	return out, nil
}

func (h *authority) protectedHostPrefixes() []netip.Prefix {
	return protectedHostPrefixes(h.config.NetworkIPv6)
}

func protectedHostPrefixes(routed *firecracker.RoutedIPv6) []netip.Prefix {
	protected := egress.ProtectedPrefixes()
	if routed != nil {
		protected = append(protected, routed.GuestPrefix, routed.UplinkPrefix)
	}
	return protected
}

func (h *authority) hostAddresses() ([]netip.Addr, error) {
	if h == nil {
		return h.hostAddressesForIPv6(nil)
	}
	return h.hostAddressesForIPv6(h.config.NetworkIPv6)
}

func (h *authority) hostAddressesForIPv6(routed *firecracker.RoutedIPv6) ([]netip.Addr, error) {
	if h != nil && h.hostIPCache != nil {
		// The cache skips churn for its own protected prefixes, so it cannot
		// supply inventory for a policy with different routed prefixes.
		cached := h.config.NetworkIPv6
		if cached == routed || cached != nil && routed != nil && *cached == *routed {
			entries, err := h.hostIPCache.list()
			if err != nil {
				return nil, err
			}
			return filterHostAddresses(entries, h.hostIPCache.protected)
		}
	}
	entries, err := h.listHostInterfaceAddrs(nil)
	if err != nil {
		return nil, err
	}
	return filterHostAddresses(entries, protectedHostPrefixes(routed))
}

func hostAddresses() ([]netip.Addr, error) {
	return current.hostAddresses()
}

func effectiveBrokerPorts(policy egress.Captured, requested []uint16) ([]uint16, error) {
	if !policy.HasBroker() {
		if len(requested) > 0 {
			return nil, errors.New("credential broker ports require credential routes")
		}
		return nil, nil
	}
	var boundPorts []uint16
	if len(policy.CredentialRouteGrants) > 0 {
		boundPorts = policy.CredentialBrokerPorts()
	}
	if len(requested) == 0 {
		if len(boundPorts) > 0 {
			return boundPorts, nil
		}
		return []uint16{443}, nil
	}
	if len(requested) > egress.MaxCredentialBrokerPorts {
		return nil, errors.New("too many credential broker ports")
	}
	ports := slices.Clone(requested)
	for _, p := range ports {
		if p == 0 || p == 53 {
			return nil, errors.New("credential broker port conflicts with slot DNS proxy or invalid port")
		}
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	if len(boundPorts) > 0 && !slices.Equal(ports, boundPorts) {
		return nil, errors.New("credential broker ports differ from captured route grants")
	}
	return ports, nil
}

func prepareNetwork(c firecracker.JailConfig, index int, request firecracker.NetworkRequest, inventory []netip.Addr) (firecracker.NetworkPlan, error) {
	t, err := networkTopology(c, index, inventory)
	if err != nil {
		return firecracker.NetworkPlan{}, err
	}
	if len(request.Storage) > egress.MaxRules || len(request.Request.Infrastructure) > 0 {
		return firecracker.NetworkPlan{}, errors.New("invalid storage selection")
	}
	r := request.Request
	var locals []uint16
	add := func(a netip.Addr, port uint16) {
		r.Infrastructure = append(r.Infrastructure, egress.Rule{CIDR: netip.PrefixFrom(a, a.BitLen()), Protocol: egress.TCP, Ports: []egress.PortRange{{port, port}}})
	}
	for _, endpoint := range request.Storage {
		if endpoint.Port == 0 {
			return firecracker.NetworkPlan{}, errors.New("invalid storage port")
		}
		if endpoint.Address == "host" {
			add(t.Gateway4, endpoint.Port)
			add(netip.MustParseAddr(hostStorageTarget), endpoint.Port)
			locals = append(locals, endpoint.Port)
		} else {
			a, e := netip.ParseAddr(endpoint.Address)
			if e != nil || a.Zone() != "" {
				return firecracker.NetworkPlan{}, errors.New("numeric storage pin required")
			}
			a = a.Unmap()
			if a.Is6() && !c.Egress.IPv6.Enabled {
				return firecracker.NetworkPlan{}, errors.New("IPv6 storage requires routing")
			}
			add(a, endpoint.Port)
		}
	}
	policy, err := egress.Resolve(c.BoundCeiling(t), r)
	if err != nil {
		return firecracker.NetworkPlan{}, err
	}
	if (len(policy.Domains) > 0 || policy.HasBroker()) && slices.Contains(locals, 53) {
		return firecracker.NetworkPlan{}, errors.New("host storage port conflicts with slot DNS proxy")
	}
	// Compile adds the full topology independently; passing the bound ceiling
	// again would double-count controls against the compiler's expansion cap.
	if _, err = egress.CompileIR(c.Egress, policy, t); err != nil {
		return firecracker.NetworkPlan{}, err
	}
	slices.Sort(locals)
	locals = slices.Compact(locals)
	return firecracker.NetworkPlan{Policy: policy, HostStoragePorts: locals}, nil
}

func authorizeNetworkPlan(c firecracker.JailConfig, ceiling egress.Ceiling, input firecracker.NetworkPlan) ([]uint16, error) {
	if err := egress.CheckRestore(ceiling, input.Policy); err != nil {
		return nil, err
	}
	if !input.Restore {
		current, err := egress.Resolve(ceiling, egress.Request{})
		if err != nil {
			return nil, err
		}
		if input.Policy.CeilingDigest != current.CeilingDigest {
			return nil, errors.New("fresh network plan ceiling changed")
		}
	}
	ports, err := effectiveBrokerPorts(input.Policy, input.CredentialBrokerPorts)
	if err != nil {
		return nil, err
	}
	if (len(input.Policy.Domains) > 0 || input.Policy.HasBroker()) && slices.Contains(input.HostStoragePorts, 53) {
		return nil, errors.New("host storage port conflicts with slot DNS proxy")
	}
	for _, p := range ports {
		if len(c.CredentialBrokerPorts) > 0 && !slices.Contains(c.CredentialBrokerPorts, p) {
			return nil, errors.New("slot credential broker port outside helper bounds")
		}
		if slices.Contains(input.HostStoragePorts, p) {
			return nil, errors.New("host storage port conflicts with slot credential broker")
		}
	}
	return ports, nil
}

func compileNetwork(c firecracker.JailConfig, index int, input firecracker.NetworkPlan, inventory []netip.Addr, published []uint16) (egress.RulesetPlan, error) {
	if input.RequestedConnLimit != nil {
		if err := input.RequestedConnLimit.Validate(); err != nil {
			return egress.RulesetPlan{}, err
		}
	}
	c.NetworkConnLimit = egress.ClampConnLimit(c.NetworkConnLimit, input.RequestedConnLimit)
	return compileNetworkForGen(c, index, input, inventory, published, 1)
}

func compileNetworkForGen(c firecracker.JailConfig, index int, input firecracker.NetworkPlan, inventory []netip.Addr, published []uint16, generation uint32) (egress.RulesetPlan, error) {
	t, err := networkTopology(c, index, inventory)
	if err != nil {
		return egress.RulesetPlan{}, err
	}
	ceiling := c.BoundCeiling(t)
	brokerPorts, err := authorizeNetworkPlan(c, ceiling, input)
	if err != nil {
		return egress.RulesetPlan{}, err
	}
	t.PublishedTCP = published
	t.PublishedTCPRanges = input.PublishedTCPRanges
	t.CredentialBrokerPorts = brokerPorts
	t.Generation = generation
	t.PreservePublished = generation > 1
	if !input.Policy.IPv6 {
		t.Guest6, t.Gateway6, t.UplinkHost6, t.UplinkPeer6 = netip.Addr{}, netip.Addr{}, netip.Addr{}, netip.Addr{}
	}
	// An alias mapping is authority only when both its original and translated
	// exact endpoints are already in the accepted infrastructure capture.
	for _, port := range input.HostStoragePorts {
		for _, a := range []netip.Addr{t.Gateway4, netip.MustParseAddr(hostStorageTarget)} {
			if !infrastructureEndpoint(input.Policy, a, port) {
				return egress.RulesetPlan{}, errors.New("storage translation exceeds captured policy")
			}
		}
	}
	return egress.Compile(c.Egress, input.Policy, t)
}

func infrastructureEndpoint(c egress.Captured, a netip.Addr, port uint16) bool {
	for _, r := range c.Infrastructure {
		if r.CIDR.Addr() == a && r.CIDR.Bits() == a.BitLen() && r.Protocol == egress.TCP {
			for _, p := range r.Ports {
				if p[0] <= port && port <= p[1] {
					return true
				}
			}
		}
	}
	return false
}

func namespaceIdentity(index int) (uint64, uint64, error) {
	f, err := absolute(netnsDir+"/"+namespace(index), unix.O_RDONLY)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	st, err := statFile(f)
	return uint64(st.Dev), st.Ino, err
}

// canonicalNFT removes only nft's mutable observation fields. Rule/statement
// order, expressions and all policy-bearing values remain part of identity.
func canonicalNFT(data []byte) ([]byte, error) {
	if len(data) > 2<<20 {
		return nil, errors.New("nft observation exceeds bounds")
	}
	var wire struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &wire) != nil || len(wire.NFTables) == 0 {
		return nil, errors.New("invalid nft observation")
	}
	var objects []any
	var clean func(any)
	clean = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, key := range []string{"handle", "packets", "bytes", "use", "index"} {
				delete(x, key)
			}
			for _, child := range x {
				clean(child)
			}
		case []any:
			for _, child := range x {
				clean(child)
			}
		}
	}
	for _, object := range wire.NFTables {
		if len(object) != 1 {
			return nil, errors.New("invalid nft object")
		}
		if _, ok := object["metainfo"]; ok {
			continue
		}
		var decoded any
		raw, _ := json.Marshal(object)
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.UseNumber()
		if d.Decode(&decoded) != nil {
			return nil, errors.New("invalid nft object")
		}
		clean(decoded)
		objects = append(objects, decoded)
	}
	if len(objects) == 0 {
		return nil, errors.New("empty nft projection")
	}
	return json.Marshal(objects)
}

const (
	maxNFTTableBytes   = 2 << 20
	maxNFTRulesetBytes = 6 << 20
)

func observeRawNFTWithLimit(limit int, args ...string) ([]byte, error) {
	cmd := exec.Command("nft", append([]string{"-j", "list"}, args...)...)
	out := boundedNFTOutput{limit: limit}
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return nil, errors.New("nft projection inspection unavailable")
	}
	return out.data, nil
}

func observeRawNFT(args ...string) ([]byte, error) {
	return observeRawNFTWithLimit(maxNFTTableBytes, args...)
}

func observeRawRuleset() ([]byte, error) {
	return observeRawNFTWithLimit(maxNFTRulesetBytes, "ruleset")
}

func observeNFT(args ...string) ([]byte, error) {
	raw, err := observeRawNFT(args...)
	if err != nil {
		return nil, err
	}
	return canonicalNFT(raw)
}

// Records predating the capacity field used either the original 32 elements
// or the 256-element default. Their digests still bind the exact installed size.
func (s *state) matchesDomainSetSize(size int64) bool {
	if s.MaxDomainSetElements == 0 {
		return size == egress.MaxDomainSetElements || size == egress.LegacyDomainSetElements
	}
	return size == int64(s.MaxDomainSetElements) && size <= egress.DomainSetElementLimit
}

func (s *state) validateDomainSetObject(
	setObj map[string]any,
	spec egress.DomainSetSpec,
	allowedByAddr map[netip.Addr]domainLeaseBound,
	readSet egressdns.SetElementReader,
	clock func() time.Time,
) error {
	family, _ := setObj["family"].(string)
	table, _ := setObj["table"].(string)
	setType, _ := setObj["type"].(string)
	wantType := "ipv4_addr"
	if spec.Family == "ipv6" {
		wantType = "ipv6_addr"
	}
	if family != "inet" || table != egressdns.NFTTableName || setType != wantType {
		return errors.New("generated domain set metadata mismatch")
	}
	flagsRaw, ok := setObj["flags"].([]any)
	if !ok || len(flagsRaw) != 1 {
		return errors.New("generated domain set flags mismatch")
	}
	if f, ok := flagsRaw[0].(string); !ok || f != "timeout" {
		return errors.New("generated domain set missing timeout flag")
	}
	sizeNum, ok := setObj["size"].(json.Number)
	if !ok {
		return errors.New("generated domain set missing size")
	}
	sizeVal, err := sizeNum.Int64()
	if err != nil || !s.matchesDomainSetSize(sizeVal) {
		return errors.New("generated domain set size mismatch")
	}
	spec.MaxSize = uint32(sizeVal)

	// Validate JSON-reported dynamic elements against recorded committed/pending intents.
	var jsonCount int
	if rawElem, hasElem := setObj["elem"]; hasElem {
		elemList, ok := rawElem.([]any)
		if !ok || uint32(len(elemList)) > spec.MaxSize {
			return errors.New("invalid or oversized domain set elements")
		}
		jsonCount = len(elemList)
		seenJSON := make(map[netip.Addr]struct{}, len(elemList))
		for _, item := range elemList {
			wrapper, ok := item.(map[string]any)
			if !ok {
				return errors.New("unexpected domain set element shape")
			}
			inner, ok := wrapper["elem"].(map[string]any)
			if !ok {
				return errors.New("domain set element missing timeout wrapper")
			}
			valStr, ok := inner["val"].(string)
			if !ok {
				return errors.New("domain set element missing address")
			}
			addr, err := netip.ParseAddr(valStr)
			if err != nil || addr.Zone() != "" || addr.Is4In6() {
				return errors.New("invalid domain set element address")
			}
			if (spec.Family == "ipv4" && !addr.Is4()) || (spec.Family == "ipv6" && !addr.Is6()) {
				return errors.New("domain set element family mismatch")
			}
			if _, dup := seenJSON[addr]; dup {
				return errors.New("duplicate domain set element in nft JSON")
			}
			seenJSON[addr] = struct{}{}
			if allowedByAddr == nil || allowedByAddr[addr].ExpiresAt.IsZero() {
				return errors.New("unrecorded dynamic element in domain set")
			}
		}
	}

	// Because nft JSON rounds live subsecond timeouts/expirations to 0, active
	// dynamic elements require millisecond-precision netlink verification.
	if readSet == nil {
		if jsonCount > 0 {
			return errors.New("precise netlink reader required for active domain set elements")
		}
		return nil
	}
	return validateDomainSetElements(spec, allowedByAddr, readSet, clock)
}

// Existing receipts bind the static projection, not generated set values.
// Refuse to attest any live slot destination left in a set by an older helper.
func slotIsolatedDomainSetReader(readSet egressdns.SetElementReader, isolation []netip.Prefix) egressdns.SetElementReader {
	return func(ctx context.Context, table, name, family string) ([]egressdns.ObservedElement, error) {
		elements, err := readSet(ctx, table, name, family)
		if err != nil {
			return nil, err
		}
		for _, e := range elements {
			for _, p := range isolation {
				if p.Contains(e.Address) {
					return nil, errors.New("kernel domain element overlaps slot isolation")
				}
			}
		}
		return elements, nil
	}
}

func (h *authority) domainSetReader(s state) (egressdns.SetElementReader, error) {
	readSet := egressdns.ReadSetElementsNetlink
	if s.Policy == nil || len(s.Policy.Domains) == 0 || s.DomainLeases == nil {
		// Only generated sets use this reader. Numeric policies attest the
		// entire ruleset; without a journal every dynamic element is refused.
		return readSet, nil
	}
	top, err := h.config.NetworkTopology(s.Index, nil)
	if err != nil {
		return nil, err
	}
	return slotIsolatedDomainSetReader(readSet, top.SlotIsolation()), nil
}

func validateDomainSetElements(spec egress.DomainSetSpec, allowedByAddr map[netip.Addr]domainLeaseBound, readSet egressdns.SetElementReader, clock func() time.Time) error {
	readAt := clock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	nlElems, err := readSet(ctx, egressdns.NFTTableName, spec.Name, spec.Family)
	if err != nil {
		return err
	}
	if uint32(len(nlElems)) > spec.MaxSize {
		return errors.New("kernel domain set exceeds max size")
	}
	seenNL := make(map[netip.Addr]struct{}, len(nlElems))
	for _, obs := range nlElems {
		if obs.SetName != spec.Name || obs.Family != spec.Family || !obs.Address.IsValid() || obs.Address.Zone() != "" || obs.Address.Is4In6() {
			return errors.New("invalid kernel domain set element metadata")
		}
		if (spec.Family == "ipv4" && !obs.Address.Is4()) || (spec.Family == "ipv6" && !obs.Address.Is6()) {
			return errors.New("kernel domain set element family mismatch")
		}
		if _, dup := seenNL[obs.Address]; dup {
			return errors.New("duplicate kernel domain set element")
		}
		seenNL[obs.Address] = struct{}{}
		var bound domainLeaseBound
		if allowedByAddr != nil {
			bound = allowedByAddr[obs.Address]
		}
		if bound.ExpiresAt.IsZero() {
			return errors.New("unrecorded kernel element in domain set")
		}
		if obs.Timeout < time.Millisecond || obs.Timeout > egressdns.MaxAllowedTTL+egressdns.KernelJiffyMargin || obs.Expiration <= 0 {
			return errors.New("invalid kernel domain element timeout or expiration")
		}
		if bound.Timeout > 0 && obs.Timeout > bound.Timeout+egressdns.KernelJiffyMargin {
			return errors.New("kernel domain element timeout exceeds recorded intent")
		}
		if readAt.Add(obs.Expiration).After(bound.ExpiresAt.Add(egressdns.KernelJiffyMargin)) {
			return errors.New("kernel domain element exceeds recorded intent deadline")
		}
	}
	return nil
}

// canonicalEgressTableNFT canonicalizes one `nft -j list table inet
// cellglen_egress` observation. Numeric-only slots use canonicalNFT unchanged.
// Domain-bearing slots verify every generated timeout set's exact identity and
// validate every bounded dynamic element and precise native deadline against
// committed and pending slot intents BEFORE excluding generated sets' "elem"
// arrays from the static enforcement digest.
func canonicalEgressTableNFT(data []byte, s state, readSet egressdns.SetElementReader, clock func() time.Time) ([]byte, error) {
	if s.Policy == nil || len(s.Policy.Domains) == 0 {
		return canonicalNFT(data)
	}
	if len(data) > 2<<20 {
		return nil, errors.New("nft observation exceeds bounds")
	}
	if clock == nil {
		clock = time.Now
	}
	specs, err := egress.ProjectDomainSets(*s.Policy)
	if err != nil {
		return nil, err
	}
	specByName := make(map[string]egress.DomainSetSpec, len(specs))
	for _, sp := range specs {
		specByName[sp.Name] = sp
	}
	allowed := s.DomainLeases.allowedBounds()

	var wire struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &wire) != nil || len(wire.NFTables) == 0 {
		return nil, errors.New("invalid nft observation")
	}

	var objects []any
	var clean func(any)
	clean = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, key := range []string{"handle", "packets", "bytes", "use", "index"} {
				delete(x, key)
			}
			for _, child := range x {
				clean(child)
			}
		case []any:
			for _, child := range x {
				clean(child)
			}
		}
	}
	seenGenerated := make(map[string]struct{}, len(specs))

	for _, object := range wire.NFTables {
		if len(object) != 1 {
			return nil, errors.New("invalid nft object")
		}
		if _, ok := object["metainfo"]; ok {
			continue
		}
		var decoded map[string]any
		raw, _ := json.Marshal(object)
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.UseNumber()
		if d.Decode(&decoded) != nil {
			return nil, errors.New("invalid nft object")
		}
		if setRaw, isSet := decoded["set"]; isSet {
			setObj, ok := setRaw.(map[string]any)
			if !ok {
				return nil, errors.New("invalid nft set object")
			}
			name, _ := setObj["name"].(string)
			if spec, expected := specByName[name]; expected {
				if _, dup := seenGenerated[name]; dup {
					return nil, errors.New("duplicate generated domain set")
				}
				seenGenerated[name] = struct{}{}
				var allowedByAddr map[netip.Addr]domainLeaseBound
				if allowed != nil {
					allowedByAddr = allowed[name]
				}
				if err := s.validateDomainSetObject(setObj, spec, allowedByAddr, readSet, clock); err != nil {
					return nil, err
				}
				// Strip validated dynamic element values only for expected generated sets.
				delete(setObj, "elem")
			} else if egress.ValidDomainSetName(name) {
				return nil, errors.New("unrecorded generated domain set in egress table")
			}
		}
		clean(decoded)
		objects = append(objects, decoded)
	}
	if len(seenGenerated) != len(specs) {
		return nil, errors.New("missing expected generated domain set")
	}
	if len(objects) == 0 {
		return nil, errors.New("empty nft projection")
	}
	return json.Marshal(objects)
}

type boundedNFTOutput struct {
	data  []byte
	limit int
}

func (o *boundedNFTOutput) Write(p []byte) (int, error) {
	limit := o.limit
	if limit <= 0 {
		limit = maxNFTTableBytes
	}
	if len(p) > limit-len(o.data) {
		return 0, errors.New("nft output limit")
	}
	o.data = append(o.data, p...)
	return len(p), nil
}

func hostInitNFTScript() string {
	return `add table inet cellglen_vmm
destroy chain inet cellglen_vmm vmnat_slots
destroy set inet cellglen_vmm vmnat_ifaces
add chain inet cellglen_vmm vmnat_slots { type nat hook postrouting priority srcnat; policy accept; }
add rule inet cellglen_vmm vmnat_slots meta nfproto ipv4 iifname "cgv*" masquerade
`
}

func hostUpNFTScript(n int, iface, host string, locals []uint16) string {
	if len(locals) == 0 {
		return fmt.Sprintf("destroy chain inet cellglen_vmm vm_%d\n", n)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add chain inet cellglen_vmm vm_%d { type nat hook prerouting priority -101; policy accept; }\n", n)
	fmt.Fprintf(&b, "flush chain inet cellglen_vmm vm_%d\n", n)
	for _, p := range locals {
		fmt.Fprintf(&b, "add rule inet cellglen_vmm vm_%d iifname %q ip daddr %s tcp dport %d dnat ip to %s:%d\n", n, iface, host, p, hostStorageTarget, p)
	}
	return b.String()
}

func hostDownNFTScript(n int) string {
	return fmt.Sprintf("destroy chain inet cellglen_vmm vm_%d\ndestroy chain inet cellglen_vmm vmnat_%d\n", n, n)
}

func hostTableCLI() (bool, error) {
	raw, err := observeRawNFT("tables", "inet")
	if err != nil {
		return false, err
	}
	var wire struct {
		NFTables []struct {
			Table struct {
				Name, Family string
				Flags        []string
			}
		}
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return false, err
	}
	for _, obj := range wire.NFTables {
		if obj.Table.Family == "inet" && obj.Table.Name == vmmTableName {
			if len(obj.Table.Flags) != 0 {
				return false, errNFTMismatch
			}
			return true, nil
		}
	}
	return false, nil
}

func initHostNATCLI(locals map[int]bool) error {
	exists, err := hostTableCLI()
	if err != nil {
		return err
	}
	if !exists {
		return nft(hostInitNFTScript())
	}
	// Only initialization enumerates sibling chains, to recover after restart.
	raw, err := observeRawNFTWithLimit(maxNFTRulesetBytes, "table", "inet", vmmTableName)
	if err != nil {
		return err
	}
	var wire struct {
		NFTables []struct {
			Chain, Set struct{ Name string }
		}
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	var shared, legacy bool
	for _, obj := range wire.NFTables {
		noteLocalChain(locals, obj.Chain.Name)
		shared = shared || obj.Chain.Name == hostNATChainName
		legacy = legacy || obj.Set.Name == legacyHostNATSet
	}
	if shared {
		if _, err := staticHostNATCLI(); err == nil {
			if legacy {
				return nft("delete set inet cellglen_vmm vmnat_ifaces\n")
			}
			return nil
		} else if !errors.Is(err, errNFTMismatch) {
			return err
		}
	}
	return nft(hostInitNFTScript())
}

// Compare the entire canonical projection, including hook, priority, policy,
// expression order and all operands. No extra rules or statements are allowed.
func staticHostNATCLI() ([]byte, error) {
	const expected = `[{"chain":{"family":"inet","hook":"postrouting","name":"vmnat_slots","policy":"accept","prio":100,"table":"cellglen_vmm","type":"nat"}},` +
		`{"rule":{"chain":"vmnat_slots","expr":[{"match":{"left":{"meta":{"key":"nfproto"}},"op":"==","right":"ipv4"}},` +
		`{"match":{"left":{"meta":{"key":"iifname"}},"op":"==","right":"cgv*"}},{"masquerade":null}],"family":"inet","table":"cellglen_vmm"}}]`
	chain, err := observeNFT("chain", "inet", vmmTableName, hostNATChainName)
	if err != nil {
		return nil, err
	}
	if string(chain) != expected {
		return nil, errNFTMismatch
	}
	return chain, nil
}

func observeHostNATCLI(sum hash.Hash, n int, locals bool) error {
	exists, err := hostTableCLI()
	if err != nil {
		return err
	}
	if !exists {
		return errNFTMismatch
	}
	if locals {
		b, err := observeNFT("chain", "inet", vmmTableName, fmt.Sprintf("vm_%d", n))
		if err != nil {
			return err
		}
		sum.Write(b)
		sum.Write([]byte{0})
	}
	b, err := staticHostNATCLI()
	if err != nil {
		return err
	}
	sum.Write(b)
	sum.Write([]byte{0})
	return nil
}

// partitionNamespaceRuleset splits a single `nft -j list ruleset` dump from a
// slot namespace into the three expected managed table payloads while rejecting
// any unexpected extra table or object inside the slot namespace.
func partitionNamespaceRuleset(data []byte) (egressInet, egressARP, vmmInet []byte, err error) {
	if len(data) > maxNFTRulesetBytes {
		return nil, nil, nil, errors.New("nft observation exceeds bounds")
	}
	var wire struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &wire) != nil || len(wire.NFTables) == 0 {
		return nil, nil, nil, errors.New("invalid nft observation")
	}
	var inetEgress, arpEgress, inetVMM []map[string]json.RawMessage
	for _, obj := range wire.NFTables {
		if len(obj) != 1 {
			return nil, nil, nil, errors.New("invalid nft object")
		}
		if _, ok := obj["metainfo"]; ok {
			continue
		}
		var kind string
		var body json.RawMessage
		for k, v := range obj {
			kind, body = k, v
		}
		var meta struct {
			Family string `json:"family"`
			Table  string `json:"table"`
			Name   string `json:"name"`
		}
		if json.Unmarshal(body, &meta) != nil {
			return nil, nil, nil, errors.New("invalid nft object")
		}
		tbl := meta.Table
		if kind == "table" {
			tbl = meta.Name
		}
		if meta.Family == "" || tbl == "" {
			return nil, nil, nil, errors.New("invalid nft object")
		}
		switch [2]string{meta.Family, tbl} {
		case [2]string{"inet", "cellglen_egress"}:
			inetEgress = append(inetEgress, obj)
		case [2]string{"arp", "cellglen_egress"}:
			arpEgress = append(arpEgress, obj)
		case [2]string{"inet", "cellglen_vmm"}:
			inetVMM = append(inetVMM, obj)
		default:
			return nil, nil, nil, errors.New("installed network policy mismatch")
		}
	}
	if len(inetEgress) == 0 || len(arpEgress) == 0 || len(inetVMM) == 0 {
		return nil, nil, nil, errors.New("nft projection inspection unavailable")
	}
	wrap := func(objs []map[string]json.RawMessage) ([]byte, error) {
		return json.Marshal(struct {
			NFTables []map[string]json.RawMessage `json:"nftables"`
		}{NFTables: objs})
	}
	if egressInet, err = wrap(inetEgress); err != nil {
		return nil, nil, nil, err
	}
	if egressARP, err = wrap(arpEgress); err != nil {
		return nil, nil, nil, err
	}
	if vmmInet, err = wrap(inetVMM); err != nil {
		return nil, nil, nil, err
	}
	return egressInet, egressARP, vmmInet, nil
}

const (
	digestFormatCLI     = "cli"
	digestFormatNetlink = "netlink"
)

func netlinkDigestFormat(format string) (bool, error) {
	switch format {
	case "", digestFormatCLI: // Legacy slots used the CLI JSON projection.
		return false, nil
	case digestFormatNetlink:
		return true, nil
	default:
		return false, fmt.Errorf("unknown enforcement digest format %q", format)
	}
}

func (h *authority) enforcementDigest(s state) (string, error) {
	native, err := netlinkDigestFormat(s.EnforcementDigestFormat)
	if err != nil {
		return "", err
	}
	if h.netOps != nil && h.netOps.computeDigest != nil {
		return h.netOps.computeDigest(s, native)
	}
	if native {
		return h.enforcementDigestNetlink(s)
	}
	readSet, err := h.domainSetReader(s)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	if err := inNetworkNamespace(namespace(s.Index), func() error {
		rulesetRaw, err := observeRawRuleset()
		if err != nil {
			return err
		}
		egressRaw, arpRaw, vmmRaw, err := partitionNamespaceRuleset(rulesetRaw)
		if err != nil {
			return err
		}
		egressCanon, err := canonicalEgressTableNFT(egressRaw, s, readSet, time.Now)
		if err != nil {
			return err
		}
		sum.Write(egressCanon)
		sum.Write([]byte{0})
		for _, tableRaw := range [][]byte{arpRaw, vmmRaw} {
			b, err := canonicalNFT(tableRaw)
			if err != nil {
				return err
			}
			sum.Write(b)
			sum.Write([]byte{0})
		}
		return nil
	}); err != nil {
		return "", err
	}
	if _, err := h.observeHostNAT(sum, s, false); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func enforcementDigest(s state) (string, error) {
	return current.enforcementDigest(s)
}

// Pin generation settings alongside the digest. The guest budget applies
// even to default-deny slots that have no domain sets or allow rules.
func (s *state) recordNetworkPlan(plan egress.RulesetPlan) {
	s.Receipt.PlanDigest = plan.Digest
	s.ConnLimit = plan.ConnLimit
	s.MaxDomainSetElements = 0
	if len(plan.DomainSets) != 0 {
		s.MaxDomainSetElements = plan.DomainSets[0].MaxSize
	}
}

func recordedNetworkPlan(c firecracker.JailConfig, s state, inventory []netip.Addr) (egress.RulesetPlan, error) {
	if s.Policy == nil || s.Receipt.Validate() != nil || s.Receipt.PolicyDigest != s.Policy.Digest {
		return egress.RulesetPlan{}, errors.New("network policy receipt missing or incompatible")
	}
	cfg := s.withInstalledAudit(c)
	cfg.NetworkConnLimit = s.ConnLimit // nil is authoritative for pre-limit slots.
	t, err := networkTopology(cfg, s.Index, inventory)
	if err != nil {
		return egress.RulesetPlan{}, err
	}
	t.PublishedTCP, t.CredentialBrokerPorts, t.Generation = s.PublishedTCP, slices.Clone(s.CredentialBrokerPorts), s.Receipt.FilterGeneration()
	t.PublishedTCPRanges = s.PublishedTCPRanges
	t.PreservePublished = t.Generation > 1
	t.MaxDomainSetElements = s.MaxDomainSetElements
	if !s.Policy.IPv6 {
		t.Guest6, t.Gateway6, t.UplinkHost6, t.UplinkPeer6 = netip.Addr{}, netip.Addr{}, netip.Addr{}, netip.Addr{}
	}
	// The root-owned capture records the accepting CeilingDigest; its complete
	// digest is bound by the application receipt. A later ceiling is admission
	// authority only, not permission to reinterpret an installed slot.
	ir, err := egress.ReconstructIR(*s.Policy, t)
	if err != nil {
		return egress.RulesetPlan{}, err
	}
	if plan, ok := matchNetworkPlan(ir, s.Receipt.PlanDigest); ok {
		return plan, nil
	}
	if s.MaxDomainSetElements == 0 && len(ir.DomainSets) > 0 {
		t.MaxDomainSetElements = egress.LegacyDomainSetElements
		legacy, err := egress.ReconstructIR(*s.Policy, t)
		if err == nil {
			if plan, ok := matchNetworkPlan(legacy, s.Receipt.PlanDigest); ok {
				return plan, nil
			}
		}
	}
	return egress.RulesetPlan{}, errors.New("compiled network receipt mismatch")
}

// Match the current projection first, then the historical ordering only
// when it differs. The receipt and observed kernel digest still fence use.
func matchNetworkPlan(ir egress.NamespaceIR, digest string) (egress.RulesetPlan, bool) {
	if plan := ir.ToRulesetPlan(); plan.Digest == digest {
		return plan, true
	}
	for i := range ir.Guest.AllowRules {
		if ir.BypassesConnLimit(&ir.Guest.AllowRules[i]) {
			ir.Guest.LegacyConnLimit = true
			plan := ir.ToRulesetPlan()
			return plan, plan.Digest == digest
		}
	}
	return egress.RulesetPlan{}, false
}

func authorizeSlotBoot(c firecracker.JailConfig, s state, inventory []netip.Addr) error {
	if s.AirGapped {
		return authorizeAirGappedSlot(c, s)
	}
	if err := s.SpawnConfiguration.ValidateVsockPlacement(c.Home, s.ID, s.Index, false); err != nil {
		return err
	}
	if s.Policy == nil {
		return errors.New("network policy receipt missing or incompatible")
	}
	topology, err := networkTopology(c, s.Index, inventory)
	if err != nil {
		return err
	}
	_, err = authorizeNetworkPlan(c, c.BoundCeiling(topology), firecracker.NetworkPlan{
		Policy: *s.Policy, Restore: s.Restore, HostStoragePorts: s.HostStoragePorts, CredentialBrokerPorts: s.CredentialBrokerPorts,
	})
	return err
}

func (h *authority) inspectNetworkBeforeBoot(s state) error {
	inventory, _, err := h.inspectNetworkWithInventory(s)
	if err != nil {
		return err
	}
	return authorizeSlotBoot(h.config, s, inventory)
}

func (h *authority) inspectNetwork(s state) error {
	_, _, err := h.inspectNetworkWithInventory(s)
	return err
}

func (h *authority) verifyNetworkIdentity(s state) error {
	if s.Policy == nil || s.Receipt.Validate() != nil || s.Receipt.PolicyDigest != s.Policy.Digest {
		return errors.New("network policy receipt missing or incompatible")
	}
	dev, ino, err := h.netnsIdentity(s.Index)
	if err != nil {
		return err
	}
	if dev != s.Receipt.NamespaceDevice || ino != s.Receipt.NamespaceInode {
		return errors.New("network namespace identity mismatch")
	}
	return nil
}

func (h *authority) verifyNetworkEnforcement(s state) error {
	observed, err := h.enforcementDigest(s)
	if err != nil {
		return err
	}
	if observed != s.Receipt.EnforcementDigest {
		return errNFTMismatch
	}
	return nil
}

func (h *authority) inspectNetworkWithInventory(s state) ([]netip.Addr, egress.RulesetPlan, error) {
	return h.inspectNetworkWithInventoryForConfig(nil, s)
}

func (h *authority) inspectNetworkWithInventoryForConfig(c *firecracker.JailConfig, s state) ([]netip.Addr, egress.RulesetPlan, error) {
	if err := h.verifyNetworkIdentity(s); err != nil {
		return nil, egress.RulesetPlan{}, err
	}
	// Only consult the default policy after validating the receipt.
	// Boot callers supply the policy generation locked for first execution.
	if c == nil {
		c = &h.config
	}
	inventory, err := h.listHostAddressesForIPv6(c.NetworkIPv6)
	if err != nil {
		return nil, egress.RulesetPlan{}, err
	}
	plan, err := recordedNetworkPlan(*c, s, inventory)
	if err != nil {
		return nil, egress.RulesetPlan{}, err
	}
	if err := h.verifyNetworkEnforcement(s); err != nil {
		return nil, egress.RulesetPlan{}, err
	}
	return inventory, plan, nil
}

func inspectNetworkBeforeBoot(s state) error { return current.inspectNetworkBeforeBoot(s) }
func inspectNetwork(s state) error           { return current.inspectNetwork(s) }

func helperFlagAllowed(verb, name string) bool {
	switch verb {
	case "net-up":
		return name == "id" || name == "slot" || name == "guest-port" || name == "host-port"
	case "net-plan", "net-update", "net-inspect", "net-audit", "net-audit-open", "net-audit-rules", "audit-counters", "net-dns", "status":
		return name == "id" || name == "slot"
	case "kill", "clean", "net-down", "net-claim", "claim-resume":
		return name == "id" || name == "slot" || name == "pid" || name == "start-ticks"
	case "spawn":
		return name == "id" || name == "slot" || name == "snapshot" || name == "group" || name == "uffd" || name == "no-nic" || name == "rewind"
	case "boot":
		return name == "id" || name == "slot" || name == "mode" || name == "pid" || name == "start-ticks"
	case "resume":
		return name == "id" || name == "slot"
	case "adopt":
		return name == "id" || name == "slot" || name == "snapshot" || name == "ephemeral"
	default:
		return false
	}
}

func hostBootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", errors.New("host boot identity unavailable")
	}
	id := strings.TrimSpace(string(data))
	raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err != nil || len(raw) != 16 {
		return "", errors.New("invalid host boot identity")
	}
	return id, nil
}

func receiptBootMatches(s state, boot string) error {
	if s.Receipt.Version == 0 {
		return nil
	}
	if s.Receipt.Version != 1 || boot == "" || s.Receipt.BootID != boot {
		return errors.New("slot network receipt belongs to another boot or format; custody retained")
	}
	return nil
}
