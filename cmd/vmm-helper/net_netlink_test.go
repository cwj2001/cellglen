package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestNetBackend(t *testing.T) {
	for _, tc := range []struct {
		value  string
		native bool
	}{{"", true}, {"netlink", true}, {" NETLINK\t", true}, {"cli", false}, {" CLI ", false}} {
		t.Setenv(netBackendEnv, tc.value)
		if native, err := useNetlinkBackend(netBackendEnv, ""); err != nil || native != tc.native {
			t.Fatalf("%q: native=%t, err=%v", tc.value, native, err)
		}
	}
	t.Setenv(netBackendEnv, "")
	t.Setenv(nftBackendEnv, "")
	if native, err := useNetlinkBackend(netBackendEnv, "cli"); err != nil || native {
		t.Fatalf("JSON netBackend=cli: native=%t, err=%v", native, err)
	}
	if native, err := useNFTNetlink("cli"); err != nil || native {
		t.Fatalf("JSON nftBackend=cli: native=%t, err=%v", native, err)
	}
	t.Setenv(nftBackendEnv, "netlink")
	if native, err := useNFTNetlink("cli"); err != nil || !native {
		t.Fatalf("NFT environment override: native=%t, err=%v", native, err)
	}
	t.Setenv(netBackendEnv, "netlink")
	if native, err := useNetlinkBackend(netBackendEnv, "cli"); err != nil || !native {
		t.Fatalf("network environment override: native=%t, err=%v", native, err)
	}
	t.Setenv(netBackendEnv, "invalid")
	if _, err := useNetlinkBackend(netBackendEnv, "cli"); err == nil || !strings.Contains(err.Error(), netBackendEnv) {
		t.Fatalf("bad network backend: %v", err)
	}
}

func TestDaemonJailNamespaceView(t *testing.T) {
	if !privateTestNetNS(t) {
		return
	}
	nftRequire(t, unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=1m"))
	defer unix.Unmount("/run", unix.MNT_DETACH)
	nftRequire(t, createNetNSNative(namespace(1)))
	for _, mounted := range []bool{false, true} {
		if mounted {
			nftRequire(t, unix.Mount(netnsDir, netnsDir, "", unix.MS_BIND|unix.MS_REC, ""))
		}
		var ns jailNamespaces
		nftRequire(t, ns.init())
		defer ns.close()
		nftRequire(t, createNetNSNative(namespace(2)))
		var mounts strings.Builder
		cmd := exec.Command("cat", "/proc/self/mountinfo")
		cmd.Stdout = &mounts
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
		nftRequire(t, ns.start(cmd))
		nftRequire(t, cmd.Wait())
		unbindable := false
		for line := range strings.SplitSeq(mounts.String(), "\n") {
			if strings.Contains(line, netnsDir+"/cgvm-") {
				t.Fatal("jail clone inherited a slot mount")
			}
			if strings.Contains(line, " "+netnsDir+" ") && strings.Contains(line, " unbindable ") {
				unbindable = true
			}
		}
		if !unbindable {
			t.Fatal("jail clone lacks unbindable netns parent")
		}
		for _, n := range []int{1, 2} {
			nftRequire(t, inNetworkNamespace(namespace(n), func() error { return nil }))
		}
		nftRequire(t, deleteNetNSNative(namespace(2)))
		if ns.emptyNet != nil {
			nftRequire(t, inPinnedNetworkNamespace(ns.emptyNet, func() error {
				links, err := net.Interfaces()
				if err != nil || len(links) != 1 || links[0].Name != "lo" || links[0].Flags&net.FlagUp != 0 {
					return errors.New("nonempty daemon air gap")
				}
				return nil
			}))
		}
	}
}

func TestNetlinkZeroSubprocessKernel(t *testing.T) {
	if !privateTestNetNS(t) {
		return
	}
	t.Setenv("PATH", "")
	t.Setenv(netBackendEnv, "")
	t.Setenv(nftBackendEnv, "")
	nftRequire(t, unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=1m"))
	defer unix.Unmount("/run", unix.MNT_DETACH)
	t.Run("NamespaceCustody", testNetNSCustody)
	for _, mode := range []string{"Cold", "Warm"} {
		for _, family := range []string{"IPv4", "IPv6"} {
			t.Run(mode+"/"+family, func(t *testing.T) {
				testNetlinkSlot(t, mode == "Warm", family == "IPv6")
			})
		}
	}
}

func testNetNSCustody(t *testing.T) {
	name := namespace(1)
	path := netnsDir + "/" + name
	nftRequire(t, os.Mkdir(netnsDir, 0755))
	nftRequire(t, os.Symlink("/proc/self/ns/net", path))
	if createNetNSNative(name) == nil || deleteNetNSNative(name) == nil {
		t.Fatal("followed a namespace symlink")
	}
	nftRequire(t, os.Remove(path))
	nftRequire(t, os.Remove(netnsDir))
	// Fail only after unshare/bind, at the host lock acquisition.
	slots, err := os.Open("/run")
	nftRequire(t, err)
	defer slots.Close()
	nftRequire(t, os.Symlink("/dev/null", "/run/host-if.lock"))
	h := &authority{slots: slots}
	if err := h.createHostVeth(1, "10.200.0.2"); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("host lock failure: %v", err)
	}
	nftRequire(t, os.Remove("/run/host-if.lock"))
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed host setup leaked namespace: %v", err)
	}
	nftRequire(t, os.WriteFile(path, []byte("foreign"), 0600))
	if err := h.createHostVeth(1, "10.200.0.2"); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("namespace collision: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "foreign" {
		t.Fatalf("namespace collision changed foreign artifact: %q, %v", data, err)
	}
	nftRequire(t, deleteNetNSNative(name)) // interrupted creation, not mounted
	nftRequire(t, deleteNetNSNative(name)) // already gone

	// Collide with a host veth whose peer belongs to a different namespace.
	foreignNS := namespace(2)
	nftRequire(t, createNetNSNative(foreignNS))
	defer deleteNetNSNative(foreignNS)
	ns, err := absolute(netnsDir+"/"+foreignNS, unix.O_RDONLY)
	nftRequire(t, err)
	defer ns.Close()
	c, err := openRouteConn()
	nftRequire(t, err)
	defer c.Close()
	nftRequire(t, c.addVeth(veth(1), int(ns.Fd())))
	defer deleteLinkNative(veth(1))
	if err := h.createHostVeth(1, "10.200.0.2"); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("veth collision: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("veth collision leaked the newly created namespace: %v", err)
	}
	if present, err := interfaceExists(veth(1)); err != nil || !present {
		t.Fatalf("veth collision removed foreign link: present=%t err=%v", present, err)
	}
}

func testNetlinkSlot(t *testing.T, warm, ipv6 bool) {
	cfg := networkConfig()
	if ipv6 {
		cfg.Egress.IPv6.Enabled = true
		cfg.NetworkIPv6 = &firecracker.RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	}
	scenario := compileNFTScenario(t, cfg, firecracker.NetworkRequest{}, nil, 1)
	s := scenario.slot
	s.EnforcementDigestFormat = digestFormatNetlink
	n := s.Index
	slots, err := os.Open("/run")
	nftRequire(t, err)
	h := &authority{config: cfg, slots: slots}
	defer h.close()
	host, peer, err := addresses(n)
	nftRequire(t, err)
	const vmUID = 0 // the only UID mapped by unshare -Urn
	if warm {
		// Map only the TAP owner; run the real baseline in the real namespace.
		h.netOps = &netOps{setupBlankNS: func(n int, host, peer string, _ int) error {
			return inNetworkNamespace(namespace(n), func() error {
				return h.writeBlankNetnsBaseline(host, peer, vmUID)
			})
		}}
		dev, ino, err := h.createBlankSlotNet(n)
		nftRequire(t, err)
		s.Receipt.NamespaceDevice, s.Receipt.NamespaceInode = dev, ino
	} else {
		nftRequire(t, h.createHostVeth(n, host))
		s.Receipt.NamespaceDevice, s.Receipt.NamespaceInode, err = namespaceIdentity(n)
		nftRequire(t, err)
	}
	guest6, gateway6, host6, peer6 := cfg.SlotIPv6(n)
	if ipv6 {
		nftRequire(t, h.configureHostIPv6(n))
	}
	projection, err := h.configureSlotNS(s, warm, host, peer, vmUID, scenario.plan, scenario.nat, true)
	nftRequire(t, err)
	nftRequire(t, h.upHostNAT(true, s, host))
	fused, err := h.finishNetlinkDigest(s, projection)
	nftRequire(t, err)
	digest, err := h.enforcementDigest(s)
	nftRequire(t, err)
	if len(digest) != sha256.Size*2 || fused != digest {
		t.Fatalf("fused digest %q, independent inspection %q", fused, digest)
	}
	nftRequire(t, checkKernelLink(veth(n), host+"/31"))
	if ipv6 {
		nftRequire(t, checkKernelLink(veth(n), host6.String()+"/127"))
		nftRequire(t, checkKernelRoute(veth(n), netip.PrefixFrom(guest6, 64).Masked(), peer6))
	}
	nftRequire(t, inNetworkNamespace(namespace(n), func() error {
		if err := checkKernelLink("lo", ""); err != nil {
			return err
		}
		if err := checkKernelLink("uplink", peer+"/31"); err != nil {
			return err
		}
		if err := checkKernelRoute("uplink", netip.MustParsePrefix("0.0.0.0/0"), netip.MustParseAddr(host)); err != nil {
			return err
		}
		if err := checkKernelLink("tap0", "172.30.0.1/30"); err != nil {
			return err
		}
		if err := checkPersistentTAP(); err != nil {
			return err
		}
		forward6 := "0"
		if ipv6 {
			forward6 = "1"
			if err := checkKernelLink("uplink", peer6.String()+"/127"); err != nil {
				return err
			}
			if err := checkKernelRoute("uplink", netip.MustParsePrefix("::/0"), host6); err != nil {
				return err
			}
			if err := checkKernelLink("tap0", gateway6.String()+"/64"); err != nil {
				return err
			}
		}
		for key, want := range map[string]string{"ipv4/ip_forward": "1", "ipv6/conf/all/forwarding": forward6, "ipv6/conf/all/accept_ra": "0", "ipv6/conf/default/accept_redirects": "0", "ipv6/conf/default/disable_ipv6": "0"} {
			got, err := os.ReadFile("/proc/sys/net/" + key)
			if err != nil || strings.TrimSpace(string(got)) != want {
				return fmt.Errorf("sysctl %s: got %q, want %s: %v", key, got, want, err)
			}
		}
		return nil
	}))
	nftRequire(t, h.downHostNAT(true, s))
	// Keep the peer alive through unmount, forcing an explicit RTM_DELLINK.
	ns, err := absolute(netnsDir+"/"+namespace(n), unix.O_RDONLY)
	nftRequire(t, err)
	defer ns.Close()
	nftRequire(t, h.destroySlotNet(n))
	if present, err := h.netnsExists(n); err != nil || present {
		t.Fatalf("namespace after destroy: present=%t, err=%v", present, err)
	}
	if present, err := h.vethExists(n); err != nil || present {
		t.Fatalf("veth after destroy: present=%t, err=%v", present, err)
	}
	nftRequire(t, h.destroySlotNet(n))
}

func checkKernelLink(name, cidr string) error {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	if link.Flags&net.FlagUp == 0 {
		return fmt.Errorf("%s is down", name)
	}
	if cidr == "" {
		return nil
	}
	addrs, err := link.Addrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if a.String() == cidr {
			return nil
		}
	}
	return fmt.Errorf("%s: missing %s in %v", name, cidr, addrs)
}

func checkKernelRoute(name string, dst netip.Prefix, gateway netip.Addr) error {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	tab, err := netlinkDump(unix.RTM_GETROUTE, uint16(addressFamily(gateway)))
	if err != nil {
		return err
	}
	msgs, err := syscall.ParseNetlinkMessage(tab)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWROUTE {
			continue
		}
		var route unix.RtMsg
		n, err := binary.Decode(m.Data, binary.NativeEndian, &route)
		if err != nil {
			return err
		}
		if route.Table != unix.RT_TABLE_MAIN || route.Type != unix.RTN_UNICAST || int(route.Dst_len) != dst.Bits() {
			continue
		}
		attrs, err := netlink.NewAttributeDecoder(m.Data[n:])
		if err != nil {
			return err
		}
		var via, to netip.Addr
		var index uint32
		for attrs.Next() {
			switch attrs.Type() {
			case unix.RTA_GATEWAY:
				via, _ = netip.AddrFromSlice(attrs.Bytes())
			case unix.RTA_DST:
				to, _ = netip.AddrFromSlice(attrs.Bytes())
			case unix.RTA_OIF:
				index = attrs.Uint32()
			}
		}
		if err := attrs.Err(); err != nil {
			return err
		}
		if int(index) == link.Index && via == gateway && (dst.Bits() == 0 || to == dst.Addr()) {
			return nil
		}
	}
	return fmt.Errorf("missing route %s via %s dev %s", dst, gateway, name)
}

// Read IFLA_TUN_* without attaching another queue or changing TAP flags.
func checkPersistentTAP() error {
	link, err := net.InterfaceByName("tap0")
	if err != nil {
		return err
	}
	tab, err := netlinkDump(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	msgs, err := syscall.ParseNetlinkMessage(tab)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWLINK {
			continue
		}
		var hdr unix.IfInfomsg
		n, err := binary.Decode(m.Data, binary.NativeEndian, &hdr)
		if err != nil {
			return err
		}
		if int(hdr.Index) != link.Index {
			continue
		}
		attrs, err := netlink.NewAttributeDecoder(m.Data[n:])
		if err != nil {
			return err
		}
		var kind string
		var tap, noPI, noVNet, persistent, owned bool
		for attrs.Next() {
			if attrs.Type() != unix.IFLA_LINKINFO {
				continue
			}
			attrs.Nested(func(info *netlink.AttributeDecoder) error {
				for info.Next() {
					switch info.Type() {
					case unix.IFLA_INFO_KIND:
						kind = info.String()
					case unix.IFLA_INFO_DATA:
						info.Nested(func(data *netlink.AttributeDecoder) error {
							for data.Next() {
								switch data.Type() {
								case unix.IFLA_TUN_TYPE:
									tap = data.Uint8() == unix.IFF_TAP
								case unix.IFLA_TUN_PI:
									noPI = data.Uint8() == 0
								case unix.IFLA_TUN_VNET_HDR:
									noVNet = data.Uint8() == 0
								case unix.IFLA_TUN_PERSIST:
									persistent = data.Uint8() == 1
								case unix.IFLA_TUN_OWNER:
									owned = data.Uint32() == 0
								}
							}
							return data.Err()
						})
					}
				}
				return info.Err()
			})
		}
		if err := attrs.Err(); err != nil {
			return err
		}
		if kind != "tun" || !tap || !noPI || !noVNet || !persistent || !owned {
			return fmt.Errorf("tap0: kind=%q tap=%t noPI=%t noVNet=%t persistent=%t owned=%t", kind, tap, noPI, noVNet, persistent, owned)
		}
		return nil
	}
	return errors.New("tap0 not found in link dump")
}
