// vmm-helper owns privileged namespaces, TAPs, nft rules and VMM jails. Each
// VMM runs as a dedicated per-slot UID in private mount and PID namespaces
// with a pivot_root'd root holding only its own inputs.
package main

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type stringsFlag []string

func (s *stringsFlag) String() string     { return strings.Join(*s, ",") }
func (s *stringsFlag) Set(v string) error { *s = append(*s, v); return nil }

func addresses(index int) (string, string, error) {
	b, err := firecracker.SlotDNSBindingFor(index)
	if err != nil {
		return "", "", err
	}
	return b.ListenAddr.Addr().String(), b.PeerAddr.String(), nil
}
func run(name string, args ...string) error {
	c := exec.Command(name, args...)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w: %s", name, args, err, out)
	}
	return nil
}
func ipBatch(commands string) error {
	args := []string{"-batch", "-"}
	c := exec.Command("ip", args...)
	c.Stdin = strings.NewReader(commands)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %v: %w: %s\n%s", args, err, out, commands)
	}
	return nil
}
func nft(script string) error {
	if script == "" {
		return errors.New("refusing empty nftables transaction")
	}
	c := exec.Command("nft", "-f", "-")
	c.Stdin = strings.NewReader(script)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %w: %s\n%s", err, out, script)
	}
	return nil
}

// netOps replaces privileged network operations in unprivileged tests. The
// surrounding locking, custody checks and policy compilation are unchanged.
type netOps struct {
	orphanSweep         *orphanNetSweep
	netnsExists         func(int) (bool, error)
	vethExists          func(int) (bool, error)
	netnsIdentity       func(int) (uint64, uint64, error)
	deleteNetns         func(int) error
	deleteVeth          func(int) error
	createHostVeth      func(n int, host string) (slotNetCreation, error)
	configureHostIPv6   func(int) error
	setupBlankNS        func(n int, host, peer string, vmUID int) error
	configureSlotNS     func(n int, warm bool, host, peer string, vmUID int, ipv6 bool, plan egress.RulesetPlan, nat namespaceNATIR) error
	updateSlotNS        func(n int, update namespaceUpdate) error
	replaceSlotNS       func(s state, plan egress.RulesetPlan, nat namespaceNATIR, native bool) error
	slotNFTRevision     func(n int, marker string) (uint32, error)
	enableRouteLocalnet func(int) error
	runHostNFT          func(string) error
	computeDigest       func(s state, native bool) (string, error)
	hostAddresses       func() ([]netip.Addr, error)
}

func (h *authority) listHostAddresses() ([]netip.Addr, error) {
	return h.listHostAddressesForIPv6(h.config.NetworkIPv6)
}

func (h *authority) listHostAddressesForIPv6(routed *firecracker.RoutedIPv6) ([]netip.Addr, error) {
	if h.netOps != nil && h.netOps.hostAddresses != nil {
		return h.netOps.hostAddresses()
	}
	return h.hostAddressesForIPv6(routed)
}

// inNetworkNamespace runs setup on one pinned thread. Exec inherits that
// thread's namespace; the rest of the helper stays in the host namespace. A
// failed restore leaves the goroutine locked so Go destroys its thread instead
// of returning it to the scheduler.
func inNetworkNamespace(name string, setup func() error) error {
	ns, err := absolute(netnsDir+"/"+name, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer ns.Close()
	return inPinnedNetworkNamespace(ns, setup)
}

func inPinnedNetworkNamespace(ns *os.File, setup func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		host, err := os.Open("/proc/self/task/" + strconv.Itoa(unix.Gettid()) + "/ns/net")
		if err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		defer host.Close()
		if err = unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		err = setup()
		restoreErr := unix.Setns(int(host.Fd()), unix.CLONE_NEWNET)
		if restoreErr == nil {
			runtime.UnlockOSThread()
		}
		done <- errors.Join(err, restoreErr)
	}()
	return <-done
}

func namespace(n int) string { return fmt.Sprintf("cgvm-%d", n) }
func veth(n int) string      { return fmt.Sprintf("cgv%d", n) }

// guestHostAlias is the guest-side gateway (tap0). scripts/fc-template/init.sh
// maps core.HostAlias to it; net-up DNATs allowed host-local ports onward.
const guestHostAlias = firecracker.GuestHostAlias
const hostStorageTarget = "127.0.0.1"

// removeNetworkArtifact tolerates a concurrent removal only after a successful
// absence observation. A failed probe is never evidence that cleanup completed.
func removeNetworkArtifact(exists func() (bool, error), remove func() error) error {
	present, err := exists()
	if err != nil || !present {
		return err
	}
	if err = remove(); err != nil {
		present, probeErr := exists()
		if probeErr != nil {
			return errors.Join(err, probeErr)
		}
		if present {
			return err
		}
	}
	return nil
}

func interfaceExists(name string) (bool, error) {
	_, err := interfaceIndex(name)
	return interfaceProbeResult(err)
}

func interfaceProbeResult(err error) (bool, error) {
	if errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENXIO) {
		return false, nil
	}
	return err == nil, err
}

func (h *authority) netnsExists(n int) (bool, error) {
	if h.netOps != nil && h.netOps.netnsExists != nil {
		return h.netOps.netnsExists(n)
	}
	ns, err := absolute(netnsDir+"/"+namespace(n), unix.O_RDONLY|unix.O_NONBLOCK)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, ns.Close()
}

func (h *authority) vethExists(n int) (bool, error) {
	if h.netOps != nil && h.netOps.vethExists != nil {
		return h.netOps.vethExists(n)
	}
	return interfaceExists(veth(n))
}

func (h *authority) netnsIdentity(n int) (uint64, uint64, error) {
	if h.netOps != nil && h.netOps.netnsIdentity != nil {
		return h.netOps.netnsIdentity(n)
	}
	return namespaceIdentity(n)
}

func (h *authority) destroySlotNet(n int) error {
	native, err := useNetlinkBackend(netBackendEnv, h.config.NetBackend)
	if err != nil {
		return err
	}
	return errors.Join(h.detachSlotNS(n, native), h.deleteSlotVeth(n, native))
}

func (h *authority) detachSlotNS(n int, native bool) error {
	return removeNetworkArtifact(func() (bool, error) { return h.netnsExists(n) }, func() error {
		if h.netOps != nil && h.netOps.deleteNetns != nil {
			return h.netOps.deleteNetns(n)
		}
		if native {
			return deleteNetNSNative(namespace(n))
		}
		return run("ip", "netns", "del", namespace(n))
	})
}

// Namespace deletion may already have destroyed the veth peer.
func (h *authority) deleteSlotVeth(n int, native bool) error {
	return removeNetworkArtifact(func() (bool, error) { return h.vethExists(n) }, func() error {
		return h.withHostIFLock(unix.LOCK_EX, func() error {
			if h.netOps != nil && h.netOps.deleteVeth != nil {
				return h.netOps.deleteVeth(n)
			}
			if native {
				return deleteLinkNative(veth(n))
			}
			return run("ip", "link", "del", veth(n))
		})
	})
}

type slotNetCreation struct {
	netns, veth bool
}

func (h *authority) createHostVeth(n int, host string) (err error) {
	native, err := useNetlinkBackend(netBackendEnv, h.config.NetBackend)
	if err != nil {
		return err
	}
	var created slotNetCreation
	// Only successful exclusive creates establish custody. Roll back after
	// releasing the creation's IF lock; veth deletion takes that lock again.
	defer func() {
		if err != nil {
			if created.netns {
				err = errors.Join(err, h.detachSlotNS(n, native))
			}
			if created.veth {
				err = errors.Join(err, h.deleteSlotVeth(n, native))
			}
		}
	}()
	if h.netOps != nil && h.netOps.createHostVeth != nil {
		return h.withHostIFLock(unix.LOCK_EX, func() error {
			var err error
			created, err = h.netOps.createHostVeth(n, host)
			return err
		})
	}
	if native {
		created, err = h.createHostVethNative(n, host)
		return err
	}
	return h.withHostIFLock(unix.LOCK_EX, func() error {
		ns, link := namespace(n), veth(n)
		if err := run("ip", "netns", "add", ns); err != nil {
			return err
		}
		created.netns = true
		if err := run("ip", "link", "add", link, "type", "veth", "peer", "name", "uplink", "netns", ns); err != nil {
			return err
		}
		created.veth = true
		return ipBatch(fmt.Sprintf("addr add %s/31 dev %s\nlink set %s up\n", host, link, link))
	})
}

func (h *authority) configureHostIPv6(n int) error {
	return h.withHostIFLock(unix.LOCK_EX, func() error {
		if h.netOps != nil && h.netOps.configureHostIPv6 != nil {
			return h.netOps.configureHostIPv6(n)
		}
		native, err := useNetlinkBackend(netBackendEnv, h.config.NetBackend)
		if err != nil {
			return err
		}
		guest6, _, host6, peer6 := h.config.SlotIPv6(n)
		if native {
			return configureHostIPv6Native(veth(n), guest6, host6, peer6)
		}
		return ipBatch(fmt.Sprintf("-6 addr add %s/127 dev %s\n-6 route add %s via %s dev %s\n", host6, veth(n), netip.PrefixFrom(guest6, 64).Masked(), peer6, veth(n)))
	})
}

func (h *authority) writeBlankNetnsBaseline(host, peer string, vmUID int) error {
	native, err := useNetlinkBackend(netBackendEnv, h.config.NetBackend)
	if err != nil {
		return err
	}
	// Keep IPv6 decoding for the mandatory inet deny/log stage, but don't
	// accept router advertisements, redirects or forward IPv6 by default.
	for _, scope := range []string{"all", "default"} {
		for _, key := range []string{"disable_ipv6", "accept_ra", "accept_redirects"} {
			if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+scope+"/"+key, []byte("0\n"), 0); err != nil {
				return err
			}
		}
	}
	if native {
		err = configureBlankLinksNative(host, peer, vmUID)
	} else {
		err = ipBatch(fmt.Sprintf("link set lo up\naddr add %s/31 dev uplink\nlink set uplink up\nroute add default via %s\ntuntap add dev tap0 mode tap user %d\naddr add 172.30.0.1/30 dev tap0\nlink set tap0 up\n", peer, host, vmUID))
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("0\n"), 0); err != nil {
		return err
	}
	return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0)
}

func (h *authority) setupBlankNS(n int, host, peer string, vmUID int) error {
	if h.netOps != nil && h.netOps.setupBlankNS != nil {
		return h.netOps.setupBlankNS(n, host, peer, vmUID)
	}
	return inNetworkNamespace(namespace(n), func() error {
		return h.writeBlankNetnsBaseline(host, peer, vmUID)
	})
}

func (h *authority) createBlankSlotNet(n int) (dev, ino uint64, err error) {
	host, peer, err := addresses(n)
	if err != nil {
		return 0, 0, err
	}
	vmUID, err := h.config.VMMUID(n)
	if err != nil {
		return 0, 0, err
	}
	if err = h.createHostVeth(n, host); err != nil {
		return 0, 0, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, h.destroySlotNet(n))
		}
	}()
	if err = h.setupBlankNS(n, host, peer, vmUID); err != nil {
		return 0, 0, err
	}
	return h.netnsIdentity(n)
}

func (h *authority) configureSlotNS(s state, warm bool, host, peer string, vmUID int, plan egress.RulesetPlan, nat namespaceNATIR, nativeNFT bool) (namespaceProjection, error) {
	n, ipv6 := s.Index, s.Policy.IPv6
	var p namespaceProjection
	if h.netOps != nil && h.netOps.configureSlotNS != nil {
		return p, h.netOps.configureSlotNS(n, warm, host, peer, vmUID, ipv6, plan, nat)
	}
	err := inNetworkNamespace(namespace(n), func() error {
		var st unix.Stat_t
		if err := unix.Stat("/proc/thread-self/ns/net", &st); err != nil {
			return err
		}
		p.dev, p.ino = uint64(st.Dev), st.Ino
		if p.dev != s.Receipt.NamespaceDevice || p.ino != s.Receipt.NamespaceInode {
			return errors.New("network namespace identity mismatch")
		}
		if !warm {
			if err := h.writeBlankNetnsBaseline(host, peer, vmUID); err != nil {
				return err
			}
		}
		if ipv6 {
			native, err := useNetlinkBackend(netBackendEnv, h.config.NetBackend)
			if err != nil {
				return err
			}
			_, gateway6, host6, peer6 := h.config.SlotIPv6(n)
			if native {
				err = configureSlotIPv6Native(gateway6, host6, peer6)
			} else {
				err = ipBatch(fmt.Sprintf("-6 addr add %s/127 dev uplink\n-6 route add default via %s dev uplink\n-6 addr add %s/64 dev tap0\n", peer6, host6, gateway6))
			}
			if err != nil {
				return err
			}
			if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1\n"), 0); err != nil {
				return err
			}
		}
		if err := InstallFreshNamespacePlan(plan, nat, nativeNFT); err != nil {
			return err
		}
		if nativeNFT {
			return h.readNamespaceProjection(s, &p)
		}
		return nil
	})
	return p, err
}

func (h *authority) updateSlotNS(n int, update namespaceUpdate, native bool) error {
	if h.netOps != nil && h.netOps.updateSlotNS != nil {
		return h.netOps.updateSlotNS(n, update)
	}
	return inNetworkNamespace(namespace(n), func() error {
		return update.apply(native)
	})
}

func (h *authority) enableRouteLocalnet(n int) error {
	if h.netOps != nil && h.netOps.enableRouteLocalnet != nil {
		return h.netOps.enableRouteLocalnet(n)
	}
	return os.WriteFile("/proc/sys/net/ipv4/conf/"+veth(n)+"/route_localnet", []byte("1\n"), 0)
}

func (h *authority) down(id string, n int) error {
	s, err := h.custodyFor(id, n)
	if err != nil {
		if t := h.telemetry; t != nil {
			t.teardown.Add(1)
			t.teardownErrors.Add(1)
		}
		return err
	}
	return h.downRecord(s)
}

func (h *authority) downRecord(s state) (err error) {
	var handedOff bool
	if t := h.telemetry; t != nil {
		t.teardown.Add(1)
		defer func() {
			if err != nil && !handedOff {
				t.teardownErrors.Add(1)
			}
		}()
	}
	n := s.Index
	if s.AirGapped {
		return errors.New("air-gapped slot has no network to tear down")
	}
	h.invalidateDigestCache(n)
	nativeNet, err := useNetlinkBackend(netBackendEnv, h.config.NetBackend)
	if err != nil {
		return err
	}
	native, err := useNFTNetlink(h.config.NFTBackend)
	if err != nil {
		return err
	}
	if err = requireDead(s); err != nil {
		return err
	}
	if s.Receipt.Version == 1 {
		dev, ino, observeErr := h.netnsIdentity(n)
		if observeErr == nil && (s.Receipt.NamespaceInode == 0 || dev != s.Receipt.NamespaceDevice || ino != s.Receipt.NamespaceInode) {
			return errors.New("namespace identity unavailable or changed; custody retained")
		}
		if observeErr != nil && !errors.Is(observeErr, os.ErrNotExist) {
			return observeErr
		}
	}
	if s.Audit.PID > 0 {
		if err = firecracker.KillIdentity(s.Audit); err != nil {
			return err
		}
	}
	if err = s.killLegacyProxy(); err != nil {
		return err
	}
	// The CLI tears down synchronously. The daemon strips host NAT and
	// releases custody first, then registers deletion before unlocking n.
	if h.teardown == nil {
		if err = h.destroySlotNet(n); err != nil {
			return err
		}
	}
	if err = h.downHostNAT(native, s); err != nil {
		return err
	}
	if err = h.unlinkSlotState(n); err != nil || h.teardown == nil {
		return err
	}
	h.teardownWG.Add(1)
	// Completion reports deletion errors once, even when a full queue
	// executes inline and Enqueue returns the same error to the caller.
	handedOff = true
	return h.teardown.Enqueue(n,
		func() error { return h.detachSlotNS(n, nativeNet) },
		func() error { return h.deleteSlotVeth(n, nativeNet) },
		func(err error) {
			if err != nil && h.telemetry != nil {
				h.telemetry.teardownErrors.Add(1)
			}
			h.netnsPool.Notify()
			h.teardownWG.Done()
		})
}

func down(id string, n int) error { return current.down(id, n) }

func parsePublishedGuestPorts(guestFlags, legacyHostFlags []string) ([]uint16, error) {
	count := len(guestFlags) + len(legacyHostFlags)
	if count > egress.MaxRules {
		return nil, errors.New("too many published ports")
	}
	if count == 0 {
		return nil, nil
	}
	published := make([]uint16, 0, count)
	for _, p := range guestFlags {
		gp, err := strconv.Atoi(p)
		if err != nil || gp < 1 || gp > 65535 {
			return nil, fmt.Errorf("invalid guest-port %q", p)
		}
		published = append(published, uint16(gp))
	}
	// Keep accepting legacy host:guest arguments, but never publish a host port.
	for _, p := range legacyHostFlags {
		host, guest, ok := strings.Cut(p, ":")
		hp, hostErr := strconv.Atoi(host)
		gp, guestErr := strconv.Atoi(guest)
		if !ok || hostErr != nil || hp < 1 || hp > 65535 || guestErr != nil || gp < 1 || gp > 65535 {
			return nil, fmt.Errorf("invalid host-port %q", p)
		}
		published = append(published, uint16(gp))
	}
	slices.Sort(published)
	return slices.Compact(published), nil
}

// A stale entry is not custody. Only remove a broken pair if we can still
// identify our own namespace; otherwise the cold path must prove absence.
func (h *authority) claimWarmSlot(n int) (entry warmEntry, hit bool, err error) {
	if t := h.telemetry; t != nil && h.netnsPool != nil {
		defer func() {
			if err == nil {
				if hit {
					t.warmPoolHits.Add(1)
				} else {
					t.warmPoolMisses.Add(1)
				}
			}
		}()
	}
	warm, ok := h.netnsPool.Claim(n)
	if !ok {
		return warm, false, nil
	}
	dev, ino, err := h.netnsIdentity(n)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return warm, false, err
	}
	if err != nil || dev != warm.nsDev || ino != warm.nsIno {
		return warm, false, nil
	}
	present, err := h.vethExists(n)
	if err != nil || present {
		return warm, present, err
	}
	return warm, false, h.destroySlotNet(n)
}

func (h *authority) up(id string, n int, published []uint16, input firecracker.NetworkPlan, out io.Writer) (err error) {
	if t := h.telemetry; t != nil {
		t.prepare.Add(1)
		defer t.finishPrepare(&err)
	}
	if _, err := useNetlinkBackend(netBackendEnv, h.config.NetBackend); err != nil {
		return err
	}
	native, err := useNFTNetlink(h.config.NFTBackend)
	if err != nil {
		return err
	}
	host, peer, err := addresses(n)
	if err != nil {
		return err
	}
	if !identifier.MatchString(id) {
		return errors.New("invalid id")
	}
	if s, e := h.loadSlot(n, nil); e == nil {
		return fmt.Errorf("index already owned by %s", s.ID)
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if input.PublishedTCP != nil {
		if len(published) != 0 {
			return errors.New("conflicting published port declarations")
		}
		published = input.PublishedTCP
	}
	locals := input.HostStoragePorts
	brokerPorts, err := effectiveBrokerPorts(input.Policy, input.CredentialBrokerPorts)
	if err != nil {
		return err
	}
	defer h.netnsPool.BeginUp(n)()
	h.teardown.WaitSlot(n)
	inventory, err := h.listHostAddresses()
	if err != nil {
		return err
	}
	plan, err := compileNetwork(h.config, n, input, inventory, published)
	if err != nil {
		return err
	}
	vmUID, err := h.config.VMMUID(n)
	if err != nil {
		return err
	}
	nat, err := buildNamespaceNATIR(plan, host, peer, published, locals, brokerPorts, input.Policy)
	if err != nil {
		return err
	}
	warm, useWarm, err := h.claimWarmSlot(n)
	if err != nil {
		return err
	}
	s := state{ID: id, Index: n, Policy: &input.Policy, Restore: input.Restore, HostStoragePorts: locals, CredentialBrokerPorts: brokerPorts,
		PublishedTCP: published, PublishedTCPRanges: input.PublishedTCPRanges, EgressAudit: new(h.config.AuditSettings()),
		RequestedConnLimit: input.RequestedConnLimit,
		Receipt:            firecracker.NetworkReceipt{Version: 1, Birth: rand.Text(), BootID: h.bootID, PolicyDigest: input.Policy.Digest, CompilerVersion: plan.CompilerVersion, Generation: 1}}
	if input.Policy.IPv6 {
		s.NetworkIPv6 = new(*h.config.NetworkIPv6)
	}
	s.recordNetworkPlan(plan)
	if useWarm {
		s.Receipt.NamespaceDevice, s.Receipt.NamespaceInode = warm.nsDev, warm.nsIno
	} else {
		if present, e := h.netnsExists(n); e != nil {
			return e
		} else if present {
			return errors.New("namespace already exists outside helper custody")
		}
		if present, e := h.vethExists(n); e != nil {
			return e
		} else if present {
			return errors.New("veth already exists outside helper custody")
		}
		if err := h.createHostVeth(n, host); err != nil {
			return err
		}
		dev, ino, err := h.netnsIdentity(n)
		if err == nil && ino == 0 {
			err = errors.New("network namespace identity unavailable")
		}
		if err != nil {
			return errors.Join(err, h.destroySlotNet(n))
		}
		s.Receipt.NamespaceDevice, s.Receipt.NamespaceInode = dev, ino
	}
	if err = h.reserveSlot(s); err != nil {
		if cleanupErr := h.destroySlotNet(n); cleanupErr != nil {
			return errors.Join(err, cleanupErr)
		}
		// A directory sync can fail after reserveSlot published the record.
		// Remove only this attempt's record, never another reservation.
		if reserved, loadErr := h.loadSlot(n, nil); loadErr == nil && reserved.Receipt.Birth == s.Receipt.Birth {
			err = errors.Join(err, h.unlinkSlotState(n), h.syncSlotDir())
		}
		return err
	}
	defer func() {
		if err != nil {
			if e := h.down(id, n); e != nil {
				err = errors.Join(err, e)
			}
		}
	}()
	if input.Policy.IPv6 {
		if err = h.configureHostIPv6(n); err != nil {
			return err
		}
	}
	projection, err := h.configureSlotNS(s, useWarm, host, peer, vmUID, plan, nat, native)
	if err != nil {
		return err
	}
	// Shared masquerade is static; only local storage needs per-slot DNAT.
	if len(locals) > 0 {
		if err = h.enableRouteLocalnet(n); err != nil {
			return err
		}
	}
	if err = h.upHostNAT(native, s, host); err != nil {
		return err
	}
	dev, ino, err := h.netnsIdentity(n)
	if err != nil {
		return err
	}
	if dev != s.Receipt.NamespaceDevice || ino != s.Receipt.NamespaceInode {
		return errors.New("network namespace identity mismatch")
	}
	return h.issueNetworkReceipt(&s, out, projection)
}

// updateNet always advances the receipt. A full filter replacement revokes
// outbound flows and DNS grants; publishing ports alone must not reset them.
func (h *authority) updateNet(id string, n int, input firecracker.NetworkPlan, out io.Writer) error {
	if input.RequestedConnLimit != nil {
		return errors.New("network update cannot change requested connection limits")
	}
	if t := h.telemetry; t != nil {
		t.netUpdate.Add(1)
	}
	native, err := useNFTNetlink(h.config.NFTBackend)
	if err != nil {
		return err
	}
	host, peer, err := addresses(n)
	if err != nil {
		return err
	}
	if !identifier.MatchString(id) {
		return errors.New("invalid id")
	}
	s, err := h.recordFor(id, n)
	if err != nil {
		return err
	}
	if s.Policy == nil {
		return errors.New("slot ownership mismatch")
	}
	if s.StandbyState != "" {
		return errors.New("cannot update a standby network")
	}
	if err := receiptBootMatches(s, h.bootID); err != nil {
		return err
	}
	if s.Receipt.Generation == 0 || s.Receipt.Generation >= 65535 {
		return errors.New("network policy generation limit reached")
	}
	if input.Policy.IPv6 != s.Policy.IPv6 {
		return errors.New("cannot toggle IPv6 routing on a live sandbox")
	}
	inventory, installed, err := h.inspectNetworkWithInventory(s)
	if err != nil {
		return err
	}
	input.HostStoragePorts = s.HostStoragePorts
	input.Restore = false
	publishing := input.PublishedTCP != nil || input.PublishedTCPRanges != nil
	if !publishing {
		// Egress-only updates must not drop a dynamically published port.
		input.PublishedTCP, input.PublishedTCPRanges = s.PublishedTCP, s.PublishedTCPRanges
	} else if input.Policy.Digest == s.Policy.Digest {
		// Republish the existing capture without changing its broker listeners
		// or treating a restored workload as a new egress admission.
		if len(input.CredentialBrokerPorts) == 0 {
			input.CredentialBrokerPorts = s.CredentialBrokerPorts
		}
		input.Restore = s.Restore
	}
	brokerPorts, err := effectiveBrokerPorts(input.Policy, input.CredentialBrokerPorts)
	if err != nil {
		return err
	}
	input.CredentialBrokerPorts = brokerPorts
	intent := &networkUpdateIntent{Input: input, Marker: "update_" + rand.Text(), Native: native}
	cfg := s.withInstalledAudit(h.config)
	effConn := egress.ClampConnLimit(cfg.NetworkConnLimit, s.RequestedConnLimit)
	if !publishing {
		// Reapplying the same egress policy can rotate the guest budget or
		// resize its timeout sets without changing the workload grants.
		intent.UpdateConnLimit = !egress.EqualConnLimit(s.ConnLimit, effConn)
		if len(installed.DomainSets) != 0 {
			intent.ResizeDomainSets = installed.DomainSets[0].MaxSize != cmp.Or(cfg.MaxDomainSetElements, egress.MaxDomainSetElements)
		}
	}
	publicationOnly := intent.publicationOnly(s)
	generation := s.Receipt.Generation + 1
	cfg.NetworkConnLimit = effConn
	if publicationOnly {
		// The guest chain, including its stateful limits, stays installed.
		cfg.NetworkConnLimit = s.ConnLimit
		generation = s.Receipt.FilterGeneration()
		if len(installed.DomainSets) != 0 {
			// Only the verified plan distinguishes legacy 32- and 256-entry sets.
			cfg.MaxDomainSetElements = installed.DomainSets[0].MaxSize
		}
	}
	plan, err := compileNetworkForGen(cfg, n, input, inventory, input.PublishedTCP, generation)
	if err != nil {
		return err
	}
	if publicationOnly && installed.IR.Guest.LegacyConnLimit {
		ir := *plan.IR
		ir.Guest.LegacyConnLimit = true
		plan = ir.ToRulesetPlan()
	}
	nat, err := buildNamespaceNATIR(plan, host, peer, input.PublishedTCP, s.HostStoragePorts, brokerPorts, input.Policy)
	if err != nil {
		return err
	}
	intent.PlanDigest, intent.ConnLimit = plan.Digest, plan.ConnLimit
	if len(plan.DomainSets) != 0 {
		intent.MaxDomainSetElements = plan.DomainSets[0].MaxSize
	}
	intent.Revision, err = h.slotNFTRevision(n, "")
	if err != nil {
		return err
	}
	s.PendingNetwork = intent
	if err := h.save(s); err != nil {
		return err
	}
	// The same transaction installs the marker and the rules. Even an
	// error can mean the ACK was lost, so leave the intent for readback.
	h.invalidateDigestCache(n)
	update := namespaceUpdate{plan: plan, nat: nat, marker: intent.Marker, publicationOnly: publicationOnly}
	if err := h.updateSlotNS(n, update, native); err != nil {
		return err
	}
	next := intent.nextState(s)
	return h.issueNetworkReceipt(&next, out, namespaceProjection{})
}

// Only issuance selects the configured backend. Persist the projection format
// alongside the digest without changing the public network receipt.
func (h *authority) issueNetworkReceipt(s *state, out io.Writer, p namespaceProjection) error {
	return h.issueNetworkReceiptWithConfig(h.config, s, out, p)
}

func (h *authority) issueNetworkReceiptWithConfig(c firecracker.JailConfig, s *state, out io.Writer, p namespaceProjection) error {
	native, err := useNFTNetlink(c.NFTBackend)
	if err != nil {
		return err
	}
	s.EnforcementDigestFormat = digestFormatCLI
	if native {
		s.EnforcementDigestFormat = digestFormatNetlink
	}
	if native && p.digest != nil {
		s.Receipt.EnforcementDigest, err = h.finishNetlinkDigest(*s, p)
	} else {
		s.Receipt.EnforcementDigest, err = h.enforcementDigest(*s)
	}
	if err != nil {
		return err
	}
	if err := h.save(*s); err != nil {
		return err
	}
	guest := firecracker.GuestNetwork{Slot: s.Index, PolicyDigest: s.Policy.Digest}
	if s.Policy.IPv6 {
		address, gateway, _, _ := c.SlotIPv6(s.Index)
		guest.IPv6 = &firecracker.GuestIPv6{Address: netip.PrefixFrom(address, 64), Gateway: gateway}
	}
	return json.NewEncoder(out).Encode(firecracker.NetworkResult{Namespace: namespace(s.Index), Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02", Guest: guest, Receipt: s.Receipt})
}

func updateNet(id string, n int, input firecracker.NetworkPlan) error {
	return current.updateNet(id, n, input, os.Stdout)
}
