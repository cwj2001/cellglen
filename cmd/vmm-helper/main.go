// vmm-helper owns privileged namespaces, TAPs, nft rules and VMM jails. Each
// VMM runs as a dedicated per-slot UID in its own mount, PID and network
// namespaces with a pivot_root'd root holding only its own inputs.
package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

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
	c := exec.Command("nft", "-f", "-")
	c.Stdin = strings.NewReader(script)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %w: %s\n%s", err, out, script)
	}
	return nil
}

// withHostNFTLock coordinates host-namespace cellglen_vmm table reads (LOCK_SH)
// and mutations (LOCK_EX) so concurrent net-up/net-down/net-update helpers do
// not hit nf_tables netlink generation mismatch / NLM_F_DUMP_INTR errors.
// Always acquired inside slotLock(n) (or without holding other locks) and never
// acquires another lock.
func withHostNFTLock(how int, fn func() error) error {
	if current != nil && current.slots != nil {
		lock, err := beneath(current.slots, "host-nft.lock", unix.O_CREAT|unix.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err = unix.Flock(int(lock.Fd()), how); err != nil {
			return err
		}
	}
	return fn()
}

// withHostIFLock coordinates host-namespace interface/address netlink dumps
// (LOCK_SH) against host-side slot veth add/del mutations (LOCK_EX) so
// concurrent net-up/net-down waves do not trigger kernel NLM_F_DUMP_INTR
// interrupts in hostAddresses(). Strict leaf lock: never acquires another lock.
func withHostIFLock(how int, fn func() error) error {
	if current != nil && current.slots != nil {
		lock, err := beneath(current.slots, "host-if.lock", unix.O_CREAT|unix.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err = unix.Flock(int(lock.Fd()), how); err != nil {
			return err
		}
	}
	return fn()
}

func hostNFT(script string) error {
	return withHostNFTLock(unix.LOCK_EX, func() error {
		return nft(script)
	})
}

// inNetworkNamespace runs setup on one pinned thread. Exec inherits that
// thread's namespace; the rest of the helper (including proxy listeners) stays
// in the host namespace. A failed restore leaves the goroutine locked so Go
// destroys its thread instead of returning it to the scheduler.
func inNetworkNamespace(name string, setup func() error) error {
	ns, err := absolute("/run/netns/"+name, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer ns.Close()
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
	// A targeted ioctl cannot mistake an interrupted netlink dump for absence.
	request, err := unix.NewIfreq(name)
	if err != nil {
		return false, err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	return interfaceProbeResult(unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, request))
}

func interfaceProbeResult(err error) (bool, error) {
	if errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENXIO) {
		return false, nil
	}
	return err == nil, err
}

func down(id string, n int) error {
	s, err := recordFor(id, n)
	if err != nil {
		return err
	}
	if err = requireDead(s); err != nil {
		return err
	}
	if s.Receipt.Version == 1 {
		dev, ino, observeErr := namespaceIdentity(n)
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
	if s.Proxy.PID > 0 {
		if err = firecracker.KillIdentity(s.Proxy); err != nil {
			return err
		}
	}
	// Deleting the namespace also destroys its veth peer asynchronously. Either
	// artifact may disappear between the existence probe and its delete command.
	if err = removeNetworkArtifact(func() (bool, error) {
		_, err := os.Stat("/var/run/netns/" + namespace(n))
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}, func() error { return run("ip", "netns", "del", namespace(n)) }); err != nil {
		return err
	}
	if err = removeNetworkArtifact(func() (bool, error) {
		return interfaceExists(veth(n))
	}, func() error {
		return withHostIFLock(unix.LOCK_EX, func() error {
			return run("ip", "link", "del", veth(n))
		})
	}); err != nil {
		return err
	}
	// destroy (nft >= 1.0.8) removes the element/chains and accepts absence,
	// so retried teardown needs no existence probe.
	if err = hostNFT(hostDownNFTScript(n, veth(n))); err != nil {
		return err
	}
	return unix.Unlinkat(int(current.slots.Fd()), stateName(n), 0)
}

type portMapping struct{ host, guest int }

func namespaceNATScript(plan egress.RulesetPlan, host, peer string, maps []portMapping, locals, brokerPorts []uint16, policy egress.Captured) (string, error) {
	script := plan.NamespaceNFT + "add table inet cellglen_vmm\nflush table inet cellglen_vmm\ntable inet cellglen_vmm {\n chain prerouting { type nat hook prerouting priority dstnat; policy accept;\n"
	for _, m := range maps {
		script += fmt.Sprintf("iifname \"uplink\" ip daddr %s tcp dport %d dnat ip to 172.30.0.2:%d;\n", peer, m.guest, m.guest)
	}
	// The guest reaches host-local storage at the constant gateway address baked
	// into the template's /etc/hosts (guestHostAlias), so starts write no alias.
	for _, p := range locals {
		script += fmt.Sprintf("iifname \"tap0\" ip daddr %s tcp dport %d dnat ip to %s:%d;\n", guestHostAlias, p, host, p)
	}
	if len(policy.Domains) > 0 || policy.HasBroker() {
		if slices.Contains(locals, 53) {
			return "", errors.New("host storage port conflicts with slot DNS proxy")
		}
		script += fmt.Sprintf("iifname \"tap0\" ip daddr %s tcp dport 53 dnat ip to %s:%d;\n", guestHostAlias, host, firecracker.DomainDNSListenerPort)
		script += fmt.Sprintf("iifname \"tap0\" ip daddr %s udp dport 53 dnat ip to %s:%d;\n", guestHostAlias, host, firecracker.DomainDNSListenerPort)
	}
	ports, err := effectiveBrokerPorts(policy, brokerPorts)
	if err != nil {
		return "", err
	}
	for _, p := range ports {
		if slices.Contains(locals, p) {
			return "", errors.New("host storage port conflicts with slot credential broker")
		}
		script += fmt.Sprintf("iifname \"tap0\" ip daddr %s tcp dport %d dnat ip to %s:%d;\n", guestHostAlias, p, host, firecracker.CredentialBrokerPort)
	}
	script += "}\n chain postrouting { type nat hook postrouting priority srcnat; policy accept; meta nfproto ipv4 oifname \"uplink\" masquerade; }\n}\n"
	return script, nil
}

func up(id string, n int, ports []string, input firecracker.NetworkPlan) (err error) {
	host, peer, err := addresses(n)
	if err != nil {
		return err
	}
	if !identifier.MatchString(id) {
		return errors.New("invalid id")
	}
	if s, e := load(n); e == nil {
		return fmt.Errorf("index already owned by %s", s.ID)
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if _, e := os.Stat("/var/run/netns/" + namespace(n)); e == nil {
		return errors.New("namespace already exists outside helper custody")
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if present, e := interfaceExists(veth(n)); e != nil {
		return e
	} else if present {
		return errors.New("veth already exists outside helper custody")
	}
	var maps []portMapping
	var published []uint16
	locals := input.HostStoragePorts
	brokerPorts, err := effectiveBrokerPorts(input.Policy, input.CredentialBrokerPorts)
	if err != nil {
		return err
	}
	if len(ports) > 256 {
		return errors.New("too many published ports")
	}
	for _, p := range ports {
		a, b, ok := strings.Cut(p, ":")
		hp, e := strconv.Atoi(a)
		gp, f := strconv.Atoi(b)
		if !ok || e != nil || f != nil || hp < 1 || hp > 65535 || gp < 1 || gp > 65535 {
			return fmt.Errorf("invalid host-port %q", p)
		}
		maps = append(maps, portMapping{hp, gp})
		published = append(published, uint16(gp))
	}
	inventory, err := hostAddresses()
	if err != nil {
		return err
	}
	plan, err := compileNetwork(current.config, n, input, inventory, published)
	if err != nil {
		return err
	}
	bootID := current.bootID
	s := state{ID: id, Index: n, Policy: &input.Policy, Restore: input.Restore, HostStoragePorts: locals, CredentialBrokerPorts: brokerPorts, PublishedTCP: published,
		Receipt: firecracker.NetworkReceipt{Version: 1, Birth: rand.Text(), BootID: bootID, PolicyDigest: input.Policy.Digest, CompilerVersion: plan.CompilerVersion, PlanDigest: plan.Digest, Generation: 1}}
	if err = reserveSlot(s); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			if e := down(id, n); e != nil {
				err = errors.Join(err, e)
			}
		}
	}()
	ns := namespace(n)
	// Namespace creation and host-side links share one ip process; serialize
	// host-side veth mutations with LOCK_EX against concurrent hostAddresses() dumps.
	if err = withHostIFLock(unix.LOCK_EX, func() error {
		return ipBatch(fmt.Sprintf("netns add %s\nlink add %s type veth peer name uplink netns %s\naddr add %s/31 dev %s\nlink set %s up\n", ns, veth(n), ns, host, veth(n), veth(n)))
	}); err != nil {
		return err
	}
	s.Receipt.NamespaceDevice, s.Receipt.NamespaceInode, err = namespaceIdentity(n)
	if err != nil {
		return err
	}
	if err = save(s); err != nil {
		return err
	}
	if input.Policy.IPv6 {
		_, _, host6, peer6 := slotIPv6(current.config, n)
		guest6, _, _, _ := slotIPv6(current.config, n)
		if err = withHostIFLock(unix.LOCK_EX, func() error {
			return ipBatch(fmt.Sprintf("-6 addr add %s/127 dev %s\n-6 route add %s via %s dev %s\n", host6, veth(n), netip.PrefixFrom(guest6, 64).Masked(), peer6, veth(n)))
		}); err != nil {
			return err
		}
	}
	config := current.config
	vmUID, err := config.VMMUID(n)
	if err != nil {
		return err
	}
	script, err := namespaceNATScript(plan, host, peer, maps, locals, brokerPorts, input.Policy)
	if err != nil {
		return err
	}
	if err = inNetworkNamespace(ns, func() error {
		// Keep IPv6 packet decoding available to the mandatory inet deny/log
		// stage even when this capture has no routed IPv6. No RA/default route
		// or forwarding permission is inferred from kernel stack availability.
		for _, scope := range []string{"all", "default"} {
			if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+scope+"/disable_ipv6", []byte("0\n"), 0); err != nil {
				return err
			}
			if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+scope+"/accept_ra", []byte("0\n"), 0); err != nil {
				return err
			}
			if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+scope+"/accept_redirects", []byte("0\n"), 0); err != nil {
				return err
			}
		}
		if err := ipBatch(fmt.Sprintf("link set lo up\naddr add %s/31 dev uplink\nlink set uplink up\nroute add default via %s\ntuntap add dev tap0 mode tap user %d\naddr add 172.30.0.1/30 dev tap0\nlink set tap0 up\n", peer, host, vmUID)); err != nil {
			return err
		}
		if input.Policy.IPv6 {
			_, gateway6, host6, peer6 := slotIPv6(current.config, n)
			if err := ipBatch(fmt.Sprintf("-6 addr add %s/127 dev uplink\n-6 route add default via %s dev uplink\n-6 addr add %s/64 dev tap0\n", peer6, host6, gateway6)); err != nil {
				return err
			}
		}
		forwarding6 := "0\n"
		if input.Policy.IPv6 {
			forwarding6 = "1\n"
		}
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte(forwarding6), 0); err != nil {
			return err
		}
		if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0); err != nil {
			return err
		}
		return nft(script)
	}); err != nil {
		return err
	}
	// Serialize host-namespace table commits across concurrent slots.
	// Masquerade uses a single shared O(1) ifname set + postrouting chain so
	// host hook count stays constant at high sandbox density, and vm_<n>
	// prerouting chains are created only when host-local storage ports exist.
	if len(locals) > 0 {
		if err = os.WriteFile("/proc/sys/net/ipv4/conf/"+veth(n)+"/route_localnet", []byte("1\n"), 0); err != nil {
			return err
		}
	}
	if err = hostNFT(hostUpNFTScript(n, veth(n), host, locals)); err != nil {
		return err
	}
	s.Receipt.NamespaceDevice, s.Receipt.NamespaceInode, err = namespaceIdentity(n)
	if err != nil {
		return err
	}
	s.Receipt.EnforcementDigest, err = enforcementDigest(s)
	if err != nil {
		return err
	}
	if err = save(s); err != nil {
		return err
	}
	if len(maps) > 0 {
		var files []*os.File
		defer func() {
			for _, f := range files {
				f.Close()
			}
		}()
		proxyArgs := []string{"proxy"}
		for _, m := range maps {
			l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: m.host})
			if e != nil {
				return e
			}
			f, e := l.File()
			l.Close()
			if e != nil {
				return e
			}
			files = append(files, f)
		}
		exe, _ := os.Executable()
		c := exec.Command(exe, proxyArgs...)
		request := proxySpec{Peer: peer, UID: current.config.NodeUID, GID: current.gid, Ports: make([]string, len(maps))}
		for i, m := range maps {
			request.Ports[i] = strconv.Itoa(m.guest)
		}
		parent, child, e := requestSocket()
		if e != nil {
			return e
		}
		defer parent.Close()
		defer child.Close()
		c.ExtraFiles = append([]*os.File{child}, files...)
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err = c.Start(); err != nil {
			return err
		}
		s.Proxy, _, err = firecracker.ProcessIdentity(c.Process.Pid)
		if err != nil {
			_ = c.Process.Kill()
			_ = c.Wait()
			return err
		}
		if err = save(s); err != nil {
			_ = c.Process.Kill()
			_ = c.Wait()
			return err
		}
		if err = json.NewEncoder(parent).Encode(request); err != nil {
			_ = firecracker.KillIdentity(s.Proxy)
			return err
		}
		_ = c.Process.Release()
	}
	guest := firecracker.GuestNetwork{Slot: n, PolicyDigest: input.Policy.Digest}
	if input.Policy.IPv6 {
		address, gateway, _, _ := slotIPv6(current.config, n)
		guest.IPv6 = &firecracker.GuestIPv6{Address: netip.PrefixFrom(address, 64), Gateway: gateway}
	}
	return json.NewEncoder(os.Stdout).Encode(firecracker.NetworkResult{Namespace: ns, Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02", Guest: guest, Receipt: s.Receipt})
}

// updateNet atomically replaces an existing live slot's egress ruleset and NAT
// inside its network namespace, incrementing Receipt.Generation so revoked
// outbound connections are severed immediately while preserving published ports
// and storage aliases under the root ceiling.
func updateNet(id string, n int, input firecracker.NetworkPlan) error {
	host, peer, err := addresses(n)
	if err != nil {
		return err
	}
	if !identifier.MatchString(id) {
		return errors.New("invalid id")
	}
	s, err := load(n)
	if err != nil {
		return err
	}
	if s.ID != id || s.Policy == nil {
		return errors.New("slot ownership mismatch")
	}
	if err := receiptBootMatches(s, current.bootID); err != nil {
		return err
	}
	if s.Receipt.Generation == 0 || s.Receipt.Generation >= 65535 {
		return errors.New("network policy generation limit reached")
	}
	if input.Policy.IPv6 != s.Policy.IPv6 {
		return errors.New("cannot toggle IPv6 routing on a live sandbox")
	}
	dev, ino, err := namespaceIdentity(n)
	if err != nil || dev != s.Receipt.NamespaceDevice || ino != s.Receipt.NamespaceInode {
		return errors.New("network namespace identity mismatch")
	}
	// Preserve root-owned storage ports and published ports across runtime updates.
	input.HostStoragePorts = slices.Clone(s.HostStoragePorts)
	input.Restore = false
	brokerPorts, err := effectiveBrokerPorts(input.Policy, input.CredentialBrokerPorts)
	if err != nil {
		return err
	}
	inventory, err := hostAddresses()
	if err != nil {
		return err
	}
	nextGen := s.Receipt.Generation + 1
	plan, err := compileNetworkForGen(current.config, n, input, inventory, s.PublishedTCP, nextGen)
	if err != nil {
		return err
	}
	maps := make([]portMapping, len(s.PublishedTCP))
	for i, gp := range s.PublishedTCP {
		maps[i] = portMapping{guest: int(gp)}
	}
	script, err := namespaceNATScript(plan, host, peer, maps, s.HostStoragePorts, brokerPorts, input.Policy)
	if err != nil {
		return err
	}
	ns := namespace(n)
	if err := inNetworkNamespace(ns, func() error {
		return nft(script)
	}); err != nil {
		return err
	}
	s.Policy = &input.Policy
	s.CredentialBrokerPorts = brokerPorts
	// Flushed cellglen_egress cleared every kernel domain set; discard prior
	// leases so net-dns starts from a clean generation without stale entries.
	s.DomainLeases = nil
	s.Receipt.Generation = nextGen
	s.Receipt.PolicyDigest = input.Policy.Digest
	s.Receipt.PlanDigest = plan.Digest
	s.Receipt.EnforcementDigest, err = enforcementDigest(s)
	if err != nil {
		return err
	}
	if err := save(s); err != nil {
		return err
	}
	guest := firecracker.GuestNetwork{Slot: n, PolicyDigest: input.Policy.Digest}
	if input.Policy.IPv6 {
		address, gateway, _, _ := slotIPv6(current.config, n)
		guest.IPv6 = &firecracker.GuestIPv6{Address: netip.PrefixFrom(address, 64), Gateway: gateway}
	}
	return json.NewEncoder(os.Stdout).Encode(firecracker.NetworkResult{Namespace: ns, Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02", Guest: guest, Receipt: s.Receipt})
}

type proxySpec struct {
	Peer     string
	Ports    []string
	UID, GID int
}

func isReservedSlotListenerPort(port int) bool {
	return port == int(firecracker.DomainDNSListenerPort) || port == int(firecracker.CredentialBrokerPort)
}

// dialProxyPeer dials a slot peer TCP endpoint while avoiding ephemeral source
// ports that collide with the slot's fixed host DNS/broker listener ports when
// net.ipv4.ip_local_port_range overlaps 15353 or 18080.
func dialProxyPeer(peer, port string) (net.Conn, error) {
	return dialProxyPeerWith(net.DialTimeout, peer, port)
}

func dialProxyPeerWith(dial func(network, address string, timeout time.Duration) (net.Conn, error), peer, port string) (net.Conn, error) {
	addr := net.JoinHostPort(peer, port)
	var rejected []net.Conn
	defer func() {
		for _, c := range rejected {
			if tc, ok := c.(*net.TCPConn); ok {
				// Send immediate RST so the colliding local port does not linger in TIME_WAIT.
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		}
	}()
	for range 4 {
		c, err := dial("tcp", addr, 5*time.Second)
		if err != nil {
			return nil, err
		}
		la, ok := c.LocalAddr().(*net.TCPAddr)
		if !ok || !isReservedSlotListenerPort(la.Port) {
			return c, nil
		}
		// Keep colliding sockets open until retry completes so the kernel cannot
		// hand back the same local port on the next attempt.
		rejected = append(rejected, c)
	}
	return nil, errors.New("unable to allocate non-colliding local proxy port")
}

func proxy(peer string, ports []string) error {
	for i, p := range ports {
		f := os.NewFile(uintptr(4+i), "listener")
		l, err := net.FileListener(f)
		f.Close()
		if err != nil {
			return err
		}
		go func(l net.Listener, p string) {
			for {
				a, e := l.Accept()
				if e != nil {
					return
				}
				go func() {
					defer a.Close()
					b, e := dialProxyPeer(peer, p)
					if e != nil {
						return
					}
					defer b.Close()
					done := make(chan struct{}, 1)
					go func() {
						io.Copy(b, a)
						if t, ok := b.(*net.TCPConn); ok {
							t.CloseWrite()
						}
						done <- struct{}{}
					}()
					io.Copy(a, b)
					if t, ok := a.(*net.TCPConn); ok {
						t.CloseWrite()
					}
					<-done
				}()
			}
		}(l, p)
	}
	select {}
}
