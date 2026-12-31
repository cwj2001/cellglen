package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

type netnsID struct{ dev, ino uint64 }

type orphanNetSweep struct {
	namespaces func() ([]string, error)
	hostNames  func() ([]string, error)
	inspect    func(int) (orphanNetTopology, error)
	scanTasks  func(string) (map[netnsID]struct{}, error)
	hasTasks   func(uint64, uint64) (bool, error)
}

type orphanNetTopology struct {
	dev, ino uint64
	nsid     int32 // target namespace ID as seen from the host
	host     sweepLink
	links    []sweepLink
}

type sweepLink struct {
	name, kind    string
	index, peer   int32
	peerNSID      int32
	master, flags uint32
	hardware      uint16
	tapOwner      uint32
	persistentTAP bool
}

// An NSID proves the peer is in this namespace, not in a foreign namespace
// with the same ifindex. Names or a bare loopback never prove ownership.
func (p orphanNetTopology) isHelperBlank(n, uid int) bool {
	if p.ino == 0 || p.nsid < 0 || p.host.name != veth(n) || p.host.kind != "veth" || p.host.master != 0 ||
		p.host.peerNSID != p.nsid || p.host.index <= 0 || p.host.peer <= 0 {
		return false
	}
	var loopback, uplink bool
	for _, l := range p.links {
		if l.master != 0 {
			return false
		}
		switch l.name {
		case "lo":
			loopback = l.hardware == unix.ARPHRD_LOOPBACK
		case "uplink":
			uplink = l.kind == "veth" && l.index == p.host.peer && l.peer == p.host.index
		case "tap0":
			if l.kind != "tun" || !l.persistentTAP || l.tapOwner != uint32(uid) || l.flags&unix.IFF_LOWER_UP != 0 {
				return false
			}
		default:
			return false
		}
	}
	// Allow a crash after creation of the pair but before the TAP was added.
	return loopback && uplink
}

func (h *authority) sweepOrphanedSlotNets() {
	ops := orphanNetSweep{namespaces: listSweepNamespaces, hostNames: listSweepHostNames, inspect: inspectOrphanNetTopology}
	if h.netOps != nil && h.netOps.orphanSweep != nil {
		ops = *h.netOps.orphanSweep
	}
	if ops.scanTasks == nil {
		ops.scanTasks = occupiedNetNamespaces
	}
	seen, err := h.occupiedSlots()
	if err != nil {
		log.Printf("vmm-helper: skip orphan network sweep: %v", err)
		return
	}
	namespaces, err := ops.namespaces()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("vmm-helper: skip orphan network sweep: %v", err)
		return
	}
	hostNames, err := ops.hostNames()
	if err != nil {
		log.Printf("vmm-helper: skip orphan network sweep: %v", err)
		return
	}
	var candidates []int
	add := func(names []string, prefix string, canonical func(int) string) {
		for _, name := range names {
			if suffix, ok := strings.CutPrefix(name, prefix); ok {
				if n, err := strconv.Atoi(suffix); err == nil && n >= 1 && n <= h.config.Slots && !seen[n] && canonical(n) == name {
					seen[n] = true
					candidates = append(candidates, n)
				}
			}
		}
	}
	add(namespaces, "cgvm-", namespace)
	add(hostNames, "cgv", veth)

	// Bound both the number of held slot locks and the work between each
	// task snapshot and deletion. Never drop custody of a verified slot.
	slices.Sort(candidates)
	for start := 0; start < len(candidates); start += defaultWarmCloseWorkers {
		wave := candidates[start:min(start+defaultWarmCloseWorkers, len(candidates))]
		if err := h.sweepOrphanNetWave(wave, ops); err != nil {
			log.Printf("vmm-helper: skip orphan network sweep: %v", err)
			return
		}
	}
}

type sweepSlot struct {
	n      int
	unlock func()
	id     netnsID
}

func (s *sweepSlot) reject(err error) {
	s.unlock()
	s.unlock = nil
	log.Printf("vmm-helper: orphan network sweep slot %d: %v", s.n, err)
}

func (h *authority) sweepOrphanNetWave(wave []int, ops orphanNetSweep) error {
	held := make([]sweepSlot, 0, len(wave))
	for _, n := range wave {
		unlock, ok, err := h.tryLockSlot(n)
		if err != nil {
			log.Printf("vmm-helper: orphan network sweep slot %d: %v", n, err)
			continue
		}
		if !ok {
			continue
		}
		if !h.slotStateAbsent(n) || h.teardown.IsInFlight(n) {
			unlock()
			continue
		}
		held = append(held, sweepSlot{n: n, unlock: unlock})
	}

	var workers sync.WaitGroup
	for i := range held {
		s := &held[i]
		workers.Go(func() {
			uid, err := h.config.VMMUID(s.n)
			if err != nil {
				s.reject(err)
				return
			}
			p, err := ops.inspect(s.n)
			switch {
			case err != nil:
				s.reject(fmt.Errorf("cannot prove helper ownership: %w", err))
			case !p.isHelperBlank(s.n, uid):
				s.reject(errors.New("unrecognized topology; leaving network intact"))
			default:
				s.id = netnsID{p.dev, p.ino}
			}
		})
	}
	workers.Wait()
	blank := slices.DeleteFunc(held, func(s sweepSlot) bool { return s.unlock == nil })
	if len(blank) == 0 {
		return nil
	}

	// Wait for all inspectors to leave their namespaces before scanning.
	var occupied map[netnsID]struct{}
	if ops.hasTasks == nil {
		var err error
		occupied, err = ops.scanTasks("/proc")
		if err != nil {
			for _, s := range blank {
				s.unlock()
			}
			return fmt.Errorf("cannot prove namespaces are unoccupied: %w", err)
		}
	}
	for i := range blank {
		s := &blank[i]
		_, active := occupied[s.id]
		var err error
		if ops.hasTasks != nil {
			active, err = ops.hasTasks(s.id.dev, s.id.ino)
		}
		if err != nil {
			s.reject(fmt.Errorf("cannot prove the namespace is unoccupied: %w", err))
		} else if active {
			s.reject(errors.New("network namespace has live tasks; leaving network intact"))
		}
	}

	for _, s := range blank {
		if s.unlock == nil {
			continue
		}
		workers.Go(func() {
			defer s.unlock()
			dev, ino, err := h.netnsIdentity(s.n)
			if err != nil || (netnsID{dev, ino}) != s.id {
				err = errors.Join(errors.New("namespace identity changed; leaving network intact"), err)
			} else {
				err = h.destroySlotNet(s.n)
			}
			if err != nil {
				log.Printf("vmm-helper: orphan network sweep slot %d: %v", s.n, err)
			}
		})
	}
	workers.Wait()
	return nil
}

func listSweepNamespaces() ([]string, error) {
	dir, err := absolute(netnsDir, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if err := rootFile(dir, true); err != nil {
		return nil, err
	}
	return dir.Readdirnames(-1)
}

func listSweepHostNames() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		names = append(names, iface.Name)
	}
	return names, nil
}

func inspectOrphanNetTopology(n int) (orphanNetTopology, error) {
	var p orphanNetTopology
	ns, err := absolute(filepath.Join(netnsDir, namespace(n)), unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return p, err
	}
	defer ns.Close()
	st, err := statFile(ns)
	if err != nil {
		return p, err
	}
	p.dev, p.ino = uint64(st.Dev), st.Ino
	c, err := openRouteConn()
	if err != nil {
		return p, err
	}
	defer c.Close()
	p.host, err = sweepHostLink(c, veth(n))
	if err != nil || p.host.kind != "veth" {
		return p, err
	}
	p.nsid, err = sweepNamespaceID(c, int(ns.Fd()))
	if err != nil || p.nsid < 0 || p.host.peerNSID != p.nsid {
		return p, err
	}
	err = inPinnedNetworkNamespace(ns, func() error {
		var err error
		p.links, err = listSweepNSLinks()
		return err
	})
	return p, err
}

func sweepHostLink(c *routeConn, name string) (sweepLink, error) {
	attrs := netlink.NewAttributeEncoder()
	attrs.String(unix.IFLA_IFNAME, name)
	data, err := routePayload(unix.IfInfomsg{}, attrs)
	if err != nil {
		return sweepLink{}, err
	}
	msgs, err := c.Execute(netlink.Message{Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request}, Data: data})
	if err != nil {
		return sweepLink{}, err
	}
	if len(msgs) != 1 || msgs[0].Header.Type != unix.RTM_NEWLINK {
		return sweepLink{}, errors.New("invalid host link response")
	}
	return decodeSweepLink(msgs[0].Data)
}

func sweepNamespaceID(c *routeConn, fd int) (int32, error) {
	attrs := netlink.NewAttributeEncoder()
	attrs.Uint32(unix.NETNSA_FD, uint32(fd))
	// rtgenmsg consists of one family byte followed by alignment padding.
	data, err := routePayload([4]byte{unix.AF_UNSPEC}, attrs)
	if err != nil {
		return -1, err
	}
	msgs, err := c.Execute(netlink.Message{Header: netlink.Header{Type: unix.RTM_GETNSID, Flags: netlink.Request}, Data: data})
	if err != nil {
		return -1, err
	}
	if len(msgs) != 1 || msgs[0].Header.Type != unix.RTM_NEWNSID || len(msgs[0].Data) < 4 {
		return -1, errors.New("invalid network namespace ID response")
	}
	ad, err := netlink.NewAttributeDecoder(msgs[0].Data[4:])
	if err != nil {
		return -1, err
	}
	id := int32(-1)
	for ad.Next() {
		if ad.Type() == unix.NETNSA_NSID {
			id = ad.Int32()
		}
	}
	return id, ad.Err()
}

func listSweepNSLinks() ([]sweepLink, error) {
	tab, err := netlinkDump(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(tab)
	if err != nil {
		return nil, err
	}
	var links []sweepLink
	for _, msg := range msgs {
		if msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, errors.New("namespace link dump interrupted")
		}
		switch msg.Header.Type {
		case unix.RTM_NEWLINK:
			link, err := decodeSweepLink(msg.Data)
			if err != nil {
				return nil, err
			}
			links = append(links, link)
		case unix.NLMSG_DONE:
			if len(msg.Data) >= 4 && binary.NativeEndian.Uint32(msg.Data) != 0 {
				return nil, errors.New("namespace link dump failed")
			}
			return links, nil
		default:
			return nil, errors.New("invalid namespace link dump")
		}
	}
	return nil, errors.New("incomplete namespace link dump")
}

func decodeSweepLink(data []byte) (sweepLink, error) {
	var hdr unix.IfInfomsg
	n, err := binary.Decode(data, binary.NativeEndian, &hdr)
	if err != nil {
		return sweepLink{}, err
	}
	l := sweepLink{index: hdr.Index, hardware: hdr.Type, flags: hdr.Flags, peerNSID: -1, tapOwner: ^uint32(0)}
	ad, err := netlink.NewAttributeDecoder(data[n:])
	if err != nil {
		return l, err
	}
	for ad.Next() {
		switch ad.Type() {
		case unix.IFLA_IFNAME:
			l.name = ad.String()
		case unix.IFLA_LINK:
			l.peer = ad.Int32()
		case unix.IFLA_LINK_NETNSID:
			l.peerNSID = ad.Int32()
		case unix.IFLA_MASTER:
			l.master = ad.Uint32()
		case unix.IFLA_LINKINFO:
			ad.Nested(func(info *netlink.AttributeDecoder) error {
				for info.Next() {
					switch info.Type() {
					case unix.IFLA_INFO_KIND:
						l.kind = info.String()
					case unix.IFLA_INFO_DATA:
						if l.kind != "tun" {
							continue
						}
						info.Nested(func(tun *netlink.AttributeDecoder) error {
							var tap, persistent bool
							for tun.Next() {
								switch tun.Type() {
								case unix.IFLA_TUN_OWNER:
									l.tapOwner = tun.Uint32()
								case unix.IFLA_TUN_TYPE:
									tap = tun.Uint8() == unix.IFF_TAP
								case unix.IFLA_TUN_PERSIST:
									persistent = tun.Uint8() == 1
								}
							}
							l.persistentTAP = tap && persistent
							return tun.Err()
						})
					}
				}
				return info.Err()
			})
		}
	}
	return l, ad.Err()
}

// Network namespace membership is per thread; looking at /proc/PID/ns/net
// alone misses a live non-leader thread that joined the namespace.
func occupiedNetNamespaces(proc string) (map[netnsID]struct{}, error) {
	pids, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	occupied := make(map[netnsID]struct{})
	for _, pid := range pids {
		if _, err := strconv.Atoi(pid.Name()); err != nil || !pid.IsDir() {
			continue
		}
		pidDir := filepath.Join(proc, pid.Name())
		tasksDir := filepath.Join(pidDir, "task")
		tasks, err := os.ReadDir(tasksDir)
		if errors.Is(err, os.ErrNotExist) {
			// The task directory may be unavailable when the thread-group
			// leader exited but other threads still exist.
			if _, statErr := os.Stat(pidDir); errors.Is(statErr, os.ErrNotExist) {
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		for _, task := range tasks {
			var st unix.Stat_t
			err := unix.Stat(filepath.Join(tasksDir, task.Name(), "ns", "net"), &st)
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
				continue // Thread exited during the scan.
			}
			if err != nil {
				return nil, err
			}
			occupied[netnsID{uint64(st.Dev), st.Ino}] = struct{}{}
		}
	}
	return occupied, nil
}
