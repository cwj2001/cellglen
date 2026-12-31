package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func checkWarmDrainEvents(t *testing.T, f *fakeSlotNetwork, slots []int, after ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	end := 2 * len(slots)
	if len(f.events) != end+len(after) || !slices.Equal(f.events[end:], after) {
		t.Fatalf("network events = %q, want drain of %v followed by %q", f.events, slots, after)
	}
	for _, n := range slots {
		detach := slices.Index(f.events[:end], fmt.Sprintf("delns:%d", n))
		link := slices.Index(f.events[:end], fmt.Sprintf("dellink:%d", n))
		if detach < 0 || link <= detach {
			t.Fatalf("slot %d network teardown out of order: %q", n, f.events)
		}
	}
	f.events = nil
}

func TestWarmPoolCloseBoundsAndJoinsWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, f := slotNetworkFixture(t)
		const count = defaultWarmCloseWorkers + 2
		h.config.Slots = 2 * count
		p := testWarmPool(h, count)
		p.refillOnce()
		if p.Len() != count {
			t.Fatalf("prepared %d slots, want %d", p.Len(), count)
		}
		f.events = nil
		entered := make(chan struct{}, count)
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		deleteNetns := h.netOps.deleteNetns
		h.netOps.deleteNetns = func(n int) error {
			entered <- struct{}{}
			<-release
			return deleteNetns(n)
		}
		done := make(chan struct{})
		go func() { p.Close(); close(done) }()
		synctest.Wait()
		if len(entered) != defaultWarmCloseWorkers || p.IsDrained() {
			t.Fatalf("workers entered=%d, pool drained=%t", len(entered), p.IsDrained())
		}
		unblock()
		<-done
		var slots []int
		for n := 1; n <= count; n++ {
			slots = append(slots, n)
		}
		checkWarmDrainEvents(t, f, slots)
		if !p.IsDrained() || len(f.ns) != 0 || len(f.links) != 0 {
			t.Fatalf("close returned with custody or artifacts: drained=%t ns=%v links=%v", p.IsDrained(), f.ns, f.links)
		}
	})
}

func TestColdNetUpRollback(t *testing.T) {
	for _, step := range []string{"create", "partial create", "identity", "zero inode", "reserve", "configure"} {
		t.Run(step, func(t *testing.T) {
			h, f := slotNetworkFixture(t)
			plan := slotPlan(t, h)
			failed := errors.New(step + " failed")
			create, identity, configure := h.netOps.createHostVeth, h.netOps.netnsIdentity, h.netOps.configureSlotNS
			h.netOps.createHostVeth = func(n int, host string) (slotNetCreation, error) {
				if !h.slotStateAbsent(n) {
					t.Fatal("net-up persisted ownership before creating the namespace")
				}
				switch step {
				case "create":
					return slotNetCreation{}, failed
				case "partial create":
					created, err := create(n, host)
					return created, errors.Join(err, failed)
				default:
					return create(n, host)
				}
			}
			h.netOps.netnsIdentity = func(n int) (uint64, uint64, error) {
				switch step {
				case "identity":
					return 0, 0, failed
				case "zero inode":
					return 7, 0, nil
				default:
					return identity(n)
				}
			}
			if step == "reserve" {
				uffdMust(t, h.save(state{ID: "tenant", Index: 2}))
			}
			h.netOps.configureSlotNS = func(n int, _ bool, _, _ string, _ int, _ bool, _ egress.RulesetPlan, _ namespaceNATIR) error {
				if step != "configure" {
					t.Fatal("configuration ran after failing pre-reservation setup")
				}
				s, err := h.loadSlot(n, nil)
				uffdMust(t, err)
				if s.Receipt.NamespaceDevice != 7 || s.Receipt.NamespaceInode != 1 {
					t.Fatalf("configured without an identity-bearing reservation: %+v", s.Receipt)
				}
				return failed
			}
			err := upSlot(h, "tenant", plan, io.Discard)
			switch step {
			case "zero inode":
				if err == nil || !strings.Contains(err.Error(), "namespace identity unavailable") {
					t.Fatalf("zero inode result: %v", err)
				}
			case "reserve":
				if err == nil || !strings.Contains(err.Error(), "id already owns a slot") {
					t.Fatalf("duplicate reservation result: %v", err)
				}
				s, err := h.loadSlot(2, nil)
				uffdMust(t, err)
				if s.ID != "tenant" {
					t.Fatalf("rollback modified unrelated reservation: %+v", s)
				}
			default:
				if !errors.Is(err, failed) {
					t.Fatalf("net-up error = %v, want %v", err, failed)
				}
			}
			if !h.slotStateAbsent(1) || len(f.ns) != 0 || len(f.links) != 0 {
				t.Fatalf("failed up left a reservation or artifacts: ns=%v links=%v", f.ns, f.links)
			}
			if step == "create" {
				f.checkEvents(t)
			} else if step != "configure" {
				f.checkEvents(t, "create:1", "delns:1", "dellink:1")
			}
			h.netOps.createHostVeth, h.netOps.netnsIdentity, h.netOps.configureSlotNS = create, identity, configure
			uffdMust(t, upSlot(h, "retry", plan, io.Discard))
		})
	}
}

func TestColdNetUpDoesNotCleanUpExclusiveCreateCollision(t *testing.T) {
	t.Setenv(netBackendEnv, "netlink")
	for _, tc := range []struct {
		name    string
		created slotNetCreation
		wantNS  uint64
	}{
		{name: "namespace", wantNS: 99},
		{name: "veth", created: slotNetCreation{netns: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, f := slotNetworkFixture(t)
			h.netOps.createHostVeth = func(n int, _ string) (slotNetCreation, error) {
				f.ns[n], f.links[n] = 99, true
				return tc.created, unix.EEXIST
			}
			err := upSlot(h, "tenant", slotPlan(t, h), io.Discard)
			if !errors.Is(err, unix.EEXIST) || !h.slotStateAbsent(1) || f.ns[1] != tc.wantNS || !f.links[1] {
				t.Fatalf("collision rollback: err=%v ns=%v links=%v", err, f.ns, f.links)
			}
		})
	}
}

func TestSlotNetworkCLICreationRollback(t *testing.T) {
	// Keep all artifacts in a temp dir. Accept both standalone commands and
	// batch input so the regression exercises ip's process error either way.
	const fakeIP = `#!/bin/sh
set -eu
fail() {
	printf '%s' "$1" > "$FAKE_IP_DIR/failure"
	printf '%s\n' "$2" >&2
	exit 2
}
command_ip() {
	case "$1 $2" in
		"netns add")
			if [ "$FAKE_IP_FAIL" = netns ]; then
				printf foreign > "$FAKE_IP_DIR/netns"
				printf foreign > "$FAKE_IP_DIR/link"
				fail netns 'Cannot create namespace: File exists'
			fi
			printf owned > "$FAKE_IP_DIR/netns"
			;;
		"link add")
			if [ "$FAKE_IP_FAIL" = link ]; then
				printf foreign > "$FAKE_IP_DIR/link"
				fail link 'RTNETLINK answers: File exists'
			fi
			printf owned > "$FAKE_IP_DIR/link"
			;;
		"addr add") fail addr 'RTNETLINK answers: Invalid argument' ;;
		"netns del") : > "$FAKE_IP_DIR/netns" ;;
		"link del") : > "$FAKE_IP_DIR/link" ;;
		*) exit 64 ;;
	esac
}
if [ "$*" = '-batch -' ]; then
	while read -r verb op rest; do
		command_ip "$verb" "$op"
	done
else
	command_ip "$@"
fi
`
	for _, tc := range []struct {
		step, wantNS, wantLink string
	}{
		{step: "netns", wantNS: "foreign", wantLink: "foreign"},
		{step: "link", wantLink: "foreign"},
		{step: "addr"},
	} {
		for _, mode := range []string{"cold", "warm"} {
			t.Run(mode+"/"+tc.step, func(t *testing.T) {
				dir := t.TempDir()
				uffdMust(t, os.WriteFile(filepath.Join(dir, "ip"), []byte(fakeIP), 0700))
				t.Setenv("PATH", dir)
				t.Setenv(netBackendEnv, "cli")
				t.Setenv(nftBackendEnv, "netlink")
				t.Setenv("FAKE_IP_DIR", dir)
				t.Setenv("FAKE_IP_FAIL", tc.step)

				readArtifact := func(name string) (string, error) {
					data, err := os.ReadFile(filepath.Join(dir, name))
					if errors.Is(err, os.ErrNotExist) {
						return "", nil
					}
					return string(data), err
				}
				probe := func(name string) func(int) (bool, error) {
					return func(int) (bool, error) {
						content, err := readArtifact(name)
						return content != "", err
					}
				}
				h, _ := slotNetworkFixture(t)
				h.netOps.createHostVeth = nil
				h.netOps.netnsExists, h.netOps.vethExists = probe("netns"), probe("link")
				h.netOps.deleteNetns, h.netOps.deleteVeth = nil, nil
				if mode == "warm" {
					p := testWarmPool(h, 1)
					if warmed, stop := p.warmOne(1); warmed || !stop {
						t.Fatalf("failed creation published warm slot or continued refill: warmed=%t stop=%t", warmed, stop)
					}
				} else {
					err := upSlot(h, "tenant", slotPlan(t, h), io.Discard)
					var exit *exec.ExitError
					if !errors.As(err, &exit) || exit.ExitCode() != 2 {
						t.Fatalf("expected ip exit status 2, got %v", err)
					}
				}
				for name, want := range map[string]string{"failure": tc.step, "netns": tc.wantNS, "link": tc.wantLink} {
					if got, err := readArtifact(name); err != nil || got != want {
						t.Fatalf("%s = %q, want %q (err=%v)", name, got, want, err)
					}
				}
				if !h.slotStateAbsent(1) {
					t.Fatal("failed creation left a slot reservation")
				}
			})
		}
	}
}

func sweepTestTopology(cfg firecracker.JailConfig, n int, ino uint64) (orphanNetTopology, error) {
	uid, err := cfg.VMMUID(n)
	if err != nil {
		return orphanNetTopology{}, err
	}
	return orphanNetTopology{dev: 7, ino: ino, nsid: 0,
		host: sweepLink{name: veth(n), kind: "veth", index: 13, peer: 2, peerNSID: 0},
		links: []sweepLink{
			{name: "lo", hardware: unix.ARPHRD_LOOPBACK},
			{name: "uplink", kind: "veth", index: 2, peer: 13},
			{name: "tap0", kind: "tun", tapOwner: uint32(uid), persistentTAP: true},
		},
	}, nil
}

func checkSweepLock(t *testing.T, h *authority, n int, held bool) {
	t.Helper()
	unlock, ok, err := h.tryLockSlot(n)
	if ok {
		unlock()
	}
	if err != nil || ok == held {
		t.Errorf("slot %d: acquired=%t err=%v, want held=%t", n, ok, err, held)
	}
}

func TestStartupNetworkSweepRequiresCustodyAndOwnTopology(t *testing.T) {
	h, f := slotNetworkFixture(t)
	h.config.Slots = 19
	for n := 1; n <= h.config.Slots+1; n++ {
		f.ns[n], f.links[n] = uint64(n), true
	}
	uffdMust(t, h.save(state{ID: "live", Index: 3}))
	other, err := f.open(h.slots.Name())
	uffdMust(t, err)
	defer other.close()
	unlock, err := other.lockSlot(4)
	uffdMust(t, err)
	defer unlock()
	h.teardown = newAsyncTeardown(1, 1)
	defer h.teardown.Close(0)
	unblock := make(chan struct{})
	defer close(unblock)
	uffdMust(t, h.teardown.Enqueue(5, func() error { <-unblock; return nil }, nil, nil))

	var seenMu sync.Mutex
	seen := make(map[int]bool)
	h.netOps.orphanSweep = &orphanNetSweep{
		namespaces: func() ([]string, error) {
			var names []string
			for n := 1; n <= 12; n++ {
				names = append(names, namespace(n))
			}
			return append(names, "cgvm-014", namespace(15), namespace(16), namespace(17), namespace(18), namespace(19), namespace(20), "cgvm-0", "cgvm--1"), nil
		},
		hostNames: func() ([]string, error) {
			// A racing slot acquired after the directory inventory must be
			// found by the second, slot-locked custody check.
			return []string{veth(1), veth(13), "cgv014", "cgveth-14", "cgv+14", veth(20)}, h.save(state{ID: "raced", Index: 15})
		},
		inspect: func(n int) (orphanNetTopology, error) {
			seenMu.Lock()
			seen[n] = true
			seenMu.Unlock()
			p, err := sweepTestTopology(h.config, n, uint64(n))
			if err != nil {
				return p, err
			}
			switch n {
			case 2:
				p.links = p.links[:2] // helper died before creating the TAP
			case 6:
				p.host.kind = "bridge"
			case 7:
				p.host.peerNSID = 42 // the same peer index in a foreign namespace
			case 8:
				p.links = append(p.links, sweepLink{name: "eth0"})
			case 11:
				p.ino = 99 // the named pin changed before cleanup
			case 12:
				p.links = p.links[:1] // a bare loopback is not positive evidence
			case 13:
				return orphanNetTopology{}, os.ErrNotExist // host-only veth
			case 16:
				p.links[2].tapOwner++
			case 17:
				p.links[2].flags = unix.IFF_LOWER_UP
			case 18:
				p.links[1].peer++
			case 19:
				p.host.master = 10
			}
			return p, nil
		},
		hasTasks: func(_, ino uint64) (bool, error) {
			if ino == 10 {
				return false, os.ErrPermission
			}
			return ino == 9, nil
		},
	}
	h.sweepOrphanedSlotNets()
	checkWarmDrainEvents(t, f, []int{1, 2})
	for _, n := range []int{3, 4, 5, 14, 15, 20} {
		if seen[n] {
			t.Errorf("noncandidate or owned slot %d was inspected", n)
		}
	}
	for n := 3; n <= 20; n++ {
		if f.ns[n] != uint64(n) || !f.links[n] {
			t.Errorf("slot %d lost a foreign, unproven, or owned asset", n)
		}
	}
}

func TestStartupNetworkSweepHoldsLocksInBoundedWaves(t *testing.T) {
	const width = defaultWarmCloseWorkers
	for _, count := range []int{width + 3, 64, 256} {
		synctest.Test(t, func(t *testing.T) {
			h, f := slotNetworkFixture(t)
			other, err := f.open(h.slots.Name())
			uffdMust(t, err)
			defer other.close()
			h.config.Slots, other.config.Slots = count, count
			var names []string
			var drained []int
			for n := 1; n <= count; n++ {
				names = append(names, namespace(count+1-n)) // Reverse the discovery order.
				f.ns[n], f.links[n] = uint64(n), true
				if n <= count-2 {
					drained = append(drained, n)
				}
			}

			inspecting, deleting := make(chan int, count), make(chan int, count)
			allowInspect, allowDelete := make(chan struct{}), make(chan struct{})
			scans := 0
			h.netOps.orphanSweep = &orphanNetSweep{
				namespaces: func() ([]string, error) { return names, nil },
				hostNames:  func() ([]string, error) { return nil, nil },
				inspect: func(n int) (orphanNetTopology, error) {
					checkSweepLock(t, other, n, true)
					inspecting <- n
					<-allowInspect
					return sweepTestTopology(h.config, n, uint64(n))
				},
				scanTasks: func(string) (map[netnsID]struct{}, error) {
					start := scans*width + 1
					scans++
					end := min(scans*width, count)
					for n := start; n <= end; n++ {
						checkSweepLock(t, other, n, true)
					}
					if end < count {
						checkSweepLock(t, other, end+1, false)
						return nil, nil
					}
					// The final two namespaces are occupied and externally replaced.
					f.mu.Lock()
					f.ns[count]++
					f.mu.Unlock()
					return map[netnsID]struct{}{{7, uint64(count - 1)}: {}}, nil
				},
			}
			deleteNetns := h.netOps.deleteNetns
			h.netOps.deleteNetns = func(n int) error {
				checkSweepLock(t, other, n, true)
				deleting <- n
				<-allowDelete
				return deleteNetns(n)
			}

			done := false
			go func() { h.sweepOrphanedSlotNets(); done = true }()
			synctest.Wait()
			if len(inspecting) != width || scans != 0 {
				t.Errorf("%d slots: inspecting=%d scans=%d", count, len(inspecting), scans)
			}
			close(allowInspect)
			synctest.Wait()
			if len(inspecting) != width || scans != 1 || len(deleting) != width || done {
				t.Errorf("%d slots: inspected=%d scans=%d deleting=%d done=%t", count, len(inspecting), scans, len(deleting), done)
			}
			close(allowDelete)
			synctest.Wait()
			wantScans := (count + width - 1) / width
			if !done || scans != wantScans || f.ns[count-1] != uint64(count-1) || f.ns[count] != uint64(count+1) {
				t.Fatalf("%d slots: done=%t scans=%d (want %d) remaining=%v", count, done, scans, wantScans, f.ns)
			}
			checkWarmDrainEvents(t, f, drained)
			for n := 1; n <= count; n++ {
				checkSweepLock(t, other, n, false)
			}
		})
	}
}

func TestStartupNetworkSweepAbortsOnIncompleteTaskScan(t *testing.T) {
	h, f := slotNetworkFixture(t)
	proc := t.TempDir()
	uffdMust(t, os.Mkdir(filepath.Join(proc, "42"), 0700)) // live PID without an observable task directory
	// An unverified first wave needs no scan. Failure in the second wave
	// must release its locks and prevent even inspecting the third.
	h.config.Slots = 2*defaultWarmCloseWorkers + 1
	var names []string
	for n := 1; n <= h.config.Slots; n++ {
		names = append(names, namespace(n))
		f.ns[n], f.links[n] = uint64(n), true
	}
	scans := 0
	h.netOps.orphanSweep = &orphanNetSweep{
		namespaces: func() ([]string, error) { return names, nil },
		hostNames:  func() ([]string, error) { return nil, nil },
		inspect: func(n int) (orphanNetTopology, error) {
			if n <= defaultWarmCloseWorkers {
				return orphanNetTopology{}, os.ErrNotExist
			}
			if n == h.config.Slots {
				t.Error("continued sweeping after an incomplete scan")
			}
			return sweepTestTopology(h.config, n, uint64(n))
		},
		scanTasks: func(string) (map[netnsID]struct{}, error) {
			scans++
			checkSweepLock(t, h, defaultWarmCloseWorkers+1, true)
			return occupiedNetNamespaces(proc)
		},
	}
	h.sweepOrphanedSlotNets()
	if scans != 1 {
		t.Fatalf("task scans = %d, want 1", scans)
	}
	f.checkEvents(t)
	for n := 1; n <= h.config.Slots; n++ {
		checkSweepLock(t, h, n, false)
	}
}

func netNamespaceHasTasks(proc string, dev, ino uint64) (bool, error) {
	occupied, err := occupiedNetNamespaces(proc)
	_, active := occupied[netnsID{dev, ino}]
	return active, err
}

func TestNetNamespaceHasTasksFindsNonLeader(t *testing.T) {
	proc := t.TempDir()
	leader := filepath.Join(proc, "42", "task", "42", "ns")
	thread := filepath.Join(proc, "42", "task", "43", "ns")
	vanished := filepath.Join(proc, "42", "task", "44")
	for _, path := range []string{leader, thread, vanished} {
		uffdMust(t, os.MkdirAll(path, 0700))
	}
	uffdMust(t, os.WriteFile(filepath.Join(leader, "net"), nil, 0600))
	uffdMust(t, os.WriteFile(filepath.Join(thread, "net"), nil, 0600))
	var st, main unix.Stat_t
	uffdMust(t, unix.Stat(filepath.Join(leader, "net"), &main))
	uffdMust(t, unix.Stat(filepath.Join(thread, "net"), &st))
	occupied, err := occupiedNetNamespaces(proc)
	uffdMust(t, err)
	_, hasLeader := occupied[netnsID{uint64(main.Dev), main.Ino}]
	_, hasThread := occupied[netnsID{uint64(st.Dev), st.Ino}]
	if !hasLeader || !hasThread || len(occupied) != 2 {
		t.Fatalf("expected only the two live thread namespaces, got %v", occupied)
	}
	active, err := netNamespaceHasTasks(proc, uint64(st.Dev), st.Ino)
	if err != nil || !active {
		t.Fatalf("missed the thread's namespace: active=%t err=%v", active, err)
	}
	uffdMust(t, os.Remove(filepath.Join(thread, "net")))
	active, err = netNamespaceHasTasks(proc, uint64(st.Dev), st.Ino)
	if err != nil || active {
		t.Fatalf("departed task was not ignored: active=%t err=%v", active, err)
	}
	uffdMust(t, os.Symlink("net", filepath.Join(thread, "net")))
	if partial, err := occupiedNetNamespaces(proc); err == nil || partial != nil {
		t.Fatalf("unobservable thread namespace yielded a partial scan: %v, %v", partial, err)
	}
	uffdMust(t, os.Remove(filepath.Join(thread, "net")))
	uffdMust(t, os.Mkdir(filepath.Join(proc, "45"), 0700))
	if _, err := netNamespaceHasTasks(proc, uint64(st.Dev), st.Ino); err == nil {
		t.Fatal("treated an unobservable live process as an empty namespace")
	}
}

func TestStartupNetworkSweepMissingNetnsDirectory(t *testing.T) {
	h, f := slotNetworkFixture(t)
	f.links[1] = true
	inspected := false
	h.netOps.orphanSweep = &orphanNetSweep{
		namespaces: func() ([]string, error) { return nil, os.ErrNotExist },
		hostNames:  func() ([]string, error) { return []string{veth(1)}, nil },
		inspect: func(n int) (orphanNetTopology, error) {
			inspected = n == 1
			return orphanNetTopology{}, os.ErrNotExist
		},
		scanTasks: func(string) (map[netnsID]struct{}, error) {
			t.Error("scanned tasks without a verified blank namespace")
			return nil, nil
		},
	}
	h.sweepOrphanedSlotNets()
	if !inspected || !f.links[1] {
		t.Fatal("a missing namespace directory prevented inspection or authorized deletion of an unpaired veth")
	}
	f.checkEvents(t)
}

func TestDecodeSweepLinksCarriesPeerAndTAPCustody(t *testing.T) {
	vethAttrs := netlink.NewAttributeEncoder()
	vethAttrs.String(unix.IFLA_IFNAME, "cgv13")
	vethAttrs.Uint32(unix.IFLA_LINK, 2)
	vethAttrs.Uint32(unix.IFLA_LINK_NETNSID, 9)
	vethAttrs.Nested(unix.IFLA_LINKINFO, func(info *netlink.AttributeEncoder) error {
		info.String(unix.IFLA_INFO_KIND, "veth")
		return nil
	})
	payload, err := routePayload(unix.IfInfomsg{Index: 42}, vethAttrs)
	uffdMust(t, err)
	got, err := decodeSweepLink(payload)
	uffdMust(t, err)
	if got.name != "cgv13" || got.kind != "veth" || got.index != 42 || got.peer != 2 || got.peerNSID != 9 {
		t.Fatalf("wrong host peer evidence: %+v", got)
	}
	tapAttrs := netlink.NewAttributeEncoder()
	tapAttrs.String(unix.IFLA_IFNAME, "tap0")
	tapAttrs.Nested(unix.IFLA_LINKINFO, func(info *netlink.AttributeEncoder) error {
		info.String(unix.IFLA_INFO_KIND, "tun")
		info.Nested(unix.IFLA_INFO_DATA, func(tun *netlink.AttributeEncoder) error {
			tun.Uint8(unix.IFLA_TUN_TYPE, unix.IFF_TAP)
			tun.Uint8(unix.IFLA_TUN_PERSIST, 1)
			tun.Uint32(unix.IFLA_TUN_OWNER, 100001)
			return nil
		})
		return nil
	})
	payload, err = routePayload(unix.IfInfomsg{Index: 3}, tapAttrs)
	uffdMust(t, err)
	got, err = decodeSweepLink(payload)
	uffdMust(t, err)
	if got.kind != "tun" || !got.persistentTAP || got.tapOwner != 100001 || got.peerNSID >= 0 {
		t.Fatalf("wrong TAP evidence: %+v", got)
	}
	if _, err := decodeSweepLink(payload[:8]); err == nil {
		t.Fatal("accepted a truncated interface observation")
	}
}

func TestDaemonInitialPoolStartsAfterSocketAndSweep(t *testing.T) {
	t.Setenv(warmPoolEnvVar, "1")
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	atomicWriteFile(t, policyPath, []byte(`{}`))
	d := newDaemonServer(filepath.Join(shortSocketDir(t), "startup.sock"), policyPath, nil)
	d.warmPoolEnabled, d.deferWarmPoolStart, d.warmPoolInterval = true, true, time.Hour
	d.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
	f := newFakeSlotNetwork()
	h, err := f.open(t.TempDir())
	uffdMust(t, err)
	defer d.evictIdleAuthority()
	f.ns[1], f.links[1] = 99, true
	d.openAuth = func(*pidfdReaper) (*authority, error) { return h, nil }
	swept := false
	h.netOps.orphanSweep = &orphanNetSweep{
		namespaces: func() ([]string, error) { return []string{namespace(1)}, nil },
		hostNames:  func() ([]string, error) { return []string{veth(1)}, nil },
		inspect: func(n int) (orphanNetTopology, error) {
			if st, err := os.Lstat(d.socketPath); err != nil || st.Mode()&os.ModeSocket == 0 {
				t.Errorf("socket not bound before sweep: %v", err)
			}
			if d.cached.refs != 1 || h.netnsPool.started {
				t.Error("startup did not hold initial authority or started the pool before its sweep")
			}
			if l, err := unprivLockPolicy(policyPath, true); err == nil {
				l.Close()
				t.Error("shared policy lock not held through sweep")
			}
			return sweepTestTopology(h.config, n, 99)
		},
		hasTasks: func(uint64, uint64) (bool, error) { return false, nil },
	}
	deleteVeth := h.netOps.deleteVeth
	h.netOps.deleteVeth = func(n int) error {
		swept = true
		return deleteVeth(n)
	}
	refill := make(chan bool, 1)
	create := h.netOps.createHostVeth
	h.netOps.createHostVeth = func(n int, host string) (slotNetCreation, error) {
		refill <- swept
		return create(n, host)
	}
	lock, err := lockDaemonSocket(d.socketPath, false)
	uffdMust(t, err)
	defer lock.Close()
	ln, err := d.initDaemonSocket(false)
	uffdMust(t, err)
	defer ln.Close()
	defer unlinkOwnedSocket(d.socketPath, d.sockDev, d.sockIno)
	select {
	case afterSweep := <-refill:
		if !afterSweep {
			t.Fatal("refilled before cleanup completed")
		}
	case <-time.After(time.Second):
		t.Fatal("pool did not replace the orphaned topology")
	}
	waitForNetwork(t, func() bool { return h.netnsPool.hasWarm(1) })
	f.checkEvents(t, "delns:1", "dellink:1", "create:1", "baseline")
}
