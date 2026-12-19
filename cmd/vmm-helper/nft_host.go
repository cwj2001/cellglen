package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	vmmTableName      = "cellglen_vmm"
	hostNATChainName  = "vmnat_slots"
	legacyHostNATSet = "vmnat_ifaces"
)

// Unlike an exact ifname, the wildcard comparison has no NUL or IFNAMSIZ padding.
var hostNATExprs = append(nftExprs{}.nfproto(unix.NFPROTO_IPV4).meta(expr.MetaKeyIIFNAME).eq([]byte("cgv")), &expr.Masq{})

func noteLocalChain(locals map[int]bool, name string) {
	if suffix, ok := strings.CutPrefix(name, "vm_"); ok {
		if n, err := strconv.Atoi(suffix); err == nil && n > 0 && strconv.Itoa(n) == suffix {
			locals[n] = true
		}
	}
}

// Publish the restart inventory and the verified shared rule together. An
// inspection failure clears readiness, but never repairs policy during boot.
func (h *authority) ensureHostNATInitialized(native bool) error {
	if h.hostNATReady.Load() {
		return nil
	}
	return h.withHostNFTLock(unix.LOCK_EX, func() error {
		if h.hostNATReady.Load() {
			return nil
		}
		locals := make(map[int]bool)
		var err error
		switch {
		case h.netOps != nil && h.netOps.runHostNFT != nil:
			err = h.netOps.runHostNFT(hostInitNFTScript())
		case native:
			err = initHostNATNetlink(locals)
		default:
			err = initHostNATCLI(locals)
		}
		if err != nil {
			return err
		}
		h.hostLocalMu.Lock()
		h.hostLocalChains = locals
		h.hostLocalMu.Unlock()
		h.hostNATReady.Store(true)
		return nil
	})
}

func initHostNATNetlink(locals map[int]bool) error {
	conn, err := newNFTReader()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	table, err := conn.ListTableOfFamily(vmmTableName, nftables.TableFamilyINet)
	var shared *nftables.Chain
	var legacy *nftables.Set
	if errors.Is(err, unix.ENOENT) {
		table = conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: vmmTableName})
	} else if err != nil {
		return err
	} else {
		chains, err := conn.ListChainsOfTableFamily(table.Family)
		if err != nil {
			return err
		}
		for _, chain := range chains {
			if chain.Table.Name != table.Name {
				continue
			}
			if chain.Name == hostNATChainName {
				shared = chain
			}
			noteLocalChain(locals, chain.Name)
		}
		sets, err := conn.GetSets(table)
		if err != nil {
			return err
		}
		for _, set := range sets {
			if set.Name == legacyHostNATSet {
				legacy = set
				break
			}
		}
		if table.Flags != 0 {
			return errNFTMismatch
		}
	}
	if shared != nil {
		if _, err := conn.hostNATRule(shared); err == nil {
			if legacy == nil {
				return nil
			}
			conn.DelSet(legacy)
			return conn.Flush()
		} else if !errors.Is(err, errNFTMismatch) {
			return err
		}
		// Replace even a wrong hook/priority atomically, without touching vm_<n>.
		conn.DelChain(shared)
	}
	if legacy != nil {
		conn.DelSet(legacy)
	}
	chain := conn.AddChain(natChain(table, hostNATChainName, nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource))
	conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: hostNATExprs})
	return conn.Flush()
}

// The caller owns the slot. Only the resident helper knows whether a previous
// use left DNAT behind; standalone CLI invocations always clean conservatively.
func (h *authority) needsHostLocalChange(s state) bool {
	if len(s.HostStoragePorts) > 0 || h.teardown == nil {
		return true
	}
	h.hostLocalMu.Lock()
	defer h.hostLocalMu.Unlock()
	return h.hostLocalChains[s.Index]
}

func (h *authority) upHostNAT(native bool, s state, host string) error {
	if err := h.ensureHostNATInitialized(native); err != nil {
		return err
	}
	if !h.needsHostLocalChange(s) {
		return nil
	}
	n, ports := s.Index, s.HostStoragePorts
	return h.changeHostLocalChain(native, n, len(ports) != 0,
		func() string { return hostUpNFTScript(n, veth(n), host, ports) },
		func() error { return applyHostUpNetlink(n, veth(n), host, ports) })
}

func (h *authority) downHostNAT(native bool, s state) error {
	if !h.needsHostLocalChange(s) {
		return nil
	}
	return h.changeHostLocalChain(native, s.Index, false,
		func() string { return hostDownNFTScript(s.Index) },
		func() error { return destroyHostNFT(s.Index, true) })
}

func (h *authority) changeHostLocalChain(native bool, n int, active bool, scriptForCLI func() string, applyNetlink func() error) error {
	return h.withHostNFTLock(unix.LOCK_EX, func() error {
		var err error
		switch {
		case h.netOps != nil && h.netOps.runHostNFT != nil:
			err = h.netOps.runHostNFT(scriptForCLI())
		case native:
			err = applyNetlink()
		default:
			err = nft(scriptForCLI())
		}
		if err != nil {
			return err
		}
		h.hostLocalMu.Lock()
		defer h.hostLocalMu.Unlock()
		if active {
			h.hostLocalChains[n] = true
		} else {
			delete(h.hostLocalChains, n)
		}
		return nil
	})
}

func applyHostUpNetlink(n int, iface, host string, locals []uint16) error {
	if len(locals) == 0 {
		return destroyHostNFT(n, false)
	}
	dest, err := netip.ParseAddr(host)
	if err != nil || !dest.Is4() {
		return errors.New("invalid host NAT address")
	}
	conn, err := newNFTWriter()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: vmmTableName}
	target := netip.MustParseAddr(hostStorageTarget)
	chain := conn.AddChain(natChain(table, fmt.Sprintf("vm_%d", n), nftables.ChainHookPrerouting, nftables.ChainPriorityRef(-101)))
	conn.FlushChain(chain)
	for _, port := range locals {
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: dnatExprs(iface, dest, unix.IPPROTO_TCP, port, netip.AddrPortFrom(target, port))})
	}
	return conn.Flush()
}

// Down also removes the legacy per-slot masquerade chain. A missing table
// on repeated teardown is harmless, including on pre-DESTROY kernels.
func destroyHostNFT(n int, down bool) error {
	chains := []string{fmt.Sprintf("vm_%d", n)}
	if down {
		chains = append(chains, fmt.Sprintf("vmnat_%d", n))
	}
	b := newNFTBatch(len(chains))
	for _, name := range chains {
		a := netlink.NewAttributeEncoder()
		a.String(unix.NFTA_CHAIN_TABLE, vmmTableName)
		a.String(unix.NFTA_CHAIN_NAME, name)
		b.add(nftDestroyChain, 0, a)
	}
	err := b.send(context.Background())
	if destroyUnsupported(err) || errors.Is(err, unix.ENOENT) {
		return deleteExistingHostNFT(chains)
	}
	return err
}

func deleteExistingHostNFT(names []string) error {
	conn, err := newNFTReader()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	chains, err := conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return err
	}
	for _, chain := range chains {
		if chain.Table.Name == vmmTableName && slices.Contains(names, chain.Name) {
			conn.DelChain(chain)
		}
	}
	return conn.Flush()
}
