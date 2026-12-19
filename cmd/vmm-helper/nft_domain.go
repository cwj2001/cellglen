package main

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func domainSetFamily(name string) string {
	if !egress.ValidDomainSetName(name) {
		return ""
	}
	if strings.Contains(name, "4_") {
		return "ipv4"
	}
	return "ipv6"
}

func parseDomainLeaseScript(script string) ([]egressdns.SetElementUpdate, error) {
	const table = " element inet " + egressdns.NFTTableName + " "
	invalid := errors.New("invalid domain lease nft transaction")
	var updates []egressdns.SetElementUpdate
	seen := make(map[egressdns.SetElemKey]bool)
	for script != "" {
		destroy, rest, ok := strings.Cut(script, "\n")
		if !ok || len(updates) >= egress.MaxExpansion {
			return nil, invalid
		}
		add, tail, _ := strings.Cut(rest, "\n")
		script = tail
		target, ok := strings.CutPrefix(destroy, "destroy"+table)
		if !ok {
			return nil, invalid
		}
		target, ok = strings.CutSuffix(target, " }")
		if !ok {
			return nil, invalid
		}
		name, ip, ok := strings.Cut(target, " { ")
		family := domainSetFamily(name)
		addr, err := netip.ParseAddr(ip)
		if !ok || family == "" || err != nil || addr.Is4In6() || addr.Zone() != "" || (family == "ipv4") != addr.Is4() {
			return nil, invalid
		}
		key := egressdns.SetElemKey{SetName: name, Address: addr}
		if seen[key] {
			return nil, invalid
		}
		seen[key] = true
		value, ok := strings.CutPrefix(add, "add"+table+target+" timeout ")
		if !ok {
			return nil, invalid
		}
		value, ok = strings.CutSuffix(value, "ms }")
		ms, err := strconv.ParseUint(value, 10, 64)
		if !ok || err != nil || ms < 1 || ms > uint64(egressdns.MaxAllowedTTL/time.Millisecond) {
			return nil, invalid
		}
		updates = append(updates, egressdns.SetElementUpdate{SetName: name, Family: family, Address: addr, Timeout: time.Duration(ms) * time.Millisecond})
	}
	if len(updates) == 0 {
		return nil, invalid
	}
	return updates, nil
}

func applyDomainLeaseScriptNetlink(ctx context.Context, script string) error {
	updates, err := parseDomainLeaseScript(script)
	if err != nil {
		return err
	}
	err = replaceDomainElements(ctx, updates, false)
	if destroyUnsupported(err) {
		return replaceDomainElements(ctx, updates, true)
	}
	return err
}

func replaceDomainElements(ctx context.Context, updates []egressdns.SetElementUpdate, legacy bool) error {
	// Pre-DESTROY kernels: under the slot lock, delete only keys observed
	// present. If an element expires before DEL, the entire batch fails;
	// never retry an uncertain write or flush unrelated leases.
	var present map[string]map[netip.Addr]bool
	if legacy {
		present = make(map[string]map[netip.Addr]bool)
		for _, u := range updates {
			if present[u.SetName] != nil {
				continue
			}
			elems, err := egressdns.ReadSetElementsNetlink(ctx, egressdns.NFTTableName, u.SetName, u.Family)
			if err != nil {
				return err
			}
			keys := make(map[netip.Addr]bool, len(elems))
			for _, e := range elems {
				keys[e.Address] = true
			}
			present[u.SetName] = keys
		}
	}
	b := newNFTBatch(2 * len(updates))
	for _, u := range updates {
		key := u.Address.AsSlice()
		if !legacy {
			b.add(nftDestroySetElem, 0, elementAttributes(egressdns.NFTTableName, u.SetName, key, 0))
		} else if present[u.SetName][u.Address] {
			b.add(unix.NFT_MSG_DELSETELEM, 0, elementAttributes(egressdns.NFTTableName, u.SetName, key, 0))
		}
		b.add(unix.NFT_MSG_NEWSETELEM, netlink.Create|netlink.Excl, elementAttributes(egressdns.NFTTableName, u.SetName, key, uint64(u.Timeout.Milliseconds())))
	}
	return b.send(ctx)
}
