package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const vmmTableName = "cellglen_vmm"

func hostNATSet(table *nftables.Table) *nftables.Set {
	return &nftables.Set{Table: table, Name: hostNATSetName, KeyType: nftables.TypeIFName, KeyByteOrder: binaryutil.NativeEndian, ID: 1}
}

func applyHostUpNetlink(n int, iface, host string, locals []uint16) error {
	if len(locals) == 0 {
		if err := destroyHostNFT(n, iface, false); err != nil {
			return err
		}
	}
	conn, err := newNFTWriter()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: vmmTableName})
	if len(locals) != 0 {
		dest, err := netip.ParseAddr(host)
		if err != nil || !dest.Is4() {
			return errors.New("invalid host NAT address")
		}
		target := netip.MustParseAddr(hostStorageTarget)
		chain := conn.AddChain(natChain(table, fmt.Sprintf("vm_%d", n), nftables.ChainHookPrerouting, nftables.ChainPriorityRef(-101)))
		conn.FlushChain(chain)
		for _, port := range locals {
			conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: dnatExprs(iface, dest, unix.IPPROTO_TCP, port, netip.AddrPortFrom(target, port))})
		}
	}
	set := hostNATSet(table)
	if err := conn.AddSet(set, nil); err != nil {
		return err
	}
	chain := conn.AddChain(natChain(table, hostNATChainName, nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource))
	conn.FlushChain(chain)
	r := nftExprs{}.nfproto(unix.NFPROTO_IPV4).meta(expr.MetaKeyIIFNAME).lookup(set, false)
	conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: append(r, &expr.Masq{})})
	if err := conn.SetAddElements(set, []nftables.SetElement{{Key: ifnameBytes(iface)}}); err != nil {
		return err
	}
	return conn.Flush()
}

func applyHostDownNetlink(n int, iface string) error {
	return destroyHostNFT(n, iface, true)
}

// Under the host NFT lock, remove either just obsolete local DNAT (up),
// or all per-slot state, including the pre-shared-NAT chain (down).
func destroyHostNFT(n int, iface string, down bool) error {
	chains := []string{fmt.Sprintf("vm_%d", n)}
	b := newNFTBatch(5)
	a := netlink.NewAttributeEncoder()
	a.String(unix.NFTA_TABLE_NAME, vmmTableName)
	b.add(unix.NFT_MSG_NEWTABLE, netlink.Create, a)
	if down {
		chains = append(chains, fmt.Sprintf("vmnat_%d", n))
		a = netlink.NewAttributeEncoder()
		a.ByteOrder = binary.BigEndian
		a.String(unix.NFTA_SET_TABLE, vmmTableName)
		a.String(unix.NFTA_SET_NAME, hostNATSetName)
		a.Uint32(unix.NFTA_SET_KEY_TYPE, nftables.TypeIFName.GetNFTMagic())
		a.Uint32(unix.NFTA_SET_KEY_LEN, nftables.TypeIFName.Bytes)
		a.Uint32(unix.NFTA_SET_ID, 1)
		a.Bytes(unix.NFTA_SET_USERDATA, userdata.AppendUint32(nil, userdata.NFTNL_UDATA_SET_KEYBYTEORDER, 1))
		b.add(unix.NFT_MSG_NEWSET, netlink.Create, a)
		b.add(nftDestroySetElem, 0, elementAttributes(vmmTableName, hostNATSetName, ifnameBytes(iface), 0))
	}
	for _, name := range chains {
		a = netlink.NewAttributeEncoder()
		a.String(unix.NFTA_CHAIN_TABLE, vmmTableName)
		a.String(unix.NFTA_CHAIN_NAME, name)
		b.add(nftDestroyChain, 0, a)
	}
	err := b.send(context.Background())
	if destroyUnsupported(err) {
		return deleteExistingHostNFT(chains, iface, down)
	}
	return err
}

func deleteExistingHostNFT(names []string, iface string, down bool) error {
	conn, err := newNFTReader()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: vmmTableName})
	if down {
		set := hostNATSet(table)
		if err := conn.AddSet(set, nil); err != nil {
			return err
		}
		key := ifnameBytes(iface)
		if err := conn.hostNATElement(key); err == nil {
			if err := conn.SetDeleteElements(set, []nftables.SetElement{{Key: key}}); err != nil {
				return err
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	chains, err := conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return err
	}
	for _, chain := range chains {
		if chain.Table.Name == vmmTableName {
			for _, name := range names {
				if chain.Name == name {
					conn.DelChain(chain)
				}
			}
		}
	}
	return conn.Flush()
}

// A keyed GET (not a dump) keeps the cost and identity independent of all
// sibling slots. Validate the returned key, not just the request's success.
func (c *nftReader) hostNATElement(key []byte) error {
	m, err := nftMessage(unix.NFT_MSG_GETSETELEM, nftables.TableFamilyINet, 0, elementAttributes(vmmTableName, hostNATSetName, key, 0))
	if err != nil {
		return err
	}
	replies, err := c.wire.Execute(m)
	if err != nil {
		return err
	}
	invalid := errors.New("host NAT set element missing or invalid")
	if len(replies) != 1 || replies[0].Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWSETELEM || len(replies[0].Data) < 4 || replies[0].Data[0] != unix.NFPROTO_INET {
		return invalid
	}
	ad, err := netlink.NewAttributeDecoder(replies[0].Data[4:])
	if err != nil {
		return err
	}
	var table, set string
	var found bool
	for ad.Next() {
		switch ad.Type() {
		case unix.NFTA_SET_ELEM_LIST_TABLE:
			table = ad.String()
		case unix.NFTA_SET_ELEM_LIST_SET:
			set = ad.String()
		case unix.NFTA_SET_ELEM_LIST_ELEMENTS:
			data := ad.Bytes()
			for _, typ := range []uint16{unix.NFTA_LIST_ELEM, unix.NFTA_SET_ELEM_KEY, unix.NFTA_DATA_VALUE} {
				attrs, err := netlink.UnmarshalAttributes(data)
				if err != nil || len(attrs) != 1 || attrs[0].Type&^netlink.Nested != typ {
					return invalid
				}
				data = attrs[0].Data
			}
			found = bytes.Equal(data, key)
		}
	}
	if ad.Err() != nil || !found || table != vmmTableName || set != hostNATSetName {
		return invalid
	}
	return nil
}
