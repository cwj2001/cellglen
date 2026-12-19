package main

import (
	"net"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// nft evaluates these matches in order, reusing register 1. Packet fields
// are in network order; conntrack state, status, and marks are host order.
type nftExprs []expr.Any

func ifnameBytes(name string) []byte {
	key := make([]byte, unix.IFNAMSIZ)
	copy(key, name)
	return key
}

func be16(n uint16) []byte     { return binaryutil.BigEndian.PutUint16(n) }
func native32(n uint32) []byte { return binaryutil.NativeEndian.PutUint32(n) }

func (r nftExprs) cmp(op expr.CmpOp, value []byte) nftExprs {
	return append(r, &expr.Cmp{Op: op, Register: 1, Data: value})
}

func (r nftExprs) eq(value []byte) nftExprs { return r.cmp(expr.CmpOpEq, value) }

func (r nftExprs) mask(mask []byte) nftExprs {
	return append(r, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(len(mask)), Mask: mask, Xor: make([]byte, len(mask))})
}

func (r nftExprs) meta(key expr.MetaKey) nftExprs {
	return append(r, &expr.Meta{Key: key, Register: 1})
}

func (r nftExprs) iif(name string) nftExprs    { return r.meta(expr.MetaKeyIIFNAME).eq(ifnameBytes(name)) }
func (r nftExprs) oif(name string) nftExprs    { return r.meta(expr.MetaKeyOIFNAME).eq(ifnameBytes(name)) }
func (r nftExprs) nfproto(proto byte) nftExprs { return r.meta(expr.MetaKeyNFPROTO).eq([]byte{proto}) }
func (r nftExprs) l4proto(proto byte) nftExprs { return r.meta(expr.MetaKeyL4PROTO).eq([]byte{proto}) }

func (r nftExprs) network(offset, length uint32) nftExprs {
	return append(r, &expr.Payload{Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length, DestRegister: 1})
}

func (r nftExprs) transport(offset, length uint32) nftExprs {
	return append(r, &expr.Payload{Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: length, DestRegister: 1})
}

func (r nftExprs) destination(prefix netip.Prefix) nftExprs {
	addr := prefix.Addr()
	offset := uint32(16)
	if addr.Is6() {
		offset = 24
	}
	data := addr.AsSlice()
	bits := prefix.Bits()
	if bits > 0 && bits%8 == 0 {
		return r.network(offset, uint32(bits/8)).eq(data[:bits/8])
	}
	return r.network(offset, uint32(len(data))).mask(net.CIDRMask(bits, addr.BitLen())).eq(data)
}

func (r nftExprs) lookup(set *nftables.Set, invert bool) nftExprs {
	return append(r, &expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID, Invert: invert})
}

func (r nftExprs) ct(key expr.CtKey) nftExprs { return append(r, &expr.Ct{Key: key, Register: 1}) }
func (r nftExprs) original() nftExprs         { return r.ct(expr.CtKeyDIRECTION).eq([]byte{0}) }
func (r nftExprs) reply() nftExprs            { return r.ct(expr.CtKeyDIRECTION).eq([]byte{1}) }
func (r nftExprs) state(bit uint32) nftExprs {
	return r.ct(expr.CtKeySTATE).mask(native32(bit)).cmp(expr.CmpOpNeq, native32(0))
}
func (r nftExprs) generation(mark uint32) nftExprs {
	return r.ct(expr.CtKeyMARK).mask(native32(0xffff0000)).eq(native32(mark))
}
func (r nftExprs) originalGeneration(mark uint32) nftExprs {
	return r.original().generation(mark).ct(expr.CtKeyMARK).mask(native32(0xffff)).cmp(expr.CmpOpNeq, native32(0xffff))
}
func (r nftExprs) published(mark uint32, preserve bool) nftExprs {
	r = r.ct(expr.CtKeyMARK)
	if preserve {
		return r.mask(native32(0xffff)).eq(native32(0xffff))
	}
	return r.eq(native32(mark | 0xffff))
}
func (r nftExprs) setMark(mark uint32) nftExprs {
	return append(r, &expr.Immediate{Register: 1, Data: native32(mark)}, &expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true})
}
func (r nftExprs) counter(name string) nftExprs {
	return append(r, &expr.Objref{Type: unix.NFT_OBJECT_COUNTER, Name: name})
}
func (r nftExprs) log(prefix string, group uint16) nftExprs {
	const fields = 1<<unix.NFTA_LOG_GROUP | 1<<unix.NFTA_LOG_PREFIX | 1<<unix.NFTA_LOG_SNAPLEN | 1<<unix.NFTA_LOG_QTHRESHOLD
	return append(r, &expr.Log{Key: fields, Group: group, Snaplen: 128, QThreshold: 1, Data: []byte(prefix)})
}
func (r nftExprs) jump(name string) nftExprs {
	return append(r, &expr.Verdict{Kind: expr.VerdictJump, Chain: name})
}
func (r nftExprs) verdict(kind expr.VerdictKind) nftExprs {
	return append(r, &expr.Verdict{Kind: kind})
}
func (r nftExprs) accept() nftExprs { return r.verdict(expr.VerdictAccept) }

func dnatExprs(iface string, dest netip.Addr, protocol byte, port uint16, target netip.AddrPort) nftExprs {
	r := nftExprs{}.iif(iface).nfproto(unix.NFPROTO_IPV4).network(16, 4).eq(dest.AsSlice()).
		l4proto(protocol).transport(2, 2).eq(be16(port))
	return append(r, &expr.Immediate{Register: 1, Data: target.Addr().AsSlice()},
		&expr.Immediate{Register: 2, Data: be16(target.Port())},
		&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegProtoMin: 2, Specified: true})
}

func natChain(table *nftables.Table, name string, hook *nftables.ChainHook, priority *nftables.ChainPriority) *nftables.Chain {
	return &nftables.Chain{Table: table, Name: name, Type: nftables.ChainTypeNAT, Hooknum: hook, Priority: priority, Policy: new(nftables.ChainPolicyAccept)}
}
