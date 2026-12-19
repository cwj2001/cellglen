package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const nftBackendEnv = "CELLGLEN_VMM_HELPER_NFT_BACKEND"

func useNFTNetlink() (bool, error) {
	value := os.Getenv(nftBackendEnv)
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "netlink":
		return true, nil
	case "cli":
		return false, nil
	default:
		return false, fmt.Errorf("invalid %s %q: expected netlink or cli", nftBackendEnv, value)
	}
}

func applyNamespaceScript(script string) error {
	native, err := useNFTNetlink()
	if err != nil {
		return err
	}
	if native {
		return applyNamespaceScriptNetlink(script)
	}
	return nft(script)
}

func configureNFTSocket(c *netlink.Conn) error {
	// The kernel may clamp these to {r,w}mem_max in a user namespace.
	// Tuning is best effort; actual I/O errors must still abort the operation.
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
	return c.SetDeadline(time.Now().Add(maxRunNFTTimeout))
}

func withNFTContextDeadline(ctx context.Context) nftables.SockOption {
	return func(c *netlink.Conn) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if deadline, ok := ctx.Deadline(); ok {
			return c.SetDeadline(deadline)
		}
		return nil
	}
}

func newNFTablesConn(opts ...nftables.ConnOption) (*nftables.Conn, error) {
	// v0.3.0 does not close the dialed socket on SockOption failure.
	var socket *netlink.Conn
	base := []nftables.ConnOption{nftables.AsLasting(), nftables.WithSockOptions(func(c *netlink.Conn) error {
		socket = c
		return configureNFTSocket(c)
	})}
	conn, err := nftables.New(append(base, opts...)...)
	if err != nil && socket != nil {
		socket.Close()
	}
	return conn, err
}

// AddRule in nftables v0.3.0 requests both NLM_F_ECHO and an ACK for
// every rule. All replies queue before SendMessages returns. Where rmem_max
// clamps the socket (notably in user namespaces), even a normal Internet
// policy can overflow it. Discard only redundant NEWRULE echoes on write-
// only sockets; every ACK and error still reaches the library's Flush.
func newNFTWriter() (*nftables.Conn, error) {
	return newNFTablesConn(nftables.WithSockOptions(func(c *netlink.Conn) error {
		// Socket filter loads are big-endian; nlmsg_type is native-endian.
		var typ [2]byte
		binary.NativeEndian.PutUint16(typ[:], unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWRULE)
		filter, err := bpf.Assemble([]bpf.Instruction{
			bpf.LoadAbsolute{Off: 4, Size: 2},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(binary.BigEndian.Uint16(typ[:])), SkipFalse: 1},
			bpf.RetConstant{Val: 0},
			bpf.RetConstant{Val: ^uint32(0)},
		})
		if err != nil {
			return err
		}
		return c.SetBPF(filter)
	}))
}

func newNFTablesConnInNetNSFD(nsFD int, opts ...nftables.ConnOption) (*nftables.Conn, error) {
	if nsFD <= 0 { // zero means the caller's namespace, not an explicit target
		return nil, errors.New("invalid network namespace fd")
	}
	return newNFTablesConn(append(opts, nftables.WithNetNSFd(nsFD))...)
}

// Keep the wire socket alongside the high-level reader: v0.3.0 silently
// omits unknown expressions in GetRules and lacks single-key set queries.
// Both APIs share one lasting connection, opened on the namespace thread.
type nftReader struct {
	*nftables.Conn
	wire *netlink.Conn
}

func newNFTReader() (*nftReader, error) {
	r := new(nftReader)
	var err error
	r.Conn, err = newNFTablesConn(nftables.WithSockOptions(func(c *netlink.Conn) error {
		r.wire = c
		return nil
	}))
	return r, err
}

// DESTROY variants are idempotent, but are not exposed by nftables v0.3.0.
const (
	nftDestroyChain   = 27
	nftDestroySetElem = 30
)

func nftMessage(op netlink.HeaderType, family nftables.TableFamily, flags netlink.HeaderFlags, attrs *netlink.AttributeEncoder) (netlink.Message, error) {
	data, err := attrs.Encode()
	if err != nil {
		return netlink.Message{}, err
	}
	return netlink.Message{
		Header: netlink.Header{Type: unix.NFNL_SUBSYS_NFTABLES<<8 | op, Flags: netlink.Request | flags},
		Data:   append([]byte{byte(family), unix.NFNETLINK_V0, 0, 0}, data...),
	}, nil
}

func batchBoundary(op netlink.HeaderType) netlink.Message {
	return netlink.Message{Header: netlink.Header{Type: op, Flags: netlink.Request},
		Data: []byte{unix.NFPROTO_UNSPEC, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES}}
}

type nftBatch struct {
	messages []netlink.Message
	err      error
}

func newNFTBatch(count int) *nftBatch {
	b := &nftBatch{messages: make([]netlink.Message, 1, count+2)}
	b.messages[0] = batchBoundary(unix.NFNL_MSG_BATCH_BEGIN)
	return b
}

func (b *nftBatch) add(op netlink.HeaderType, flags netlink.HeaderFlags, attrs *netlink.AttributeEncoder) {
	if b.err != nil {
		return
	}
	m, err := nftMessage(op, nftables.TableFamilyINet, flags|netlink.Acknowledge, attrs)
	if err != nil {
		b.err = err
		return
	}
	b.messages = append(b.messages, m)
}

func elementAttributes(table, set string, key []byte, timeoutMS uint64) *netlink.AttributeEncoder {
	a := netlink.NewAttributeEncoder()
	a.ByteOrder = binary.BigEndian
	a.String(unix.NFTA_SET_ELEM_LIST_TABLE, table)
	a.String(unix.NFTA_SET_ELEM_LIST_SET, set)
	a.Nested(unix.NFTA_SET_ELEM_LIST_ELEMENTS, func(list *netlink.AttributeEncoder) error {
		list.Nested(unix.NFTA_LIST_ELEM, func(elem *netlink.AttributeEncoder) error {
			elem.Nested(unix.NFTA_SET_ELEM_KEY, func(k *netlink.AttributeEncoder) error {
				k.Bytes(unix.NFTA_DATA_VALUE, key)
				return nil
			})
			if timeoutMS != 0 {
				elem.Uint64(unix.NFTA_SET_ELEM_TIMEOUT, timeoutMS)
			}
			return nil
		})
		return nil
	})
	return a
}

func (b *nftBatch) send(ctx context.Context) error {
	if b.err != nil {
		return b.err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := configureNFTSocket(c); err != nil {
		return err
	}
	if err := withNFTContextDeadline(ctx)(c); err != nil {
		return err
	}
	msgs, err := c.SendMessages(append(b.messages, batchBoundary(unix.NFNL_MSG_BATCH_END)))
	if err != nil {
		return err
	}
	// The kernel ACKs each request, not the batch boundaries. A failed
	// request aborts the entire transaction; never reuse its ACK stream.
	pending := msgs[1 : len(msgs)-1]
	for len(pending) != 0 {
		replies, err := c.Receive()
		if err != nil {
			return err
		}
		for i, ack := range replies {
			if len(pending) == 0 || ack.Header.Type != netlink.Error {
				return errors.New("unexpected nft batch acknowledgement")
			}
			if err := netlink.Validate(pending[0], replies[i:i+1]); err != nil {
				return err
			}
			pending = pending[1:]
		}
	}
	return nil
}

func destroyUnsupported(err error) bool {
	// Older nfnetlink dispatchers return EINVAL for an unknown message ID.
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL)
}
