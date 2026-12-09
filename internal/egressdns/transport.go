package egressdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
)

// Transport exchanges one raw DNS query with an upstream resolver.
type Transport interface {
	Exchange(ctx context.Context, query []byte) ([]byte, error)
}

// TransportFunc adapts a function to Transport.
type TransportFunc func(ctx context.Context, query []byte) ([]byte, error)

func (f TransportFunc) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	return f(ctx, query)
}

// NumericTransport sends DNS queries strictly to pinned numeric IP:port
// resolvers over UDP with same-peer enforcement and automatic TCP fallback on
// truncated (TC=1) replies. It never consults system DNS or hostnames.
type NumericTransport struct {
	resolvers []netip.AddrPort
	timeout   time.Duration
}

const maxIgnoredSpoofedUDP = 16

// NewNumericTransport validates a non-empty bounded slice of pinned numeric
// upstream resolver endpoints.
func NewNumericTransport(resolvers []netip.AddrPort, timeout time.Duration) (*NumericTransport, error) {
	if len(resolvers) == 0 || len(resolvers) > egress.MaxResolvers {
		return nil, fmt.Errorf("invalid resolver count")
	}
	if timeout < 0 {
		return nil, fmt.Errorf("negative upstream timeout")
	}
	if timeout == 0 {
		timeout = DefaultUpstreamTimeout
	}
	pinned := make([]netip.AddrPort, 0, len(resolvers))
	for _, ap := range resolvers {
		if !ap.IsValid() || !ap.Addr().IsValid() || ap.Addr().Zone() != "" || ap.Addr().Is4In6() || ap.Port() == 0 {
			return nil, fmt.Errorf("invalid pinned numeric resolver")
		}
		if ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			return nil, fmt.Errorf("non-unicast pinned resolver")
		}
		pinned = append(pinned, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	return &NumericTransport{
		resolvers: pinned,
		timeout:   timeout,
	}, nil
}

// Resolvers returns a defensive copy of the pinned numeric endpoints.
func (t *NumericTransport) Resolvers() []netip.AddrPort {
	return slices.Clone(t.resolvers)
}

// Exchange queries pinned numeric resolvers in order until one replies or ctx
// expires. Spoofed UDP packets from alternate peers are discarded. A truncated
// UDP reply (TC=1) from the pinned peer automatically retries over TCP to that
// exact same resolver.
func (t *NumericTransport) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > MaxQueryBytes {
		return nil, ErrMalformedQuery
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	queryID := binary.BigEndian.Uint16(query[:2])
	var lastErr error
	for _, resolver := range t.resolvers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		exCtx, cancel := context.WithTimeout(ctx, t.timeout)
		resp, err := t.exchangeOne(exCtx, resolver, query, queryID)
		cancel()
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream resolvers configured")
	}
	return nil, lastErr
}

func (t *NumericTransport) exchangeOne(ctx context.Context, resolver netip.AddrPort, query []byte, queryID uint16) ([]byte, error) {
	resp, truncated, err := t.exchangeUDP(ctx, resolver, query, queryID)
	if err != nil {
		return nil, err
	}
	if truncated {
		return t.exchangeTCP(ctx, resolver, query)
	}
	return resp, nil
}

func (t *NumericTransport) exchangeUDP(ctx context.Context, resolver netip.AddrPort, query []byte, queryID uint16) ([]byte, bool, error) {
	network := "udp4"
	local := &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	if resolver.Addr().IsLoopback() {
		local.IP = net.IPv4(127, 0, 0, 1)
	}
	if resolver.Addr().Is6() {
		network = "udp6"
		local = &net.UDPAddr{IP: net.IPv6unspecified, Port: 0}
		if resolver.Addr().IsLoopback() {
			local.IP = net.IPv6loopback
		}
	}
	conn, err := net.ListenUDP(network, local)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, false, err
		}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()

	if _, err := conn.WriteToUDPAddrPort(query, resolver); err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, err
	}

	buf := make([]byte, MaxTCPResponseBytes+1)
	ignored := 0
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			return nil, false, err
		}
		// Enforce exact pinned peer IP and port; discard off-path spoofed UDP.
		if from.Addr().Unmap() != resolver.Addr() || from.Port() != resolver.Port() {
			ignored++
			if ignored > maxIgnoredSpoofedUDP {
				return nil, false, fmt.Errorf("%w: exceeded unexpected UDP peer packets", ErrUpstreamFailed)
			}
			continue
		}
		if n > MaxTCPResponseBytes {
			return nil, false, ErrResponseTooLarge
		}
		resp := slices.Clone(buf[:n])
		if len(resp) >= 12 {
			isResp := resp[2]&0x80 != 0
			isTC := resp[2]&0x02 != 0
			respID := binary.BigEndian.Uint16(resp[:2])
			if isResp && isTC && respID == queryID {
				return nil, true, nil
			}
		}
		return resp, false, nil
	}
}

func (t *NumericTransport) exchangeTCP(ctx context.Context, resolver netip.AddrPort, query []byte) ([]byte, error) {
	network := "tcp4"
	if resolver.Addr().Is6() {
		network = "tcp6"
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, resolver.String())
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()

	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(query)))
	copy(framed[2:], query)
	if _, err := conn.Write(framed); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return nil, ErrMalformedResponse
	}
	if respLen > MaxTCPResponseBytes {
		return nil, ErrResponseTooLarge
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return resp, nil
}
