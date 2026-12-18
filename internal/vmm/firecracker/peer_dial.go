package firecracker

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// SlotPeerAddr is the namespace side of the slot's /31 veth pair.
func SlotPeerAddr(slot int) (netip.Addr, error) {
	b, err := SlotDNSBindingFor(slot)
	return b.PeerAddr, err
}

func IsReservedSlotListenerPort(port int) bool {
	return port == int(DomainDNSListenerPort) || port == int(CredentialBrokerPort)
}

var defaultSlotPeerDialer = net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}

func DialSlotPeerContext(ctx context.Context, peer netip.Addr, guestPort uint16) (net.Conn, error) {
	if !peer.IsValid() || !peer.Is4() || peer.Is4In6() || peer.Zone() != "" || guestPort == 0 {
		return nil, errors.New("invalid slot peer endpoint")
	}
	return dialSlotPeerWith(ctx, defaultSlotPeerDialer.DialContext, "tcp4", netip.AddrPortFrom(peer, guestPort).String())
}

// SlotPeerDialContext protects the slot's DNS and broker listeners even when
// the host ephemeral port range overlaps their fixed ports.
func SlotPeerDialContext(base func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if base == nil {
		base = defaultSlotPeerDialer.DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialSlotPeerWith(ctx, base, network, address)
	}
}

func dialSlotPeerWith(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), network, address string) (net.Conn, error) {
	for range 4 {
		c, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		la, ok := c.LocalAddr().(*net.TCPAddr)
		if !ok || !IsReservedSlotListenerPort(la.Port) {
			return c, nil
		}
		// Hold the port through the next attempt so it can't be reassigned,
		// then reset the rejected connection instead of leaving it in TIME_WAIT.
		defer func() {
			if tc, ok := c.(interface{ SetLinger(int) error }); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		}()
	}
	return nil, errors.New("unable to allocate non-colliding slot peer source port")
}

func NewSlotPeerHTTPTransport() *http.Transport {
	return &http.Transport{
		Proxy:               nil,
		DialContext:         SlotPeerDialContext(nil),
		MaxIdleConns:        1024,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     30 * time.Second,
	}
}
