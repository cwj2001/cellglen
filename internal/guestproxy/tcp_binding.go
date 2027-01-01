package guestproxy

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// TCPPortsMetadata is reserved by the controller. The value is scoped to one
// execution ID, not to its template or a snapshot of its metadata.
const TCPPortsMetadata = "cellglen.tcpPorts"

// InspectTCPTunnel validates selectors, not a grant. Only CheckAccess has a
// current execution record and only the node can resolve the guest address.
func InspectTCPTunnel(r *http.Request, domain string) (ValidatedRequest, *Error) {
	v, problem := selectTCPTunnel(r, TCPTunnelPolicy{SandboxDomain: domain})
	if problem != nil {
		return ValidatedRequest{}, problem
	}
	return ValidatedRequest{req: Request{ID: v.ID, Token: v.Token, GuestPort: int(v.TCPPort), Path: "/", tcp: &tcpBinding{}}, verified: true}, nil
}

func (r Request) IsTCPTunnel() bool { return r.tcp != nil }

type tcpBinding struct {
	writer http.ResponseWriter
	target *url.URL
	policy TCPTunnelPolicy
}

func (b *tcpBinding) authorize(i *core.Instance, port int) *Error {
	id, raw, _ := strings.Cut(i.Metadata[TCPPortsMetadata], ":")
	policy := TCPTunnelPolicy{SandboxID: i.ID, AccessToken: i.AccessToken}
	if id != i.ID || json.Unmarshal([]byte(raw), &policy.TCPPorts) != nil || !policy.AllowsPort(uint16(port)) {
		return &Error{Status: http.StatusForbidden, Message: "sandbox TCP port is not exposed"}
	}
	b.policy = policy
	return nil
}

// HasTCPGrant prevents an HTTP-only local resolver from receiving an upgrade.
// Remote resolvers instead do the live check on the authenticated node relay.
func HasTCPGrant(ctx context.Context) bool {
	s, ok := ctx.Value(streamIOKey{}).(*streamIO)
	return ok && s.tcp != nil && s.tcp.policy.AccessToken != ""
}

type tcpTunnelSetupKey struct{}

type tcpTunnelSetup struct {
	timeout       context.Context
	timedOut      func() bool
	onEstablished func() bool
}

// WithTCPTunnelSetup gives the in-process TCP handoff its setup deadline and
// commit callback without imposing that deadline on the execution lease.
func WithTCPTunnelSetup(ctx, timeout context.Context, timedOut, onEstablished func() bool) context.Context {
	return context.WithValue(ctx, tcpTunnelSetupKey{}, tcpTunnelSetup{timeout, timedOut, onEstablished})
}

// TCPTunnelSetupContext bounds admission and the dial, not the stream lease.
func TCPTunnelSetupContext(ctx context.Context) context.Context {
	if setup, ok := ctx.Value(tcpTunnelSetupKey{}).(tcpTunnelSetup); ok {
		return setup.timeout
	}
	return ctx
}

func (b *tcpBinding) serve(ctx context.Context, r *http.Request) error {
	// Keep the lease registration until both copy loops have exited.
	target := b.target
	opts := TCPTunnelOptions{Policy: b.policy, PeerIP: target.Hostname()}
	dial := firecracker.SlotPeerDialContext(nil)
	opts.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		// Legacy engines map the selected guest port to a private host port.
		return dial(ctx, network, target.Host)
	}
	_, err := ServeTCPTunnel(ctx, BindUpgradeWriter(ctx, b.writer), r, opts)
	return err
}
