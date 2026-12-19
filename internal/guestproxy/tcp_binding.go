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
		return &Error{http.StatusForbidden, "sandbox TCP port is not exposed"}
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

func (b *tcpBinding) serve(ctx context.Context, r *http.Request) {
	// The stream context is cancelled by RevokeStreamIO on lease expiry or
	// invalidation. Keep the registration until both copy loops have exited.
	target := b.target
	opts := TCPTunnelOptions{Policy: b.policy, PeerIP: target.Hostname()}
	dial := firecracker.SlotPeerDialContext(nil)
	opts.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		// Legacy engines map the selected guest port to a private host port.
		return dial(ctx, network, target.Host)
	}
	ServeTCPTunnel(ctx, BindUpgradeWriter(ctx, b.writer), r, opts)
}
