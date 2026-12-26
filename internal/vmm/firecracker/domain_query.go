package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/egressdns"
)

const (
	// GuestHostAlias is the fixed IPv4 guest gateway (tap0) used for slot-local
	// services (host storage alias and per-slot DNS proxy).
	GuestHostAlias = "172.30.0.1"

	// DomainDNSListenerPort is the fixed unprivileged IPv4 port bound by the
	// node UID on each slot's distinct host veth IP (10.200.x.y) with
	// SO_BINDTODEVICE="cgv<slot>". Because every slot has a unique /31 host IP
	// and interface, a fixed unprivileged port survives node restarts
	// deterministically without altering the netns DNAT enforcement digest.
	DomainDNSListenerPort uint16 = 15353

	// CredentialBrokerPort is the fixed unprivileged IPv4 port bound by the
	// node UID on each slot's host veth IP (10.200.x.y:18080) with
	// SO_BINDTODEVICE="cgv<slot>". All granted transparent credentialed HTTPS
	// ports (443, 8443, 19443, ...) on 172.30.0.1 DNAT to this single listener.
	CredentialBrokerPort uint16 = 18080
)

// SlotDNSBinding is the single authoritative network binding for one slot's
// node-side DNS proxy listener and helper-side netns DNAT target.
type SlotDNSBinding struct {
	Slot       int
	Device     string
	ListenAddr netip.AddrPort
	PeerAddr   netip.Addr
}

// SlotBrokerBinding is the single authoritative network binding for one slot's
// node-side transparent credential broker listener and helper-side netns DNAT target.
type SlotBrokerBinding struct {
	Slot       int
	Device     string
	ListenAddr netip.AddrPort
	PeerAddr   netip.Addr
}

func slotVethAddresses(slot int) (device string, host, peer netip.Addr, err error) {
	if slot < 1 || slot > 32767 {
		return "", netip.Addr{}, netip.Addr{}, errors.New("slot must be 1..32767")
	}
	n := slot * 2
	host = netip.AddrFrom4([4]byte{10, 200, byte(n / 256), byte(n % 256)})
	peer = netip.AddrFrom4([4]byte{10, 200, byte(n / 256), byte(n%256 + 1)})
	return fmt.Sprintf("cgv%d", slot), host, peer, nil
}

// SlotDNSBindingFor derives the deterministic host veth name, listen IPv4:port,
// and pinned netns peer IPv4 address for slot in 1..32767.
func SlotDNSBindingFor(slot int) (SlotDNSBinding, error) {
	dev, host, peer, err := slotVethAddresses(slot)
	if err != nil {
		return SlotDNSBinding{}, err
	}
	return SlotDNSBinding{
		Slot:       slot,
		Device:     dev,
		ListenAddr: netip.AddrPortFrom(host, DomainDNSListenerPort),
		PeerAddr:   peer,
	}, nil
}

// SlotBrokerBindingFor derives the deterministic host veth name, listen
// IPv4:port (10.200.x.y:18080), and pinned netns peer IPv4 address for slot in
// 1..32767.
func SlotBrokerBindingFor(slot int) (SlotBrokerBinding, error) {
	dev, host, peer, err := slotVethAddresses(slot)
	if err != nil {
		return SlotBrokerBinding{}, err
	}
	return SlotBrokerBinding{
		Slot:       slot,
		Device:     dev,
		ListenAddr: netip.AddrPortFrom(host, CredentialBrokerPort),
		PeerAddr:   peer,
	}, nil
}

// DomainDNSRequest is the strict node-to-helper wire payload for `net-dns`.
// It carries ONLY the original application receipt, the sandbox execution
// cutoff deadline, and raw guest DNS query wire bytes. Callers can never supply
// IP addresses, domain rules, or firewall leases.
type DomainDNSRequest struct {
	Version         int            `json:"version"`
	Receipt         NetworkReceipt `json:"receipt"`
	ExecutionCutoff time.Time      `json:"executionCutoff"`
	Query           []byte         `json:"query"`
	TCP             bool           `json:"tcp,omitempty"`
}

// Validate checks strict structural bounds on DomainDNSRequest.
func (r DomainDNSRequest) Validate() error {
	if r.Version != 1 {
		return errors.New("unsupported domain DNS request version")
	}
	if err := r.Receipt.Validate(); err != nil {
		return err
	}
	if r.ExecutionCutoff.IsZero() {
		return errors.New("execution cutoff required")
	}
	if len(r.Query) < 12 || len(r.Query) > egressdns.MaxQueryBytes {
		return errors.New("invalid DNS query wire length")
	}
	return nil
}

// DecodeDomainDNSRequest strictly decodes and validates a `net-dns` request.
// Unknown fields (including any caller-supplied addresses or grants),
// duplicates, nulls, and trailing tokens are refused.
func DecodeDomainDNSRequest(data []byte) (DomainDNSRequest, error) {
	fields, err := objectFields(data, "version", "receipt", "executionCutoff", "query", "tcp")
	if err != nil {
		return DomainDNSRequest{}, err
	}
	for _, required := range []string{"version", "receipt", "executionCutoff", "query"} {
		if _, ok := fields[required]; !ok {
			return DomainDNSRequest{}, errors.New("missing required domain DNS field")
		}
	}
	if _, err := objectFields(fields["receipt"], "version", "birth", "bootID", "namespaceDevice", "namespaceInode", "policyDigest", "compilerVersion", "planDigest", "enforcementDigest", "generation"); err != nil {
		return DomainDNSRequest{}, err
	}
	var req DomainDNSRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return DomainDNSRequest{}, errors.New("invalid domain DNS request encoding")
	}
	if err := req.Validate(); err != nil {
		return DomainDNSRequest{}, err
	}
	return req, nil
}

// DomainDNSResponse is the strict helper-to-node wire reply for `net-dns`.
type DomainDNSResponse struct {
	Version        int       `json:"version"`
	Reply          []byte    `json:"reply,omitempty"`
	RCode          uint16    `json:"rcode"`
	LeaseExpiresAt time.Time `json:"leaseExpiresAt,omitempty"`
}

// Validate checks strict structural bounds on DomainDNSResponse.
func (r DomainDNSResponse) Validate() error {
	if r.Version != 1 {
		return errors.New("unsupported domain DNS response version")
	}
	if r.RCode > 15 {
		return errors.New("invalid DNS response code")
	}
	if len(r.Reply) != 0 && (len(r.Reply) < 12 || len(r.Reply) > egressdns.MaxTCPResponseBytes) {
		return errors.New("invalid DNS reply wire length")
	}
	return nil
}

// DecodeDomainDNSResponse strictly decodes and validates a `net-dns` reply.
func DecodeDomainDNSResponse(data []byte) (DomainDNSResponse, error) {
	fields, err := objectFields(data, "version", "reply", "rcode", "leaseExpiresAt")
	if err != nil {
		return DomainDNSResponse{}, err
	}
	for _, required := range []string{"version", "rcode"} {
		if _, ok := fields[required]; !ok {
			return DomainDNSResponse{}, errors.New("missing required domain DNS response field")
		}
	}
	var resp DomainDNSResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return DomainDNSResponse{}, errors.New("invalid domain DNS response encoding")
	}
	if err := resp.Validate(); err != nil {
		return DomainDNSResponse{}, err
	}
	return resp, nil
}

// ErrDomainSetFull means a verified timeout set had no capacity for a new
// destination. No lease was installed; this is not an integrity failure.
var ErrDomainSetFull = errors.New("domain_set_full")

// QueryDomainDNS invokes the root helper `net-dns` verb for one verified slot
// DNS query. Recognized errors map through a fixed allowlist without leaking
// helper stderr or paths.
func QueryDomainDNS(ctx context.Context, helper, id string, slot int, req DomainDNSRequest) (DomainDNSResponse, error) {
	if !filepath.IsAbs(helper) || filepath.Clean(helper) != helper || !validID.MatchString(id) || slot < 1 || slot > 32767 {
		return DomainDNSResponse{}, errors.New("invalid domain DNS helper invocation")
	}
	if err := req.Validate(); err != nil {
		return DomainDNSResponse{}, err
	}
	data, err := json.Marshal(req)
	if err != nil || len(data) > NetworkInputLimit {
		return DomainDNSResponse{}, errors.New("invalid domain DNS helper input")
	}
	args := []string{"--id", id, "--slot", strconv.Itoa(slot)}
	res, used, daemonErr := CallHelperDaemon(ctx, helper, "net-dns", args, data)
	if used {
		if res.FD != nil {
			_ = res.FD.Close()
		}
		if daemonErr != nil {
			if ctx.Err() != nil {
				return DomainDNSResponse{}, ctx.Err()
			}
			diagnostic := &auditHelperErrors{}
			if res.ErrMsg != "" {
				_, _ = diagnostic.Write([]byte(res.ErrMsg))
			}
			if code := diagnostic.code(); code != "" {
				return DomainDNSResponse{}, auditReasonFailure(code)
			}
			return DomainDNSResponse{}, errors.New("network helper unavailable or refused net-dns")
		}
		if len(res.Output) > NetworkInputLimit {
			return DomainDNSResponse{}, errors.New("network response limit")
		}
		return DecodeDomainDNSResponse(res.Output)
	}
	cmd := exec.CommandContext(ctx, "sudo", append([]string{"-n", helper, "net-dns"}, args...)...)
	cmd.Stdin = bytes.NewReader(data)
	output := networkOutput{}
	diagnostic := &auditHelperErrors{}
	cmd.Stdout = &output
	cmd.Stderr = diagnostic
	if cmd.Run() != nil {
		if ctx.Err() != nil {
			return DomainDNSResponse{}, ctx.Err()
		}
		if code := diagnostic.code(); code != "" {
			return DomainDNSResponse{}, auditReasonFailure(code)
		}
		return DomainDNSResponse{}, errors.New("network helper unavailable or refused net-dns")
	}
	return DecodeDomainDNSResponse(output.data)
}
