package firecracker

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/egress"
)

const NetworkInputLimit = 512 << 10

// StorageEndpoint is a selected, trusted storage pin, not a general egress
// expression. "host" denotes only the helper's fixed gateway/host translation.
type StorageEndpoint struct {
	Address string `json:"address"`
	Port    uint16 `json:"port"`
}

type NetworkRequest struct {
	Request egress.Request    `json:"request"`
	Storage []StorageEndpoint `json:"storage,omitempty"`
}

type NetworkPlan struct {
	Policy                egress.Captured   `json:"policy"`
	Restore               bool              `json:"restore,omitempty"`
	HostStoragePorts      []uint16          `json:"hostStoragePorts,omitempty"`
	CredentialBrokerPorts []uint16          `json:"credentialBrokerPorts,omitempty"`
	RequestedConnLimit    *egress.ConnLimit `json:"requestedConnLimit,omitempty"`
	// On net-update omission preserves both fields; supplying either replaces
	// the entire publication, including an explicit empty set.
	PublishedTCP       []uint16           `json:"publishedTCP,omitzero"`
	PublishedTCPRanges []egress.PortRange `json:"publishedTCPRanges,omitzero"`
}

// NetworkReceipt records a completed application, not desired policy. Native
// inspection must match NamespaceDevice/Inode and EnforcementDigest before use.
type NetworkReceipt struct {
	Version           int    `json:"version"`
	Birth             string `json:"birth"`
	BootID            string `json:"bootID"`
	NamespaceDevice   uint64 `json:"namespaceDevice"`
	NamespaceInode    uint64 `json:"namespaceInode"`
	PolicyDigest      string `json:"policyDigest"`
	CompilerVersion   int    `json:"compilerVersion"`
	PlanDigest        string `json:"planDigest"`
	EnforcementDigest string `json:"enforcementDigest"`
	Generation        uint32 `json:"generation"`
	// Publication-only updates advance Generation without changing the
	// conntrack marks or NFLOG prefixes of the installed egress rules.
	EgressGeneration uint32 `json:"egressGeneration,omitempty"`
}

// FilterGeneration is the epoch encoded in kernel marks and NFLOG records.
// Original and fully replaced installations use the receipt generation.
func (r NetworkReceipt) FilterGeneration() uint32 {
	if r.EgressGeneration != 0 {
		return r.EgressGeneration
	}
	return r.Generation
}

func validateReceiptFields(data []byte) error {
	fields, err := objectFields(data, "version", "birth", "bootID", "namespaceDevice", "namespaceInode", "policyDigest", "compilerVersion", "planDigest", "enforcementDigest", "generation", "egressGeneration")
	if err != nil {
		return err
	}
	delete(fields, "egressGeneration")
	if len(fields) != 10 {
		return errors.New("missing network receipt field")
	}
	return nil
}

// GuestNetwork is helper-derived runtime configuration for this exact slot and
// capture, delivered with the application receipt, never caller-supplied text.
type GuestNetwork struct {
	Slot         int        `json:"slot"`
	PolicyDigest string     `json:"policyDigest"`
	IPv6         *GuestIPv6 `json:"ipv6,omitempty"`
}

type GuestIPv6 struct {
	Address netip.Prefix `json:"address"`
	Gateway netip.Addr   `json:"gateway"`
}

func (g GuestNetwork) Validate(slot int, policy egress.Captured) error {
	if slot < 1 || slot > 32767 || g.Slot != slot || g.PolicyDigest != policy.Digest || (g.IPv6 != nil) != policy.IPv6 {
		return errors.New("guest network does not match captured slot")
	}
	if v := g.IPv6; v != nil {
		a := v.Address.Addr()
		if !a.Is6() || a.Is4In6() || !a.IsGlobalUnicast() || v.Address.Bits() != 64 ||
			!v.Gateway.Is6() || v.Gateway.Is4In6() || !v.Gateway.IsGlobalUnicast() ||
			a == v.Gateway || !v.Address.Contains(v.Gateway) {
			return errors.New("invalid routed guest IPv6 configuration")
		}
	}
	return nil
}

type NetworkResult struct {
	Namespace string         `json:"namespace"`
	Tap       string         `json:"tap"`
	GuestMAC  string         `json:"guestMAC"`
	Guest     GuestNetwork   `json:"guest"`
	Receipt   NetworkReceipt `json:"receipt"`
}

// objectFields uses exact field spelling, rejects duplicates before projection,
// and leaves nested declarations to their own strict decoders.
func objectFields(data []byte, allowed ...string) (map[string]json.RawMessage, error) {
	if len(data) == 0 || len(data) > NetworkInputLimit || !utf8.Valid(data) {
		return nil, errors.New("invalid helper JSON input")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("helper JSON object required")
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		token, err = d.Token()
		key, ok := token.(string)
		if err != nil || !ok || !slices.Contains(allowed, key) {
			return nil, errors.New("unsupported helper field")
		}
		if _, ok = out[key]; ok {
			return nil, errors.New("duplicate helper field")
		}
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil, errors.New("invalid helper field")
		}
		out[key] = raw
	}
	if token, err = d.Token(); err != nil || token != json.Delim('}') {
		return nil, errors.New("invalid helper JSON object")
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("trailing helper JSON")
	}
	return out, nil
}

func DecodeNetworkPlan(data []byte) (NetworkPlan, error) {
	fields, err := objectFields(data, "policy", "hostStoragePorts", "credentialBrokerPorts", "restore", "publishedTCP", "publishedTCPRanges", "requestedConnLimit")
	if err != nil {
		return NetworkPlan{}, err
	}
	p, err := egress.DecodeCaptured(fields["policy"])
	if err != nil {
		return NetworkPlan{}, err
	}
	result := NetworkPlan{Policy: p}
	if raw, present := fields["requestedConnLimit"]; present {
		var limit egress.ConnLimit
		if err := json.Unmarshal(raw, &limit); err != nil {
			return NetworkPlan{}, err
		}
		if err := limit.Validate(); err != nil {
			return NetworkPlan{}, err
		}
		result.RequestedConnLimit = &limit
	}
	if raw, present := fields["publishedTCP"]; present {
		if json.Unmarshal(raw, &result.PublishedTCP) != nil || len(result.PublishedTCP) > egress.MaxRules || slices.Contains(result.PublishedTCP, 0) {
			return NetworkPlan{}, errors.New("invalid published ports")
		}
		slices.Sort(result.PublishedTCP)
		result.PublishedTCP = slices.Compact(result.PublishedTCP)
	}
	if raw, present := fields["publishedTCPRanges"]; present {
		// json.Unmarshal into [2]uint16 would silently discard extra endpoints.
		var pairs [][]uint16
		if json.Unmarshal(raw, &pairs) != nil || len(pairs) > egress.MaxRules {
			return NetworkPlan{}, errors.New("invalid published port ranges")
		}
		ranges := make([]egress.PortRange, len(pairs))
		for n, pair := range pairs {
			if len(pair) != 2 {
				return NetworkPlan{}, errors.New("invalid published port interval")
			}
			ranges[n] = egress.PortRange(pair)
		}
		result.PublishedTCPRanges, err = egress.NormalizePublishedTCPRanges(ranges)
		if err != nil {
			return NetworkPlan{}, err
		}
	}
	if raw, present := fields["restore"]; present {
		if json.Unmarshal(raw, &result.Restore) != nil {
			return NetworkPlan{}, errors.New("invalid network restore intent")
		}
	}
	if raw, ok := fields["hostStoragePorts"]; ok {
		if json.Unmarshal(raw, &result.HostStoragePorts) != nil || len(result.HostStoragePorts) > egress.MaxRules {
			return NetworkPlan{}, errors.New("invalid storage ports")
		}
	}
	for _, port := range result.HostStoragePorts {
		if port == 0 {
			return NetworkPlan{}, errors.New("invalid storage port")
		}
	}
	slices.Sort(result.HostStoragePorts)
	result.HostStoragePorts = slices.Compact(result.HostStoragePorts)
	if raw, ok := fields["credentialBrokerPorts"]; ok {
		if json.Unmarshal(raw, &result.CredentialBrokerPorts) != nil || len(result.CredentialBrokerPorts) > egress.MaxCredentialBrokerPorts {
			return NetworkPlan{}, errors.New("invalid credential broker ports")
		}
	}
	if !result.Policy.HasBroker() && len(result.CredentialBrokerPorts) > 0 {
		return NetworkPlan{}, errors.New("credential broker ports require credential routes")
	}
	for _, port := range result.CredentialBrokerPorts {
		if port == 0 || port == 53 {
			return NetworkPlan{}, errors.New("invalid credential broker port")
		}
		if slices.Contains(result.HostStoragePorts, port) {
			return NetworkPlan{}, errors.New("host storage port conflicts with slot credential broker")
		}
	}
	slices.Sort(result.CredentialBrokerPorts)
	result.CredentialBrokerPorts = slices.Compact(result.CredentialBrokerPorts)
	return result, nil
}

func DecodeNetworkRequest(data []byte) (NetworkRequest, error) {
	fields, err := objectFields(data, "request", "storage")
	if err != nil {
		return NetworkRequest{}, err
	}
	// Workload declarations are authenticated internal values. Infrastructure pins
	// must come exclusively from the separately bounded storage projection.
	r, err := egress.DecodeDeclaration(fields["request"])
	if err != nil {
		return NetworkRequest{}, err
	}
	if len(r.Infrastructure) != 0 {
		return NetworkRequest{}, errors.New("storage pins required for infrastructure")
	}
	result := NetworkRequest{Request: r}
	if raw, ok := fields["storage"]; ok {
		var endpoints []json.RawMessage
		if json.Unmarshal(raw, &endpoints) != nil || len(endpoints) > egress.MaxRules {
			return NetworkRequest{}, errors.New("invalid storage endpoints")
		}
		for _, raw := range endpoints {
			f, e := objectFields(raw, "address", "port")
			if e != nil {
				return NetworkRequest{}, e
			}
			var endpoint StorageEndpoint
			if json.Unmarshal(f["address"], &endpoint.Address) != nil || json.Unmarshal(f["port"], &endpoint.Port) != nil || endpoint.Address == "" || endpoint.Port == 0 {
				return NetworkRequest{}, errors.New("invalid storage endpoint")
			}
			result.Storage = append(result.Storage, endpoint)
		}
	}
	return result, nil
}
