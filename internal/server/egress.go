package server

import (
	"bytes"
	"encoding/json"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func decodeEgressFields(fields map[string]json.RawMessage) (egress.Request, error) {
	projection := make(map[string]json.RawMessage, 3)
	for _, key := range []string{"allow_internet_access", "network", "egress"} {
		if raw, ok := fields[key]; ok {
			projection[key] = raw
		}
	}
	if raw, ok := fields["allowInternetAccess"]; ok {
		if _, duplicate := projection["allow_internet_access"]; duplicate {
			return egress.Request{}, errCreateIntentShape
		}
		projection["allow_internet_access"] = raw
	}
	raw, err := json.Marshal(projection)
	if err != nil {
		return egress.Request{}, err
	}
	return egress.DecodeRequest(raw)
}

func (r *createRequest) UnmarshalJSON(data []byte) error {
	fields, err := createIntentObject(data, "templateID", "image", "autoImport", "cpuCount", "memoryMB", "diskSizeMB",
		"storageBindingID", "storageMode", "volumeMounts", "volumes", "sharedDirs", "httpPorts", "tcpPorts",
		"metadata", "envVars", "timeout", "allow_internet_access", "allowInternetAccess", "network", "egress",
		"secure", "iam", "mcp", "autoPause", "autoPauseMemory", "autoResume", "nodeSelector", "tolerations",
		"deterministic", "spawnCapability", "subSpawn", "qos")
	if err != nil {
		return err
	}
	return r.decodeFields(data, fields)
}

func (r *createRequest) decodeFields(data []byte, fields map[string]json.RawMessage) error {
	type value createRequest
	var decoded struct {
		value
		AllowInternetAccess *bool `json:"allowInternetAccess"`
	}
	// Never turn a misspelled constraint or rollout option into a default.
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	for _, name := range [...]string{"image", "autoImport", "cpuCount", "memoryMB", "diskSizeMB"} {
		if raw := fields[name]; raw != nil && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errCreateIntentShape
		}
	}
	if fields["image"] != nil && decoded.Image == "" || decoded.CPUCount < 0 || decoded.MemoryMB < 0 || decoded.DiskSizeMB < 0 {
		return errCreateIntentShape
	}
	if _, present := fields["qos"]; present && decoded.QoS == nil {
		return errCreateIntentShape
	}
	var err error
	if _, present := fields["sharedDirs"]; present {
		decoded.SharedDirs, err = firecracker.NormalizeSharedDirMounts(decoded.SharedDirs)
		if err != nil || decoded.SharedDirs == nil {
			return errCreateIntentShape
		}
	}
	if err := ValidateTolerations(decoded.Tolerations); err != nil {
		return err
	}
	if decoded.NodeSelector != nil {
		if err := ValidateLabelSelector(*decoded.NodeSelector); err != nil {
			return err
		}
		if decoded.NodeSelector.IsEmpty() {
			decoded.NodeSelector = nil
		}
	}
	if _, present := fields["httpPorts"]; present {
		if _, conflict := decoded.Metadata[guestproxy.HTTPPortsMetadata]; conflict || decoded.HTTPPorts == nil {
			return errCreateIntentShape
		}
		// An explicit [] closes every application port; omission keeps the node defaults.
		if len(decoded.HTTPPorts) != 0 {
			decoded.HTTPPorts, err = guestproxy.NormalizeSandboxHTTPPorts(decoded.HTTPPorts, 0)
			if err != nil {
				return err
			}
		}
	}
	decoded.TCPPorts, err = guestproxy.NormalizeTCPPorts(decoded.TCPPorts)
	if err != nil {
		return err
	}
	egressFields := fields
	var networkRules map[string][]e2bNetworkRule
	if rawNet, ok := fields["network"]; ok {
		stripped, rules, hasRules, rErr := extractNetworkRules(rawNet)
		if rErr != nil {
			return rErr
		}
		if hasRules {
			egressFields = make(map[string]json.RawMessage, len(fields))
			for k, v := range fields {
				egressFields[k] = v
			}
			egressFields["network"] = stripped
			networkRules = rules
			decoded.hasNetworkRules = true
		}
	}
	policy, err := decodeEgressFields(egressFields)
	if err != nil {
		return err
	}
	if decoded.AllowInternetAccess != nil {
		decoded.AllowInternet = decoded.AllowInternetAccess
	}
	decoded.egress = policy
	decoded.networkRules = networkRules
	*r = createRequest(decoded.value)
	return nil
}

func effectiveEgress(captured egress.Captured) map[string]any {
	effective, dns := captured.Effective, captured.DNS
	if effective == nil {
		effective = []egress.Rule{}
	}
	if dns == nil {
		dns = []egress.Rule{}
	}
	out := map[string]any{"version": captured.Version, "digest": captured.Digest,
		"effective": effective, "dns": dns, "ipv6": captured.IPv6}
	if len(captured.Domains) > 0 {
		out["domains"] = captured.Domains
	}
	if len(captured.DomainDeny) > 0 {
		out["domainDeny"] = captured.DomainDeny
	}
	if len(captured.CredentialRoutes) > 0 {
		out["credentialRoutes"] = captured.CredentialRoutes
	}
	if len(captured.BrokerHosts) > 0 {
		out["brokerHosts"] = captured.BrokerHosts
	}
	return out
}
