package server

import (
	"bytes"
	"encoding/json"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func decodeEgressFields(fields map[string]json.RawMessage) (egress.Request, error) {
	projection := make(map[string]json.RawMessage, 3)
	for _, key := range []string{"allow_internet_access", "network", "egress"} {
		if raw, ok := fields[key]; ok {
			projection[key] = raw
		}
	}
	raw, err := json.Marshal(projection)
	if err != nil {
		return egress.Request{}, err
	}
	return egress.DecodeRequest(raw)
}

func (r *createRequest) UnmarshalJSON(data []byte) error {
	fields, err := createIntentObject(data, "templateID", "storageBindingID", "storageMode", "volumeMounts", "volumes", "tcpPorts", "metadata", "envVars", "timeout", "allow_internet_access", "network", "egress", "secure", "iam", "mcp", "autoPause", "autoPauseMemory", "autoResume", "nodeSelector", "tolerations")
	if err != nil {
		return err
	}
	type value createRequest
	var decoded value
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if raw, ok := fields["tolerations"]; ok {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&decoded.Tolerations); err != nil {
			return err
		}
		if err := ValidateTolerations(decoded.Tolerations); err != nil {
			return err
		}
	}
	if raw, ok := fields["nodeSelector"]; ok {
		// Never turn a misspelled hard constraint into unrestricted placement.
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&decoded.nodeSelector); err != nil {
			return err
		}
		if decoded.nodeSelector != nil {
			if err := ValidateLabelSelector(*decoded.nodeSelector); err != nil {
				return err
			}
			if decoded.nodeSelector.IsEmpty() {
				decoded.nodeSelector = nil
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
		}
	}
	policy, err := decodeEgressFields(egressFields)
	if err != nil {
		return err
	}
	decoded.egress = policy
	decoded.networkRules = networkRules
	*r = createRequest(decoded)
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
