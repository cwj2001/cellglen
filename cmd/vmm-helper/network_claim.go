package main

import (
	"crypto/rand"
	"errors"
	"io"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// IPv6 is part of the signed host ceiling, not a grant to the anonymous VM.
func isAnonymousStandbyPolicy(s state) error {
	p := s.Policy
	if p == nil || p.Request.Native == nil || p.Request.Native.Mode != egress.Deny ||
		len(p.Effective) != 0 || len(p.Domains) != 0 || len(p.DNS) != 0 || len(p.Infrastructure) != 0 ||
		len(p.ProtectedAllow) != 0 || len(p.DomainProtectedAllow) != 0 || p.HasBroker() || p.HasCredentialRoutes() || len(p.BrokerHosts) != 0 ||
		len(s.PublishedTCP) != 0 || len(s.PublishedTCPRanges) != 0 || len(s.HostStoragePorts) != 0 || len(s.CredentialBrokerPorts) != 0 || s.Restore {
		return errors.New("standby requires an anonymous default-deny network")
	}
	return nil
}

// Authenticate the existing installation without interpreting its capture
// against today's ceiling. Only the incoming tenant plan needs fresh admission.
func (h *authority) verifyAnonymousStandby(c firecracker.JailConfig, s state) error {
	if err := s.validateStandby(c); err != nil {
		return err
	}
	if err := isAnonymousStandbyPolicy(s); err != nil {
		return err
	}
	if err := h.verifyStandbyBinary(s); err != nil {
		return err
	}
	if err := egress.ValidateCaptured(*s.Policy); err != nil {
		return err
	}
	if err := h.verifyNetworkIdentity(s); err != nil {
		return err
	}
	return h.verifyNetworkEnforcement(s)
}

// The slot lock spans validation, replacement and receipt publication. No
// tenant refusal is a replay proof: the worker still owns a paused monitor.
func (h *authority) claimNetwork(s state, run firecracker.RunIdentity, data []byte, out io.Writer) error {
	if s.AirGapped || s.NetworkClaimed {
		return errors.New("standby has no anonymous network to claim")
	}
	if err := s.checkPreparedBirth(run); err != nil {
		return err
	}
	m, err := h.openBootMonitor(s)
	if err != nil {
		return err
	}
	defer m.close()
	rejected := false
	err = h.currentBootPolicy(func(c firecracker.JailConfig) error {
		if err := h.verifyAnonymousStandby(c, s); err != nil {
			rejected = true
			return err
		}
		// Replacing the rules cannot readdress the host veth or the slot.
		if s.Policy.IPv6 && (c.NetworkIPv6 == nil || s.NetworkIPv6 == nil || *c.NetworkIPv6 != *s.NetworkIPv6) {
			return errBootPolicyChanged
		}
		// DecodeNetworkPlan bounds and normalizes both port declarations.
		input, err := firecracker.DecodeNetworkPlan(data)
		if err != nil {
			return err
		}
		if input.Restore || len(input.HostStoragePorts) != 0 || len(input.CredentialBrokerPorts) != 0 ||
			input.Policy.HasBroker() || input.Policy.HasCredentialRoutes() || len(input.Policy.BrokerHosts) != 0 {
			return errors.New("standby requires a fresh network without storage or credential broker ports")
		}
		inventory, err := h.listHostAddressesForIPv6(c.NetworkIPv6)
		if err != nil {
			return err
		}
		plan, err := compileNetwork(c, s.Index, input, inventory, input.PublishedTCP)
		if err != nil {
			return err
		}
		if input.Policy.IPv6 != s.Policy.IPv6 {
			return errBootPolicyChanged
		}
		host, peer, err := addresses(s.Index)
		if err != nil {
			return err
		}
		nat, err := buildNamespaceNATIR(plan, host, peer, input.PublishedTCP, nil, nil, input.Policy)
		if err != nil {
			return err
		}
		native, err := useNFTNetlink(c.NFTBackend)
		if err != nil {
			return err
		}

		// A crash between these two publications leaves a retirement-only slot.
		s.NetworkClaiming = true
		if err := h.save(s); err != nil {
			return err
		}
		h.invalidateDigestCache(s.Index)
		if err := h.replaceSlotNS(s, plan, nat, native); err != nil {
			rejected = true
			return err
		}
		s.Policy = &input.Policy
		s.PublishedTCP, s.PublishedTCPRanges = input.PublishedTCP, input.PublishedTCPRanges
		s.EgressAudit = new(c.AuditSettings())
		s.RequestedConnLimit = input.RequestedConnLimit
		s.Receipt = firecracker.NetworkReceipt{
			Version: 1, Generation: 1, Birth: rand.Text(), BootID: s.Receipt.BootID,
			NamespaceDevice: s.Receipt.NamespaceDevice, NamespaceInode: s.Receipt.NamespaceInode,
			PolicyDigest: input.Policy.Digest, CompilerVersion: input.Policy.CompilerVersion,
		}
		s.recordNetworkPlan(plan)
		s.NetworkClaiming, s.NetworkClaimed = false, true
		return h.issueNetworkReceiptWithConfig(c, &s, out, namespaceProjection{})
	})
	if rejected || errors.Is(err, errBootPolicyChanged) {
		return s.failClaim(err, true)
	}
	return err
}

func (h *authority) replaceSlotNS(s state, plan egress.RulesetPlan, nat namespaceNATIR, native bool) error {
	if h.netOps != nil && h.netOps.replaceSlotNS != nil {
		return h.netOps.replaceSlotNS(s, plan, nat, native)
	}
	ns, err := absolute(netnsDir+"/"+namespace(s.Index), unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer ns.Close()
	st, err := statFile(ns)
	if err != nil {
		return err
	}
	if uint64(st.Dev) != s.Receipt.NamespaceDevice || st.Ino != s.Receipt.NamespaceInode {
		return errors.New("network namespace identity mismatch before replacement")
	}
	return inPinnedNetworkNamespace(ns, func() error {
		return ReplaceNamespacePlan(plan, nat, native)
	})
}
