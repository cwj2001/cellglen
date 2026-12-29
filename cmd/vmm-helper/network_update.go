package main

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/google/nftables"
)

// The slot still holds the last committed receipt and its lease journal while
// this intent is present. Only the namespace transaction can install Marker.
// Revision fences any intervening nft writer, including after a lost ACK.
type networkUpdateIntent struct {
	Input                firecracker.NetworkPlan `json:"input"`
	PlanDigest           string                  `json:"planDigest"`
	MaxDomainSetElements uint32                  `json:"maxDomainSetElements,omitempty"`
	ResizeDomainSets     bool                    `json:"resizeDomainSets,omitempty"`
	ConnLimit            *egress.ConnLimit       `json:"connLimit,omitempty"`
	UpdateConnLimit      bool                    `json:"updateConnLimit,omitempty"`
	Marker               string                  `json:"marker"`
	Revision             uint32                  `json:"revision"`
	Native               bool                    `json:"native"`
}

func (u *networkUpdateIntent) UnmarshalJSON(data []byte) error {
	type intent networkUpdateIntent
	wire := struct {
		*intent
		ConnLimit slotConnLimit `json:"connLimit"`
	}{intent: (*intent)(u)}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	u.ConnLimit = wire.ConnLimit.value
	return validateInstalledConnLimit(u.ConnLimit)
}

func (u *networkUpdateIntent) publicationOnly(s state) bool {
	return !u.ResizeDomainSets && !u.UpdateConnLimit &&
		s.Policy.Digest == u.Input.Policy.Digest && slices.Equal(s.CredentialBrokerPorts, u.Input.CredentialBrokerPorts)
}

func (u *networkUpdateIntent) validate(s state) error {
	if s.Policy == nil || u.Input.RequestedConnLimit != nil ||
		u.publicationOnly(s) && !egress.EqualConnLimit(u.ConnLimit, s.ConnLimit) {
		return errors.New("invalid pending network connection limit")
	}
	return nil
}

func (u *networkUpdateIntent) nextState(s state) state {
	s.PendingNetwork = nil
	if u.publicationOnly(s) {
		// Lease bounds are indexed by authenticated set name and address, not
		// receipt generation. Keep both committed and pending deadlines intact.
		s.Receipt.EgressGeneration = s.Receipt.FilterGeneration()
	} else {
		s.Receipt.EgressGeneration = 0
		s.DomainLeases = nil
		s.ConnLimit = u.ConnLimit
	}
	s.Policy = &u.Input.Policy
	s.CredentialBrokerPorts = u.Input.CredentialBrokerPorts
	s.PublishedTCP, s.PublishedTCPRanges = u.Input.PublishedTCP, u.Input.PublishedTCPRanges
	s.Receipt.Generation++
	s.Receipt.PolicyDigest, s.Receipt.PlanDigest = s.Policy.Digest, u.PlanDigest
	s.MaxDomainSetElements = u.MaxDomainSetElements
	s.EnforcementDigestFormat = digestFormatCLI
	if u.Native {
		s.EnforcementDigestFormat = digestFormatNetlink
	}
	return s
}

func (h *authority) slotNFTRevision(n int, marker string) (uint32, error) {
	if h.netOps != nil && h.netOps.slotNFTRevision != nil {
		return h.netOps.slotNFTRevision(n, marker)
	}
	var revision uint32
	err := inNetworkNamespace(namespace(n), func() error {
		conn, err := newNFTReader()
		if err != nil {
			return err
		}
		defer conn.CloseLasting()
		if marker != "" {
			table := &nftables.Table{Family: nftables.TableFamilyINet, Name: vmmTableName}
			chain, err := conn.ListChain(table, marker)
			if err != nil || chain.Name != marker || chain.Hooknum != nil {
				return errNFTMismatch
			}
		}
		revision, err = conn.generation()
		return err
	})
	return revision, err
}

// recoverNetworkUpdate runs only with exclusive slot custody. No replay:
// reapplying an egress update could revoke freshly installed kernel state.
// Neither a changed digest alone nor an arbitrary one-step revision advance
// is sufficient evidence that this particular update committed.
func (h *authority) recoverNetworkUpdate(s *state) error {
	u := s.PendingNetwork
	if s.Policy == nil || s.Receipt.Validate() != nil || s.Receipt.PolicyDigest != s.Policy.Digest ||
		u.Marker == "" || s.Receipt.Generation >= 65535 {
		return errors.New("invalid pending network update")
	}
	dev, ino, err := h.netnsIdentity(s.Index)
	if err != nil {
		return err
	}
	if dev != s.Receipt.NamespaceDevice || ino != s.Receipt.NamespaceInode {
		return errors.New("network namespace identity mismatch")
	}
	h.invalidateDigestCache(s.Index)
	revision, err := h.slotNFTRevision(s.Index, "")
	if err != nil {
		return err
	}
	next := *s
	switch revision {
	case u.Revision:
		// The helper died before commit. Only discard the intent after
		// verifying the complete previous installation, including leases.
		if err := h.inspectNetwork(next); err != nil {
			return err
		}
		next.PendingNetwork = nil
	case u.Revision + 1:
		next = u.nextState(next)
		inventory, err := h.listHostAddresses()
		if err != nil {
			return err
		}
		if _, err := recordedNetworkPlan(h.config, next, inventory); err != nil {
			return err
		}
		next.Receipt.EnforcementDigest, err = h.enforcementDigest(next)
		if err != nil {
			return err
		}
		end, err := h.slotNFTRevision(s.Index, u.Marker)
		if err != nil {
			return err
		}
		if end != revision {
			return errNFTMismatch
		}
	default:
		return errNFTMismatch
	}
	if err := h.save(next); err != nil {
		return err
	}
	*s = next
	return nil
}
