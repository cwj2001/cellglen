package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type domainQueryDeps struct {
	lockSlot     func(int) (func(), error)
	loadRecord   func(string, int) (state, error)
	isVMMLive    func(firecracker.RunIdentity) (bool, error)
	inspectNet   func(state) (uint32, error)
	hostAddrs    func() ([]netip.Addr, error)
	jailConfig   func() firecracker.JailConfig
	newTransport func([]netip.AddrPort) (egressdns.Transport, error)
	inNetNS      func(string, func() error) error
	leaseDeps    domainLeaseDeps
	clock        func() time.Time
}

func (d domainQueryDeps) validate() (domainQueryDeps, error) {
	if d.lockSlot == nil || d.loadRecord == nil || d.isVMMLive == nil || d.inspectNet == nil ||
		d.hostAddrs == nil || d.jailConfig == nil || d.newTransport == nil || d.inNetNS == nil {
		return d, errors.New("incomplete domain DNS helper dependencies")
	}
	if d.clock == nil {
		d.clock = time.Now
	}
	ld, err := d.leaseDeps.validate()
	if err != nil {
		return d, err
	}
	d.leaseDeps = ld
	return d, nil
}

func extractPinnedResolvers(dnsRules []egress.Rule) []netip.AddrPort {
	var out []netip.AddrPort
	seen := make(map[netip.Addr]struct{}, len(dnsRules))
	for _, r := range dnsRules {
		addr := r.CIDR.Addr().Unmap()
		if !addr.IsValid() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, netip.AddrPortFrom(addr, 53))
	}
	return out
}

// buildSlotDomainPolicy derives the authoritative DomainDestinationPolicy for
// an already-applied, root-owned slot capture via live-slot reconstruction
// (analogous to Reconstruct vs Compile). It preserves the slot's immutable
// captured domain rules without re-running admission CheckRestore against
// captured.Effective, while still enforcing static protections, current
// operator Protected prefixes, current concrete host/slot/control/gateway
// topology, and only the slot's frozen DomainProtectedAllow exceptions.
func buildSlotDomainPolicy(cfg firecracker.JailConfig, s state, inventory []netip.Addr) (*egress.DomainDestinationPolicy, error) {
	if s.Policy == nil || len(s.Policy.Domains) == 0 || len(s.Policy.DNS) == 0 {
		return nil, errors.New("slot has no captured domain policy")
	}
	top, err := networkTopology(cfg, s.Index, inventory)
	if err != nil {
		return nil, err
	}
	top.PublishedTCP = s.PublishedTCP
	top.Generation = s.Receipt.FilterGeneration()
	if !s.Policy.IPv6 {
		top.Guest6, top.Gateway6, top.UplinkHost6, top.UplinkPeer6 = netip.Addr{}, netip.Addr{}, netip.Addr{}, netip.Addr{}
	}
	return egress.ReconstructDomainDestinationPolicyForTopology(*s.Policy, cfg.Egress.Protected, top)
}

// A port publication changes the full plan and enforcement digests, but
// never the authenticated egress epoch, namespace or captured DNS authority.
func newerPublication(current, prior firecracker.NetworkReceipt) bool {
	return current.Generation > prior.Generation && current.FilterGeneration() == prior.FilterGeneration() &&
		current.Birth == prior.Birth && current.BootID == prior.BootID &&
		current.NamespaceDevice == prior.NamespaceDevice && current.NamespaceInode == prior.NamespaceInode &&
		current.PolicyDigest == prior.PolicyDigest && current.Validate() == nil
}

func runDomainDNSQuery(
	ctx context.Context,
	id string,
	slot int,
	req firecracker.DomainDNSRequest,
	rawDeps domainQueryDeps,
) (firecracker.DomainDNSResponse, error) {
	if !identifier.MatchString(id) || slot < 1 || slot > 32767 {
		return firecracker.DomainDNSResponse{}, errors.New("invalid domain DNS slot identity")
	}
	if err := req.Validate(); err != nil {
		return firecracker.DomainDNSResponse{}, err
	}
	deps, err := rawDeps.validate()
	if err != nil {
		return firecracker.DomainDNSResponse{}, err
	}

	// Phase 1: Under slotLock, verify live slot custody, exact application
	// receipt, VMM liveness, native enforcement integrity, and execution cutoff,
	// then snapshot immutable inputs and release the lock before network I/O.
	unlock, err := deps.lockSlot(slot)
	if err != nil {
		return firecracker.DomainDNSResponse{}, err
	}
	var (
		expectedVMM          firecracker.RunIdentity
		expectedReceipt      firecracker.NetworkReceipt
		expectedPolicyDigest string
		resolvers            []netip.AddrPort
		dp                   *egress.DomainDestinationPolicy
	)
	phase1Err := func() error {
		defer unlock()
		s, err := deps.loadRecord(id, slot)
		if err != nil {
			return err
		}
		if s.Policy == nil || len(s.Policy.Domains) == 0 || len(s.Policy.DNS) == 0 {
			return errors.New("slot has no captured domain policy")
		}
		if s.Receipt != req.Receipt {
			if newerPublication(s.Receipt, req.Receipt) {
				// The node has not received the new publication yet. Do not
				// authorize a stale request or fence a healthy sandbox.
				return errors.New("DNS receipt superseded by port publication")
			}
			return errors.New("network policy receipt missing or incompatible")
		}
		if s.VMM.PID == 0 {
			return errors.New("VMM is not live")
		}
		alive, err := deps.isVMMLive(s.VMM)
		if err != nil || !alive {
			return errors.New("VMM is not live")
		}
		if _, err := deps.inspectNet(s); err != nil {
			return err
		}
		if !deps.clock().Before(req.ExecutionCutoff) {
			return errors.New("sandbox execution cutoff expired")
		}
		inv, err := deps.hostAddrs()
		if err != nil {
			return err
		}
		dp, err = buildSlotDomainPolicy(deps.jailConfig(), s, inv)
		if err != nil {
			return err
		}
		resolvers = extractPinnedResolvers(s.Policy.DNS)
		if len(resolvers) == 0 {
			return errors.New("slot has no pinned numeric resolvers")
		}
		expectedVMM = s.VMM
		expectedReceipt = s.Receipt
		expectedPolicyDigest = s.Policy.Digest
		return nil
	}()
	if phase1Err != nil {
		return firecracker.DomainDNSResponse{}, phase1Err
	}

	transport, err := deps.newTransport(resolvers)
	if err != nil {
		return firecracker.DomainDNSResponse{}, err
	}

	// Phase 2: Forward query unlocked; before installing any kernel lease,
	// re-acquire slotLock and re-verify the same live VMM and filter epoch,
	// policy digest, current enforcement integrity, and execution cutoff.
	var fatalErr error
	var setFull bool
	var confirmedLease time.Time
	installer := egressdns.LeaseInstallerFunc(func(ic context.Context, ireq egressdns.InstallRequest) (egressdns.InstallReceipt, error) {
		unlock2, err := deps.lockSlot(slot)
		if err != nil {
			fatalErr = err
			return egressdns.InstallReceipt{}, err
		}
		defer unlock2()

		s2, err := deps.loadRecord(id, slot)
		if err != nil {
			fatalErr = err
			return egressdns.InstallReceipt{}, err
		}
		if s2.Policy == nil || len(s2.Policy.Domains) == 0 || s2.Policy.Digest != expectedPolicyDigest {
			fatalErr = errors.New("network policy receipt missing or incompatible")
			return egressdns.InstallReceipt{}, fatalErr
		}
		if s2.Receipt != expectedReceipt && !newerPublication(s2.Receipt, expectedReceipt) {
			fatalErr = errors.New("network policy receipt missing or incompatible")
			return egressdns.InstallReceipt{}, fatalErr
		}
		if s2.VMM != expectedVMM || s2.VMM.PID == 0 {
			fatalErr = errors.New("VMM identity changed during DNS exchange")
			return egressdns.InstallReceipt{}, fatalErr
		}
		alive2, err := deps.isVMMLive(s2.VMM)
		if err != nil || !alive2 {
			fatalErr = errors.New("VMM exited during DNS exchange")
			return egressdns.InstallReceipt{}, fatalErr
		}
		setCapacity, err := deps.inspectNet(s2)
		if err != nil {
			fatalErr = err
			return egressdns.InstallReceipt{}, err
		}
		if !deps.clock().Before(req.ExecutionCutoff) {
			fatalErr = errors.New("sandbox execution cutoff expired")
			return egressdns.InstallReceipt{}, fatalErr
		}
		inv2, err := deps.hostAddrs()
		if err != nil {
			fatalErr = err
			return egressdns.InstallReceipt{}, err
		}
		dp2, err := buildSlotDomainPolicy(deps.jailConfig(), s2, inv2)
		if err != nil {
			fatalErr = err
			return egressdns.InstallReceipt{}, err
		}

		var receipt egressdns.InstallReceipt
		leaseDeps := deps.leaseDeps
		leaseDeps.setCapacity = setCapacity
		nsErr := deps.inNetNS(namespace(slot), func() error {
			var applyErr error
			receipt, applyErr = applySlotDomainLeases(ic, &s2, dp2, ireq, leaseDeps)
			return applyErr
		})
		if nsErr != nil {
			setFull = errors.Is(nsErr, errDomainLeaseSetFull)
			return egressdns.InstallReceipt{}, nsErr
		}
		confirmedLease = receipt.ConfirmedExpiresAt
		return receipt, nil
	})

	fwd, err := egressdns.NewForwarder(egressdns.Config{
		Policy:          dp,
		Transport:       transport,
		Installer:       installer,
		Clock:           deps.clock,
		ExecutionCutoff: func() time.Time { return req.ExecutionCutoff },
	})
	if err != nil {
		return firecracker.DomainDNSResponse{}, err
	}

	res, handleErr := fwd.HandleQuery(ctx, req.Query, req.TCP)
	if fatalErr != nil {
		return firecracker.DomainDNSResponse{}, fatalErr
	}
	if !deps.clock().Before(req.ExecutionCutoff) {
		return firecracker.DomainDNSResponse{}, errors.New("sandbox execution cutoff expired")
	}
	if setFull {
		return firecracker.DomainDNSResponse{}, firecracker.ErrDomainSetFull
	}
	if len(res.Reply) > 0 {
		resp := firecracker.DomainDNSResponse{
			Version: 1,
			Reply:   res.Reply,
			RCode:   uint16(res.RCode),
		}
		if res.RCode == 0 && !confirmedLease.IsZero() {
			resp.LeaseExpiresAt = confirmedLease.UTC()
		}
		if err := resp.Validate(); err != nil {
			return firecracker.DomainDNSResponse{}, err
		}
		return resp, nil
	}
	if handleErr != nil {
		return firecracker.DomainDNSResponse{}, handleErr
	}
	return firecracker.DomainDNSResponse{}, errors.New("empty DNS forwarder result")
}

func (h *authority) inspectDomainSetCapacity(s state) (uint32, error) {
	_, plan, err := h.inspectNetworkWithInventory(s)
	if err != nil {
		return 0, err
	}
	if len(plan.DomainSets) == 0 {
		return 0, errors.New("verified DNS slot has no domain sets")
	}
	return plan.DomainSets[0].MaxSize, nil
}

func (h *authority) handleDomainDNS(ctx context.Context, id string, slot int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
	deps := domainQueryDeps{
		lockSlot:   h.lockSlot,
		loadRecord: h.recordFor,
		isVMMLive:  live,
		inspectNet: h.inspectDomainSetCapacity,
		hostAddrs:  h.hostAddresses,
		jailConfig: func() firecracker.JailConfig { return h.config },
		newTransport: func(resolvers []netip.AddrPort) (egressdns.Transport, error) {
			return egressdns.NewNumericTransport(resolvers, egressdns.DefaultUpstreamTimeout)
		},
		inNetNS: inNetworkNamespace,
		leaseDeps: domainLeaseDeps{
			saveState: h.save,
			runNFT: func(runCtx context.Context, script string) error {
				native, err := useNFTNetlink(h.config.NFTBackend)
				if err != nil {
					return err
				}
				if native {
					return applyDomainLeaseScriptNetlink(runCtx, script)
				}
				c := exec.CommandContext(runCtx, "nft", "-f", "-")
				c.Stdin = strings.NewReader(script)
				out, err := c.CombinedOutput()
				if err != nil {
					return fmt.Errorf("nft: %w: %s", err, out)
				}
				return nil
			},
			readSet: egressdns.ReadSetElementsNetlink,
			clock:   time.Now,
		},
		clock: time.Now,
	}
	return runDomainDNSQuery(ctx, id, slot, req, deps)
}

func handleDomainDNS(ctx context.Context, id string, slot int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
	return current.handleDomainDNS(ctx, id, slot, req)
}
