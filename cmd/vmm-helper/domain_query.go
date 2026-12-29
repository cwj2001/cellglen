package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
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

// A source lends authority for exactly one locked phase. Never keep a slot
// operation, artifact FD or policy lock live during an upstream exchange.
type domainQuerySource func(ctx context.Context, install bool, use func(domainQueryDeps, policyFileStamp) error) error

func dnsPolicyLock(ctx context.Context, path string, lock func(string) (io.Closer, error), install bool) (io.Closer, error) {
	l, err := lock(path)
	if !install || !errors.Is(err, unix.EWOULDBLOCK) {
		return l, err
	}
	// Give a concurrent policy publication a brief chance to finish. Initial
	// admission, permission errors and other lock failures never wait.
	deadline := time.NewTimer(150 * time.Millisecond)
	defer deadline.Stop()
	retry := time.NewTicker(5 * time.Millisecond)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, err
		case <-retry.C:
			l, err = lock(path)
			if !errors.Is(err, unix.EWOULDBLOCK) {
				return l, err
			}
		}
	}
}

func (d *daemonServer) dnsAuthority(cred unix.Ucred) domainQuerySource {
	return func(ctx context.Context, install bool, use func(domainQueryDeps, policyFileStamp) error) error {
		lock, err := dnsPolicyLock(ctx, d.policyPath, d.lockPolicy, install)
		if err != nil {
			return err
		}
		defer lock.Close()
		entry, err := d.acquireAuthority()
		if err != nil {
			return err
		}
		defer d.releaseAuthority(entry)
		if err := d.verifyPeer(cred, entry.auth.config); err != nil {
			return err
		}
		return use(d.dnsDeps(entry.auth), entry.stamp)
	}
}

// The migration-window sudo path has no authority cache. Reopen under the
// shared lock (including the sudo identity check) for each phase.
func cliDNSAuthority(ctx context.Context, install bool, use func(domainQueryDeps, policyFileStamp) error) error {
	lock, err := dnsPolicyLock(ctx, jailConfigPath, sharedPolicyLock, install)
	if err != nil {
		return err
	}
	defer lock.Close()
	stamp, err := statPolicyFile(jailConfigPath)
	if err != nil {
		return err
	}
	h, err := openAuthority()
	if err != nil {
		return err
	}
	defer h.close()
	return use(h.domainQueryDeps(), stamp)
}

func dispatchDomainDNS(ctx context.Context, args []string, readInput func() ([]byte, error), out io.Writer, source domainQuerySource) error {
	id, slot, err := parseSlotArgs("net-dns", args)
	if err != nil {
		return err
	}
	data, err := readInput()
	if err != nil {
		return err
	}
	req, err := firecracker.DecodeDomainDNSRequest(data)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	resp, err := runDomainDNSQuery(ctx, id, slot, req, source)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(resp)
}

// A legitimate replacement is not evidence of broken enforcement. In
// particular this diagnostic must not map to ErrNetworkIntegrity on the node.
var errDNSRetired = errors.New("DNS authority superseded; discard query")

func retiredDNSReceipt(current, prior firecracker.NetworkReceipt) bool {
	replacedFilter := current.Generation > prior.Generation && current.FilterGeneration() > prior.FilterGeneration() &&
		current.BootID == prior.BootID && current.NamespaceDevice == prior.NamespaceDevice && current.NamespaceInode == prior.NamespaceInode
	return (current.Birth != prior.Birth || replacedFilter) && current.Validate() == nil
}

func runDomainDNSQuery(
	ctx context.Context,
	id string,
	slot int,
	req firecracker.DomainDNSRequest,
	source domainQuerySource,
) (firecracker.DomainDNSResponse, error) {
	if !identifier.MatchString(id) || slot < 1 || slot > 32767 {
		return firecracker.DomainDNSResponse{}, errors.New("invalid domain DNS slot identity")
	}
	if err := req.Validate(); err != nil {
		return firecracker.DomainDNSResponse{}, err
	}
	var (
		policyStamp policyFileStamp
		expectedVMM firecracker.RunIdentity
		resolvers   []netip.AddrPort
		dp          *egress.DomainDestinationPolicy
		// These are independent of the authority and its descriptor lifetime.
		clock        func() time.Time
		newTransport func([]netip.AddrPort) (egressdns.Transport, error)
	)
	withSlot := func(ctx context.Context, install bool, use func(domainQueryDeps, state) error) error {
		return source(ctx, install, func(raw domainQueryDeps, stamp policyFileStamp) error {
			deps, err := raw.validate()
			if err != nil {
				return err
			}
			unlock, err := deps.lockSlot(slot)
			if err != nil {
				return err
			}
			defer unlock()
			if err := ctx.Err(); err != nil {
				return err
			}
			if install {
				if stamp != policyStamp {
					return errDNSRetired
				}
			} else {
				policyStamp = stamp
				clock, newTransport = deps.clock, deps.newTransport
			}
			s, err := deps.loadRecord(id, slot)
			if err != nil {
				return err
			}
			if s.ID != id || s.Index != slot {
				return errDNSRetired
			}
			return use(deps, s)
		})
	}

	// Phase 1: prove exact custody and copy only immutable query inputs.
	phase1Err := withSlot(ctx, false, func(deps domainQueryDeps, s state) error {
		if s.Policy == nil || len(s.Policy.Domains) == 0 || len(s.Policy.DNS) == 0 {
			return errors.New("slot has no captured domain policy")
		}
		if s.Receipt != req.Receipt {
			if newerPublication(s.Receipt, req.Receipt) {
				// The node has not received the new publication yet. Do not
				// authorize a stale request or fence a healthy sandbox.
				return errors.New("DNS receipt superseded by port publication")
			}
			if retiredDNSReceipt(s.Receipt, req.Receipt) {
				return errDNSRetired
			}
			return errors.New("network policy receipt missing or incompatible")
		}
		if s.Policy.Digest != req.Receipt.PolicyDigest {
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
		return nil
	})
	if phase1Err != nil {
		return firecracker.DomainDNSResponse{}, phase1Err
	}

	transport, err := newTransport(resolvers)
	if err != nil {
		return firecracker.DomainDNSResponse{}, err
	}

	// Phase 2: a new policy/peer transaction surrounds both revalidation
	// and the native commit. Never use phase-one handles to install a lease.
	var revalidationErr error
	var setFull bool
	var confirmedLease time.Time
	installer := egressdns.LeaseInstallerFunc(func(ic context.Context, ireq egressdns.InstallRequest) (egressdns.InstallReceipt, error) {
		var receipt egressdns.InstallReceipt
		var nsErr error
		revalidationErr = withSlot(ic, true, func(deps domainQueryDeps, s state) error {
			if s.VMM != expectedVMM || retiredDNSReceipt(s.Receipt, req.Receipt) {
				return errDNSRetired
			}
			if s.Policy == nil || len(s.Policy.Domains) == 0 || s.Policy.Digest != req.Receipt.PolicyDigest ||
				s.Receipt != req.Receipt && !newerPublication(s.Receipt, req.Receipt) {
				return errors.New("network policy receipt missing or incompatible")
			}
			alive, err := deps.isVMMLive(s.VMM)
			if err != nil || !alive {
				return errors.New("VMM exited during DNS exchange")
			}
			setCapacity, err := deps.inspectNet(s)
			if err != nil {
				return err
			}
			if !deps.clock().Before(req.ExecutionCutoff) {
				return errors.New("sandbox execution cutoff expired")
			}
			inv, err := deps.hostAddrs()
			if err != nil {
				return err
			}
			currentPolicy, err := buildSlotDomainPolicy(deps.jailConfig(), s, inv)
			if err != nil {
				return err
			}
			leaseDeps := deps.leaseDeps
			leaseDeps.setCapacity = setCapacity
			nsErr = deps.inNetNS(namespace(slot), func() error {
				var applyErr error
				receipt, applyErr = applySlotDomainLeases(ic, &s, currentPolicy, ireq, leaseDeps)
				return applyErr
			})
			return nil
		})
		if revalidationErr != nil {
			return egressdns.InstallReceipt{}, revalidationErr
		}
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
		Clock:           clock,
		ExecutionCutoff: func() time.Time { return req.ExecutionCutoff },
	})
	if err != nil {
		return firecracker.DomainDNSResponse{}, err
	}

	res, handleErr := fwd.HandleQuery(ctx, req.Query, req.TCP)
	if revalidationErr != nil {
		return firecracker.DomainDNSResponse{}, revalidationErr
	}
	if !clock().Before(req.ExecutionCutoff) {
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

func (h *authority) domainQueryDeps() domainQueryDeps {
	return domainQueryDeps{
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
}
