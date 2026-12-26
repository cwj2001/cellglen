package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
)

const (
	defaultRunNFTTimeout = 5 * time.Second
	maxRunNFTTimeout     = 10 * time.Second
)

var (
	errDomainLeasePendingFenced = errors.New("domain lease pending intent fenced until original deadline and exact native absence")
	errDomainLeaseSetFull       = errors.New("domain timeout set element limit exceeded")
)

// domainLeaseEntry records one root-owned dynamic timeout-set address grant.
// Timeout is the exact millisecond kernel timeout requested; ExpiresAt is the
// audit upper bound on when that kernel element must expire.
type domainLeaseEntry struct {
	SetName   string        `json:"setName"`
	Family    string        `json:"family"`
	Domain    string        `json:"domain"`
	Address   netip.Addr    `json:"address"`
	Timeout   time.Duration `json:"timeout,omitempty"`
	ExpiresAt time.Time     `json:"expiresAt"`
}

// domainLeaseBound is the combined deadline and timeout ceiling allowed for one
// observed kernel element across committed and pending slot intents.
type domainLeaseBound struct {
	ExpiresAt time.Time
	Timeout   time.Duration
}

// domainLeasePending is persisted inside the root slot record BEFORE running
// nft so a lost reply or crash retains explicit UNKNOWN custody until all
// bounded pending deadlines pass AND exact native absence is observed.
type domainLeasePending struct {
	OperationID string             `json:"operationID"`
	StartedAt   time.Time          `json:"startedAt"`
	MaxDeadline time.Time          `json:"maxDeadline"`
	Entries     []domainLeaseEntry `json:"entries"`
}

// domainLeaseJournal is the optional root-owned dynamic lease WAL stored in a
// slot record under the slot lock. Omitted for numeric-only slots.
type domainLeaseJournal struct {
	Committed []domainLeaseEntry  `json:"committed,omitempty"`
	Pending   *domainLeasePending `json:"pending,omitempty"`
}

// allowedBounds returns the maximum recorded expiry and timeout ceiling per
// (set, address) across both committed leases and any in-flight/UNKNOWN
// pending intent.
func (j *domainLeaseJournal) allowedBounds() map[string]map[netip.Addr]domainLeaseBound {
	if j == nil {
		return nil
	}
	out := make(map[string]map[netip.Addr]domainLeaseBound)
	add := func(entries []domainLeaseEntry) {
		for _, e := range entries {
			if !e.Address.IsValid() || e.ExpiresAt.IsZero() {
				continue
			}
			m := out[e.SetName]
			if m == nil {
				m = make(map[netip.Addr]domainLeaseBound)
				out[e.SetName] = m
			}
			prev := m[e.Address]
			if prev.ExpiresAt.IsZero() || e.ExpiresAt.After(prev.ExpiresAt) {
				prev.ExpiresAt = e.ExpiresAt
			}
			if e.Timeout > prev.Timeout {
				prev.Timeout = e.Timeout
			}
			m[e.Address] = prev
		}
	}
	add(j.Committed)
	if j.Pending != nil {
		add(j.Pending.Entries)
	}
	return out
}

func (j *domainLeaseJournal) committedDeadlinesExcluding(updates []egressdns.SetElementUpdate) map[string]map[netip.Addr]time.Time {
	if j == nil || len(j.Committed) == 0 {
		return nil
	}
	replaced := make(map[egressdns.SetElemKey]struct{}, len(updates))
	for _, u := range updates {
		replaced[egressdns.SetElemKey{SetName: u.SetName, Address: u.Address}] = struct{}{}
	}
	out := make(map[string]map[netip.Addr]time.Time)
	for _, e := range j.Committed {
		if _, skip := replaced[egressdns.SetElemKey{SetName: e.SetName, Address: e.Address}]; skip {
			continue
		}
		m := out[e.SetName]
		if m == nil {
			m = make(map[netip.Addr]time.Time)
			out[e.SetName] = m
		}
		if prev, ok := m[e.Address]; !ok || e.ExpiresAt.After(prev) {
			m[e.Address] = e.ExpiresAt
		}
	}
	return out
}

type domainLeaseDeps struct {
	saveState     func(state) error
	runNFT        egressdns.NFTRunner
	readSet       egressdns.SetElementReader
	clock         func() time.Time
	opID          func() string
	runNFTTimeout time.Duration
	setCapacity   uint32 // exact capacity from the verified installed ruleset plan
}

func (d domainLeaseDeps) validate() (domainLeaseDeps, error) {
	if d.saveState == nil {
		return d, errors.New("slot state persister required")
	}
	if d.runNFT == nil {
		return d, errors.New("nft runner required")
	}
	if d.readSet == nil {
		return d, errors.New("netlink set reader required")
	}
	if d.clock == nil {
		d.clock = time.Now
	}
	if d.opID == nil {
		d.opID = rand.Text
	}
	if d.runNFTTimeout == 0 {
		d.runNFTTimeout = defaultRunNFTTimeout
	}
	if d.runNFTTimeout < time.Millisecond || d.runNFTTimeout > maxRunNFTTimeout {
		return d, fmt.Errorf("runNFTTimeout must be within [1ms, %s]", maxRunNFTTimeout)
	}
	if d.setCapacity == 0 {
		d.setCapacity = egress.MaxDomainSetElements
	}
	return d, nil
}

func cloneDomainLeaseJournal(j *domainLeaseJournal) *domainLeaseJournal {
	if j == nil {
		return nil
	}
	cp := &domainLeaseJournal{
		Committed: slices.Clone(j.Committed),
	}
	if j.Pending != nil {
		p := *j.Pending
		p.Entries = slices.Clone(j.Pending.Entries)
		cp.Pending = &p
	}
	return cp
}

// reconcilePendingDomainLease fences any new update while a prior write-ahead
// pending intent remains unresolved. Recovery clears Pending ONLY after every
// bounded pending deadline (plus jiffy margin) has passed AND kernel readback
// proves exact absence of every pending element (with no unrecorded/overlong
// elements).
func reconcilePendingDomainLease(
	ctx context.Context,
	s *state,
	specMap map[string]egress.DomainSetSpec,
	deps domainLeaseDeps,
) error {
	if s.DomainLeases == nil || s.DomainLeases.Pending == nil {
		return nil
	}
	pending := s.DomainLeases.Pending
	if len(pending.Entries) == 0 || pending.MaxDeadline.IsZero() {
		return fmt.Errorf("%w: corrupt pending intent", errDomainLeasePendingFenced)
	}
	now := deps.clock()
	if !now.After(pending.MaxDeadline.Add(egressdns.KernelJiffyMargin)) {
		return errDomainLeasePendingFenced
	}

	pendingBySet := make(map[string]map[netip.Addr]struct{})
	var touchedSets []string
	for _, e := range pending.Entries {
		if _, ok := specMap[e.SetName]; !ok {
			return fmt.Errorf("%w: pending set %s missing from policy", errDomainLeasePendingFenced, e.SetName)
		}
		if pendingBySet[e.SetName] == nil {
			pendingBySet[e.SetName] = make(map[netip.Addr]struct{})
			touchedSets = append(touchedSets, e.SetName)
		}
		pendingBySet[e.SetName][e.Address] = struct{}{}
	}
	slices.Sort(touchedSets)

	committedBySet := make(map[string]map[netip.Addr]domainLeaseBound)
	for _, c := range s.DomainLeases.Committed {
		if committedBySet[c.SetName] == nil {
			committedBySet[c.SetName] = make(map[netip.Addr]domainLeaseBound)
		}
		prev := committedBySet[c.SetName][c.Address]
		if prev.ExpiresAt.IsZero() || c.ExpiresAt.After(prev.ExpiresAt) {
			prev.ExpiresAt = c.ExpiresAt
		}
		if c.Timeout > prev.Timeout {
			prev.Timeout = c.Timeout
		}
		committedBySet[c.SetName][c.Address] = prev
	}

	readAt := deps.clock()
	for _, setName := range touchedSets {
		spec := specMap[setName]
		elems, err := deps.readSet(ctx, egressdns.NFTTableName, setName, spec.Family)
		if err != nil {
			return fmt.Errorf("%w: %v", errDomainLeasePendingFenced, err)
		}
		if uint32(len(elems)) > spec.MaxSize {
			return fmt.Errorf("%w: kernel set %s size exceeded", errDomainLeasePendingFenced, setName)
		}
		for _, obs := range elems {
			if _, stillPresent := pendingBySet[setName][obs.Address]; stillPresent {
				return fmt.Errorf("%w: pending element %s still present in %s", errDomainLeasePendingFenced, obs.Address, setName)
			}
			bound := committedBySet[setName][obs.Address]
			if bound.ExpiresAt.IsZero() {
				return fmt.Errorf("%w: unrecorded element %s in %s", errDomainLeasePendingFenced, obs.Address, setName)
			}
			if obs.Expiration <= 0 || readAt.Add(obs.Expiration).After(bound.ExpiresAt.Add(egressdns.KernelJiffyMargin)) {
				return fmt.Errorf("%w: overlong committed element %s in %s", errDomainLeasePendingFenced, obs.Address, setName)
			}
			if bound.Timeout > 0 && obs.Timeout > bound.Timeout+egressdns.KernelJiffyMargin {
				return fmt.Errorf("%w: overlong committed timeout %s in %s", errDomainLeasePendingFenced, obs.Address, setName)
			}
		}
	}

	// Exact absence observed after original deadlines: clear pending intent and
	// prune expired committed entries before persisting the recovered slot state.
	prevJournal := cloneDomainLeaseJournal(s.DomainLeases)
	var liveCommitted []domainLeaseEntry
	for _, c := range s.DomainLeases.Committed {
		if c.ExpiresAt.Add(egressdns.KernelJiffyMargin).After(readAt) {
			liveCommitted = append(liveCommitted, c)
		}
	}
	s.DomainLeases.Committed = liveCommitted
	s.DomainLeases.Pending = nil
	if err := deps.saveState(*s); err != nil {
		s.DomainLeases = prevJournal
		return err
	}
	return nil
}

// applySlotDomainLeases executes one write-ahead root slot lease update under
// the slot lock:
//  1. Require a matching root-derived DomainDestinationPolicy (never trust caller rules).
//  2. Fence/reconcile any prior UNKNOWN pending intent (requires expiry + exact absence).
//  3. Re-authorize and map leases to generated timeout sets (order-independent min dedup).
//  4. Persist Pending intent (including the bounded runNFT execution window) BEFORE nft.
//  5. Run atomic selected-element `destroy`+`add` replacement under bounded nftDeadline.
//  6. Read back touched sets via millisecond-precision netlink and verify every element.
//  7. Commit confirmed per-element audit upper bounds and clear Pending.
//
// Any failure or lost reply after step 4 retains Pending on disk so future
// updates remain fenced until expiry and observed absence.
func applySlotDomainLeases(
	ctx context.Context,
	s *state,
	dp *egress.DomainDestinationPolicy,
	req egressdns.InstallRequest,
	rawDeps domainLeaseDeps,
) (egressdns.InstallReceipt, error) {
	deps, err := rawDeps.validate()
	if err != nil {
		return egressdns.InstallReceipt{}, err
	}
	if err := ctx.Err(); err != nil {
		return egressdns.InstallReceipt{}, err
	}
	if s == nil || s.Policy == nil || len(s.Policy.Domains) == 0 {
		return egressdns.InstallReceipt{}, errors.New("slot has no captured domain policy")
	}
	if dp == nil || dp.Captured().Digest != s.Policy.Digest {
		return egressdns.InstallReceipt{}, errors.New("matching domain destination policy is required")
	}
	if len(req.Leases) == 0 {
		return egressdns.InstallReceipt{}, errors.New("empty domain lease request")
	}
	specs, err := egress.ProjectDomainSets(*s.Policy)
	if err != nil {
		return egressdns.InstallReceipt{}, err
	}
	specMap := make(map[string]egress.DomainSetSpec, len(specs))
	for _, sp := range specs {
		sp.MaxSize = deps.setCapacity
		specMap[sp.Name] = sp
	}

	// Step 1: Enforce recovery fencing if a previous mutation left Pending intent.
	if err := reconcilePendingDomainLease(ctx, s, specMap, deps); err != nil {
		return egressdns.InstallReceipt{}, err
	}

	// Step 2: Independently re-authorize and map leases through dp.
	now := deps.clock()
	runWindow := deps.runNFTTimeout
	if ctxDeadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(ctxDeadline); rem < runWindow {
			runWindow = rem
		}
	}
	if runWindow < time.Millisecond {
		return egressdns.InstallReceipt{}, context.DeadlineExceeded
	}
	nftDeadline := now.Add(runWindow)

	type mergedProposal struct {
		entry  domainLeaseEntry
		update egressdns.SetElementUpdate
	}
	byKey := make(map[egressdns.SetElemKey]mergedProposal)
	touchedSeen := make(map[string]struct{})
	var touchedOrder []string

	for _, lease := range req.Leases {
		remaining := lease.ExpiresAt.Sub(now)
		if remaining < time.Millisecond {
			return egressdns.InstallReceipt{}, egressdns.ErrLeaseExpired
		}
		if remaining > egressdns.MaxAllowedTTL {
			remaining = egressdns.MaxAllowedTTL
		}
		floored := (remaining / time.Millisecond) * time.Millisecond
		// Pending audit upper bound accounts for bounded runNFT latency Δ <= runWindow.
		pendingExpiry := nftDeadline.Add(floored)
		grants, err := egress.MapDomainLease(dp, lease)
		if err != nil {
			return egressdns.InstallReceipt{}, err
		}
		canonicalName, err := egress.CanonicalDomainName(lease.Domain)
		if err != nil {
			return egressdns.InstallReceipt{}, err
		}
		for _, g := range grants {
			k := egressdns.SetElemKey{SetName: g.SetName, Address: g.Address}
			if prev, dup := byKey[k]; dup {
				// Deterministic conservative merge: keep the shorter timeout regardless of input order.
				if floored < prev.update.Timeout || (floored == prev.update.Timeout && canonicalName < prev.entry.Domain) {
					prev.update.Timeout = floored
					prev.entry.Timeout = floored
					prev.entry.ExpiresAt = pendingExpiry
					prev.entry.Domain = canonicalName
					byKey[k] = prev
				}
				continue
			}
			byKey[k] = mergedProposal{
				entry: domainLeaseEntry{
					SetName:   g.SetName,
					Family:    g.Family,
					Domain:    canonicalName,
					Address:   g.Address,
					Timeout:   floored,
					ExpiresAt: pendingExpiry,
				},
				update: egressdns.SetElementUpdate{
					SetName: g.SetName,
					Family:  g.Family,
					Address: g.Address,
					Timeout: floored,
				},
			}
			if _, ok := touchedSeen[g.SetName]; !ok {
				touchedSeen[g.SetName] = struct{}{}
				touchedOrder = append(touchedOrder, g.SetName)
			}
		}
	}
	slices.Sort(touchedOrder)

	proposedEntries := make([]domainLeaseEntry, 0, len(byKey))
	updates := make([]egressdns.SetElementUpdate, 0, len(byKey))
	var maxDeadline time.Time
	for _, prop := range byKey {
		proposedEntries = append(proposedEntries, prop.entry)
		updates = append(updates, prop.update)
		if prop.entry.ExpiresAt.After(maxDeadline) {
			maxDeadline = prop.entry.ExpiresAt
		}
	}
	slices.SortFunc(proposedEntries, compareLeaseEntry)
	slices.SortFunc(updates, func(a, b egressdns.SetElementUpdate) int {
		if a.SetName != b.SetName {
			return strings.Compare(a.SetName, b.SetName)
		}
		return a.Address.Compare(b.Address)
	})

	// Enforce per-set MaxSize before writing WAL or invoking nft.
	for _, setName := range touchedOrder {
		spec := specMap[setName]
		addrs := make(map[netip.Addr]struct{})
		if s.DomainLeases != nil {
			for _, c := range s.DomainLeases.Committed {
				if c.SetName == setName && c.ExpiresAt.Add(egressdns.KernelJiffyMargin).After(now) {
					addrs[c.Address] = struct{}{}
				}
			}
		}
		for _, p := range proposedEntries {
			if p.SetName == setName {
				addrs[p.Address] = struct{}{}
			}
		}
		if uint32(len(addrs)) > spec.MaxSize {
			return egressdns.InstallReceipt{}, fmt.Errorf("%w: set %s would hold %d > %d entries", errDomainLeaseSetFull, setName, len(addrs), spec.MaxSize)
		}
	}

	script, err := egressdns.BuildAtomicElementReplaceScript(egressdns.NFTTableName, updates)
	if err != nil {
		return egressdns.InstallReceipt{}, err
	}

	// Step 3: Persist write-ahead Pending intent BEFORE any nft mutation.
	prevJournal := cloneDomainLeaseJournal(s.DomainLeases)
	if s.DomainLeases == nil {
		s.DomainLeases = &domainLeaseJournal{}
	}
	s.DomainLeases.Pending = &domainLeasePending{
		OperationID: deps.opID(),
		StartedAt:   now,
		MaxDeadline: maxDeadline,
		Entries:     proposedEntries,
	}
	if err := deps.saveState(*s); err != nil {
		s.DomainLeases = prevJournal
		return egressdns.InstallReceipt{}, err
	}

	// Step 4: Execute atomic selected-element nft replacement within runWindow.
	// On error or lost reply, retain Pending on disk and in memory!
	nftCtx, cancelNFT := context.WithTimeout(ctx, runWindow)
	nftErr := deps.runNFT(nftCtx, script)
	cancelNFT()
	if nftErr != nil {
		return egressdns.InstallReceipt{}, nftErr
	}

	// Step 5: Read back touched sets with millisecond precision.
	// readBefore bounds ConfirmedExpiresAt conservatively for DNS replies;
	// readAfter + obs.Expiration gives the tight committed audit upper bound.
	readBefore := deps.clock()
	observedBySet := make(map[string][]egressdns.ObservedElement, len(touchedOrder))
	for _, setName := range touchedOrder {
		spec := specMap[setName]
		elems, err := deps.readSet(ctx, egressdns.NFTTableName, setName, spec.Family)
		if err != nil {
			return egressdns.InstallReceipt{}, err
		}
		observedBySet[setName] = elems
	}
	readAfter := deps.clock()
	allowedExisting := s.DomainLeases.committedDeadlinesExcluding(updates)
	earliest, _, err := egressdns.VerifyInstalledElements(readBefore, updates, specMap, observedBySet, allowedExisting)
	if err != nil {
		return egressdns.InstallReceipt{}, err
	}
	obsExpiration := make(map[egressdns.SetElemKey]time.Duration, len(updates))
	for setName, elems := range observedBySet {
		for _, obs := range elems {
			obsExpiration[egressdns.SetElemKey{SetName: setName, Address: obs.Address}] = obs.Expiration
		}
	}

	// Step 6: Commit tight confirmed audit deadlines (preserving untouched live leases) and clear Pending.
	pendingSnapshot := cloneDomainLeaseJournal(s.DomainLeases)
	merged := make(map[egressdns.SetElemKey]domainLeaseEntry)
	for _, c := range s.DomainLeases.Committed {
		if c.ExpiresAt.Add(egressdns.KernelJiffyMargin).After(readBefore) {
			merged[egressdns.SetElemKey{SetName: c.SetName, Address: c.Address}] = c
		}
	}
	for _, p := range proposedEntries {
		k := egressdns.SetElemKey{SetName: p.SetName, Address: p.Address}
		p.ExpiresAt = readAfter.Add(obsExpiration[k])
		merged[k] = p
	}
	committed := make([]domainLeaseEntry, 0, len(merged))
	for _, e := range merged {
		committed = append(committed, e)
	}
	slices.SortFunc(committed, compareLeaseEntry)
	s.DomainLeases.Committed = committed
	s.DomainLeases.Pending = nil
	if err := deps.saveState(*s); err != nil {
		// On-disk slot record still holds Pending; restore in-memory view to match disk.
		s.DomainLeases = pendingSnapshot
		return egressdns.InstallReceipt{}, err
	}
	return egressdns.InstallReceipt{ConfirmedExpiresAt: earliest}, nil
}

func compareLeaseEntry(a, b domainLeaseEntry) int {
	if a.SetName != b.SetName {
		return strings.Compare(a.SetName, b.SetName)
	}
	return a.Address.Compare(b.Address)
}
