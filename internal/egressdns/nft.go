package egressdns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
)

const (
	NFTTableName = "cellglen_egress"

	// KernelJiffyMargin bounds Linux nf_tables msecs_to_jiffies /
	// jiffies_to_msecs quantization and tick-phase skew across HZ=100/250/1000
	// kernels without tolerating genuine overlong grants.
	KernelJiffyMargin = 20 * time.Millisecond
)

var (
	ErrMissingKernelElement    = errors.New("nft_missing_kernel_element")
	ErrUnrecordedKernelElement = errors.New("nft_unrecorded_kernel_element")
	ErrOverlongKernelElement   = errors.New("nft_overlong_kernel_element")
	ErrKernelSetSizeExceeded   = errors.New("nft_kernel_set_size_exceeded")
)

// ObservedElement represents one live element read back from a kernel nftables
// dynamic timeout set with millisecond precision.
type ObservedElement struct {
	SetName    string
	Family     string // "ipv4" or "ipv6"
	Address    netip.Addr
	Timeout    time.Duration
	Expiration time.Duration
}

// SetElementUpdate specifies one selected-element atomic replacement into a
// compiler-generated timeout set.
type SetElementUpdate struct {
	SetName string
	Family  string // "ipv4" or "ipv6"
	Address netip.Addr
	Timeout time.Duration
}

// SetElemKey uniquely identifies one element in one generated timeout set.
type SetElemKey struct {
	SetName string
	Address netip.Addr
}

// NFTRunner executes an atomic nft script (typically `nft -f -` in the slot's
// network namespace).
type NFTRunner func(ctx context.Context, script string) error

// SetElementReader performs a read-only kernel readback of all live elements
// in one (table, setName, family) timeout set with millisecond precision.
type SetElementReader func(ctx context.Context, table, setName, family string) ([]ObservedElement, error)

// BuildAtomicElementReplaceScript renders a single atomic nftables transaction
// that replaces only the selected (set, address) elements using `destroy` +
// `add` with millisecond timeouts. Untouched previously delivered leases in the
// same set are preserved without flushing or shortening them.
func BuildAtomicElementReplaceScript(table string, updates []SetElementUpdate) (string, error) {
	if table != NFTTableName {
		return "", fmt.Errorf("unexpected nft table %q", table)
	}
	if len(updates) == 0 || len(updates) > egress.MaxExpansion {
		return "", fmt.Errorf("invalid nft element update count")
	}
	sorted := slices.Clone(updates)
	slices.SortFunc(sorted, func(a, b SetElementUpdate) int {
		if a.SetName != b.SetName {
			return strings.Compare(a.SetName, b.SetName)
		}
		return a.Address.Compare(b.Address)
	})
	seen := make(map[SetElemKey]struct{}, len(sorted))
	var b strings.Builder
	for _, u := range sorted {
		if !egress.ValidDomainSetName(u.SetName) {
			return "", fmt.Errorf("invalid domain set name %q", u.SetName)
		}
		if !u.Address.IsValid() || u.Address.Zone() != "" || u.Address.Is4In6() {
			return "", fmt.Errorf("invalid element address")
		}
		if (u.Family == "ipv4" && !u.Address.Is4()) || (u.Family == "ipv6" && !u.Address.Is6()) || (u.Family != "ipv4" && u.Family != "ipv6") {
			return "", fmt.Errorf("element address family mismatch")
		}
		// Floor to whole milliseconds so the kernel never grants longer than requested.
		ms := u.Timeout / time.Millisecond
		if ms < 1 || u.Timeout > MaxAllowedTTL {
			return "", fmt.Errorf("element timeout %s outside [1ms, %s]", u.Timeout, MaxAllowedTTL)
		}
		k := SetElemKey{SetName: u.SetName, Address: u.Address}
		if _, dup := seen[k]; dup {
			return "", fmt.Errorf("duplicate element update for %s/%s", u.SetName, u.Address)
		}
		seen[k] = struct{}{}
		fmt.Fprintf(&b, "destroy element inet %s %s { %s }\n", table, u.SetName, u.Address)
		fmt.Fprintf(&b, "add element inet %s %s { %s timeout %dms }\n", table, u.SetName, u.Address, ms)
	}
	return b.String(), nil
}

// VerifyInstalledElements strictly audits kernel readback of every touched
// timeout set against the requested updates and recorded existing intents.
// readAt MUST be captured BEFORE issuing the kernel readback so
// readAt.Add(obs.Expiration) conservatively never overstates real kernel expiry.
//
// Missing requested elements, unrecorded elements, mismatched families, set
// size violations, zero/expired remaining lifetimes, or overlong kernel
// timeouts/expirations all fail closed.
func VerifyInstalledElements(
	readAt time.Time,
	updates []SetElementUpdate,
	specs map[string]egress.DomainSetSpec,
	observedBySet map[string][]ObservedElement,
	allowedExisting map[string]map[netip.Addr]time.Time,
) (time.Time, map[SetElemKey]time.Time, error) {
	if readAt.IsZero() {
		return time.Time{}, nil, fmt.Errorf("read timestamp is required")
	}
	if len(updates) == 0 {
		return time.Time{}, nil, fmt.Errorf("no updates to verify")
	}
	wantByKey := make(map[SetElemKey]SetElementUpdate, len(updates))
	touchedSets := make(map[string]struct{})
	for _, u := range updates {
		spec, ok := specs[u.SetName]
		if !ok || spec.Family != u.Family {
			return time.Time{}, nil, fmt.Errorf("unexpected target set %q", u.SetName)
		}
		k := SetElemKey{SetName: u.SetName, Address: u.Address}
		if _, dup := wantByKey[k]; dup {
			return time.Time{}, nil, fmt.Errorf("duplicate expected update %s/%s", u.SetName, u.Address)
		}
		wantByKey[k] = u
		touchedSets[u.SetName] = struct{}{}
	}

	var earliest time.Time
	perElem := make(map[SetElemKey]time.Time, len(updates))

	for setName := range touchedSets {
		spec := specs[setName]
		elems, ok := observedBySet[setName]
		if !ok {
			return time.Time{}, nil, fmt.Errorf("%w: missing readback for set %s", ErrMissingKernelElement, setName)
		}
		if uint32(len(elems)) > spec.MaxSize {
			return time.Time{}, nil, fmt.Errorf("%w: set %s has %d > %d elements", ErrKernelSetSizeExceeded, setName, len(elems), spec.MaxSize)
		}
		seenInSet := make(map[netip.Addr]struct{}, len(elems))
		for _, obs := range elems {
			if obs.SetName != setName || obs.Family != spec.Family || !obs.Address.IsValid() || obs.Address.Zone() != "" || obs.Address.Is4In6() {
				return time.Time{}, nil, fmt.Errorf("%w: invalid kernel element metadata in %s", ErrUnrecordedKernelElement, setName)
			}
			if (spec.Family == "ipv4" && !obs.Address.Is4()) || (spec.Family == "ipv6" && !obs.Address.Is6()) {
				return time.Time{}, nil, fmt.Errorf("%w: wrong address family in %s", ErrUnrecordedKernelElement, setName)
			}
			if _, dup := seenInSet[obs.Address]; dup {
				return time.Time{}, nil, fmt.Errorf("%w: duplicate address %s in %s", ErrUnrecordedKernelElement, obs.Address, setName)
			}
			seenInSet[obs.Address] = struct{}{}

			k := SetElemKey{SetName: setName, Address: obs.Address}
			if want, isNew := wantByKey[k]; isNew {
				// Requested timeout was floored to milliseconds when sent to nft;
				// allow bounded Linux kernel jiffy quantization on audit checks,
				// while clamping confirmed guest-facing expiry to maxAllowedTimeout.
				maxAllowedTimeout := (want.Timeout / time.Millisecond) * time.Millisecond
				if obs.Timeout < time.Millisecond || obs.Expiration <= 0 {
					return time.Time{}, nil, fmt.Errorf("%w: expired or zero-lifetime element %s in %s", ErrMissingKernelElement, obs.Address, setName)
				}
				if obs.Timeout > maxAllowedTimeout+KernelJiffyMargin || obs.Expiration > maxAllowedTimeout+KernelJiffyMargin {
					return time.Time{}, nil, fmt.Errorf("%w: element %s in %s exceeds requested timeout (%s/%s > %s+%s)", ErrOverlongKernelElement, obs.Address, setName, obs.Timeout, obs.Expiration, maxAllowedTimeout, KernelJiffyMargin)
				}
				boundedExp := min(obs.Expiration, maxAllowedTimeout)
				confirmed := readAt.Add(boundedExp)
				perElem[k] = confirmed
				if earliest.IsZero() || confirmed.Before(earliest) {
					earliest = confirmed
				}
				continue
			}

			// Untouched element must belong to recorded active/pending intents and stay within its deadline.
			var allowedDeadline time.Time
			if setIntents, ok := allowedExisting[setName]; ok {
				allowedDeadline = setIntents[obs.Address]
			}
			if allowedDeadline.IsZero() {
				return time.Time{}, nil, fmt.Errorf("%w: unexpected element %s in %s", ErrUnrecordedKernelElement, obs.Address, setName)
			}
			if obs.Timeout < time.Millisecond || obs.Timeout > MaxAllowedTTL+KernelJiffyMargin || obs.Expiration <= 0 {
				return time.Time{}, nil, fmt.Errorf("%w: invalid existing element lifetime in %s", ErrOverlongKernelElement, setName)
			}
			if readAt.Add(obs.Expiration).After(allowedDeadline.Add(KernelJiffyMargin)) {
				return time.Time{}, nil, fmt.Errorf("%w: existing element %s in %s exceeds recorded deadline", ErrOverlongKernelElement, obs.Address, setName)
			}
		}
	}

	for k := range wantByKey {
		if _, found := perElem[k]; !found {
			return time.Time{}, nil, fmt.Errorf("%w: %s absent from set %s after install", ErrMissingKernelElement, k.Address, k.SetName)
		}
	}
	return earliest, perElem, nil
}

// NFTLeaseInstallerConfig configures an NFTLeaseInstaller. Policy is mandatory
// so Install always re-authorizes every destination address and port set
// through DomainDestinationPolicy before writing to nft.
type NFTLeaseInstallerConfig struct {
	Policy   *egress.DomainDestinationPolicy
	Table    string
	RunNFT   NFTRunner
	ReadSet  SetElementReader
	Clock    func() time.Time
	Existing func() map[string]map[netip.Addr]time.Time
}

// NFTLeaseInstaller implements LeaseInstaller using atomic nft selected-element
// replacement followed by strict millisecond-precision kernel readback.
type NFTLeaseInstaller struct {
	policy   *egress.DomainDestinationPolicy
	table    string
	specs    map[string]egress.DomainSetSpec
	runNFT   NFTRunner
	readSet  SetElementReader
	clock    func() time.Time
	existing func() map[string]map[netip.Addr]time.Time
}

// NewNFTLeaseInstaller constructs a validated NFTLeaseInstaller for cfg.Policy.
func NewNFTLeaseInstaller(cfg NFTLeaseInstallerConfig) (*NFTLeaseInstaller, error) {
	if cfg.Policy == nil {
		return nil, fmt.Errorf("domain destination policy is required")
	}
	specs, err := egress.ProjectDomainSets(cfg.Policy.Captured())
	if err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("captured policy has no domain sets")
	}
	if cfg.RunNFT == nil {
		return nil, fmt.Errorf("nft runner is required")
	}
	if cfg.ReadSet == nil {
		return nil, fmt.Errorf("set element reader is required")
	}
	table := cfg.Table
	if table == "" {
		table = NFTTableName
	}
	if table != NFTTableName {
		return nil, fmt.Errorf("unexpected nft table %q", table)
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	specMap := make(map[string]egress.DomainSetSpec, len(specs))
	for _, s := range specs {
		specMap[s.Name] = s
	}
	return &NFTLeaseInstaller{
		policy:   cfg.Policy,
		table:    table,
		specs:    specMap,
		runNFT:   cfg.RunNFT,
		readSet:  cfg.ReadSet,
		clock:    clock,
		existing: cfg.Existing,
	}, nil
}

// Install authorizes and maps req.Leases through n.policy to compiler-generated
// timeout sets, atomically replaces only those selected elements, reads back
// every touched set with millisecond precision, verifies no missing/unrecorded/
// overlong kernel elements exist, and returns the earliest confirmed native
// deadline.
func (n *NFTLeaseInstaller) Install(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
	if err := ctx.Err(); err != nil {
		return InstallReceipt{}, err
	}
	if len(req.Leases) == 0 {
		return InstallReceipt{}, fmt.Errorf("empty lease install request")
	}
	now := n.clock()
	byKey := make(map[SetElemKey]SetElementUpdate)
	touchedSeen := make(map[string]struct{})
	touchedOrder := make([]string, 0, len(req.Leases))

	for _, lease := range req.Leases {
		remaining := lease.ExpiresAt.Sub(now)
		if remaining < time.Millisecond {
			return InstallReceipt{}, ErrLeaseExpired
		}
		if remaining > MaxAllowedTTL {
			remaining = MaxAllowedTTL
		}
		floored := (remaining / time.Millisecond) * time.Millisecond
		grants, err := egress.MapDomainLease(n.policy, lease)
		if err != nil {
			return InstallReceipt{}, err
		}
		for _, g := range grants {
			k := SetElemKey{SetName: g.SetName, Address: g.Address}
			if prev, dup := byKey[k]; dup {
				// Deterministic conservative merge: keep the shorter timeout regardless of slice order.
				if floored < prev.Timeout {
					prev.Timeout = floored
					byKey[k] = prev
				}
				continue
			}
			byKey[k] = SetElementUpdate{
				SetName: g.SetName,
				Family:  g.Family,
				Address: g.Address,
				Timeout: floored,
			}
			if _, ok := touchedSeen[g.SetName]; !ok {
				touchedSeen[g.SetName] = struct{}{}
				touchedOrder = append(touchedOrder, g.SetName)
			}
		}
	}
	slices.Sort(touchedOrder)
	updates := make([]SetElementUpdate, 0, len(byKey))
	for _, u := range byKey {
		updates = append(updates, u)
	}
	slices.SortFunc(updates, func(a, b SetElementUpdate) int {
		if a.SetName != b.SetName {
			return strings.Compare(a.SetName, b.SetName)
		}
		return a.Address.Compare(b.Address)
	})

	script, err := BuildAtomicElementReplaceScript(n.table, updates)
	if err != nil {
		return InstallReceipt{}, err
	}
	if err := n.runNFT(ctx, script); err != nil {
		return InstallReceipt{}, err
	}

	// Capture readAt BEFORE kernel readback so confirmed expiry never overstates.
	readAt := n.clock()
	observedBySet := make(map[string][]ObservedElement, len(touchedOrder))
	for _, setName := range touchedOrder {
		spec := n.specs[setName]
		elems, err := n.readSet(ctx, n.table, setName, spec.Family)
		if err != nil {
			return InstallReceipt{}, err
		}
		observedBySet[setName] = elems
	}
	var allowed map[string]map[netip.Addr]time.Time
	if n.existing != nil {
		allowed = n.existing()
	}
	earliest, _, err := VerifyInstalledElements(readAt, updates, n.specs, observedBySet, allowed)
	if err != nil {
		return InstallReceipt{}, err
	}
	return InstallReceipt{ConfirmedExpiresAt: earliest}, nil
}
