package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/phasetrace"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func WithEffectiveQoS(ctx context.Context, q qos.WorkloadQoS) context.Context {
	return firecracker.WithEffectiveQoS(ctx, q)
}

func EffectiveQoS(ctx context.Context) qos.WorkloadQoS {
	return firecracker.EffectiveQoS(ctx)
}

type fcSnapshot = firecracker.Snapshot
type fcNetwork struct {
	Vsock           bool                             `json:"vsock,omitempty"`
	SharedDirs      []firecracker.SharedDirMountSpec `json:"sharedDirs,omitempty"`
	BaseImageSHA256 string                           `json:"baseImageSHA256,omitempty"`
	RootfsInit      *string                          `json:"rootfsInit,omitempty"` // nil for records predating init tracking
	Namespace       string                           `json:"namespace"`
	TapName         string                           `json:"tap"`
	GuestMAC        string                           `json:"guestMAC"`
	Index           int                              `json:"index"`
	Receipt         firecracker.NetworkReceipt       `json:"receipt"`
	Guest           firecracker.GuestNetwork         `json:"guest"`
}
type fcRun struct {
	PID        int
	StartTicks uint64
}
type fcDriver interface {
	Restore(context.Context, string, fcSnapshot, string, fcNetwork, RuntimeCPUPlacement) (fcRun, error)
	Pause(context.Context, string) error
	Resume(context.Context, string) error
	// CreateSnapshot writes snapshot.mem/snapshot.state into dest (existing, node-owned).
	CreateSnapshot(ctx context.Context, id, dest string) error
	CreateEphemeralSnapshot(ctx context.Context, id, dest string) error
	CreateEphemeralDiffSnapshot(ctx context.Context, id, dest string) error
	State(context.Context, string) (string, error)
	Kill(context.Context, string) error
	Alive(string) (fcRun, bool, error)
	List() ([]string, error)
}

type fcUFFDRunKiller interface {
	KillUFFDRun(context.Context, string, int, firecracker.RunIdentity) error
}

// A diff restore uses the listener as its only RAM source. Drivers without
// this capability must be detected before choosing what to materialize.
type fcUFFDRestoreDriver interface {
	fcUFFDRunKiller
	RestoreWithUFFD(ctx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement, uffdSock string) (fcRun, error)
}

type fcStatusDriver interface {
	Status(context.Context, string) (firecracker.Status, error)
}

type fcCustodyDriver interface {
	fcUFFDRunKiller
	fcSlotKiller
	fcStatusDriver
	ListEntries(context.Context) ([]firecracker.ListEntry, error)
}

type fcSlotKiller interface {
	KillSlot(context.Context, string, int) error
}

type fcRewindStopper interface {
	StopForRewind(context.Context, string, int) error
}

// Firecracker shares only the envd protocol helpers with the native backend.
// No operation on this backend invokes the msb executable.
type Firecracker struct {
	// Set by the node before admitting work. A nil cache uses the process default.
	SharedChunkCache      *SharedChunkCache
	ParallelZstdWorkers   int
	BaseStore             *templatebuild.BaseStore
	jailStateDir          string
	diagnostics           diagRing
	vsocks                map[string]*fcGuestVsock // guarded by netMu; nil entry means evicted
	sharedFSMu            sync.Mutex               // Manager creation, replacement and shutdown.
	sharedFS              atomic.Pointer[sharedfs.Manager]
	w                     *Worker
	driver                fcDriver
	uffd                  fcUFFDManager
	balloon               *FCBalloonClient
	mountGuestVolumes     bool
	auditAttach           func(context.Context, string, string, int, firecracker.NetworkReceipt) error
	auditDetach           func(int, string)
	broker                BrokerProvider
	template              string                         // node-materialized pristine snapshot beneath Home (single-template mode)
	validatedTemplate     fctemplate.Manifest            // immutable identity of the validated cache (single-template mode)
	validatedIdentity     string                         // canonical manifest SHA-256 (single-template mode)
	templates             map[string]fcValidatedTemplate // validated templates keyed by logical ID (multi-template mode)
	templateOrder         []string                       // sorted logical template IDs (multi-template mode)
	failedStaticTemplates []string                       // immutable after startup
	sparse4KProbe         func(string) bool              // optional test override for 4 KiB SEEK_DATA/SEEK_HOLE probe

	// Existing checkpoint and snapshot readers rely on the boot catalog above
	// being immutable. Online changes are kept in a separate registry.
	tplMu            sync.RWMutex
	tplUpdateMu      sync.Mutex
	dynamicTemplates map[string]fcValidatedTemplate
	templateUpdates  map[string]bool // Guarded by tplUpdateMu; value reserves a new catalog slot.
	templateCaches   map[string]*fcTemplateCache
	templateTouchSeq uint64

	netMu                      sync.RWMutex
	jail                       *firecracker.JailConfig
	jailFile                   os.FileInfo
	maxSlots                   int
	buildSlotMin, buildSlotMax int
	nextSlot                   int
	netLoaded                  bool
	netDir                     string
	netUsed                    map[int]string
	netByID                    map[string]int
	retiringNet                map[string]int             // Guarded by netMu; retained until resident settlement.
	reclaimSlot                func(context.Context) bool // guarded by netMu
	prepared                   fcPreparedCache

	planMu    sync.Mutex
	plans     map[string]*fcNetworkPlan
	planSweep time.Time

	importMu    sync.Mutex
	artifactOps map[string]string // snapshot ID -> import, settle, or remove
}

var _ Engine = (*Firecracker)(nil)
var _ FencedRemover = (*Firecracker)(nil)
var _ DirectPeerEngine = (*Firecracker)(nil)
var _ TemplateCatalogEngine = (*Firecracker)(nil)

// ErrFirecrackerSlotsExhausted means there is no free slot in the general pool.
var ErrFirecrackerSlotsExhausted = errors.New("Firecracker network indices exhausted")

func validateFCConfig(c Config) error {
	if c.SharedFS != nil {
		if err := c.SharedFS.Validate(); err != nil {
			return err
		}
	}
	if p := c.BaseStoreDir; p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/") {
		return errors.New("invalid Firecracker base store path")
	}
	if c.Balloon != nil && (c.Balloon.AmountMiB < 0 || c.Balloon.StatsPollingIntervalS < 0) {
		return errors.New("negative balloon amount or polling interval")
	}
	if c.CPUCount < 1 || c.CPUCount > maxFirecrackerVCPUs || c.MemoryMB < 128 || c.MemoryMB > 1048576 || c.DiskSizeMB < 1 || int64(c.DiskSizeMB) > math.MaxInt64/fctemplate.MiB || c.OperationTimeoutSeconds < 1 || c.OperationTimeoutSeconds > 3600 {
		return errors.New("invalid Firecracker resources or timeout")
	}
	for _, p := range []string{c.Firecracker, c.Kernel, c.Helper, c.Home} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return errors.New("Firecracker paths must be canonical absolute paths")
		}
	}
	if len(c.Templates) == 0 {
		if !filepath.IsAbs(c.TemplateDir) || filepath.Clean(c.TemplateDir) != c.TemplateDir || c.TemplateDir == "/" {
			return errors.New("Firecracker paths must be canonical absolute paths")
		}
		return nil
	}
	return ValidateTemplatesFields(c, true)
}

func (f *Firecracker) Config() Config { return f.w.config.normalized() }

// SetGuestVolumeMounts controls mounting attached block devices through envd
// before the application starts or a restored workload thaws.
func (f *Firecracker) SetGuestVolumeMounts(enabled bool) { f.mountGuestVolumes = enabled }

// FailedStaticTemplates reports configured templates isolated at startup.
func (f *Firecracker) FailedStaticTemplates() []string {
	return slices.Clone(f.failedStaticTemplates)
}

// TemplateCatalog reports the current validated templates held by this
// Firecracker worker. The legacy entry has an empty ID, which the caller binds
// to its configured default template ID.
func (f *Firecracker) TemplateCatalog() []TemplateMetadata {
	f.tplMu.RLock()
	defer f.tplMu.RUnlock()
	legacy := f.validatedTemplate.Validate() == nil && len(f.w.config.Templates) == 0
	count := len(f.templateOrder) + len(f.dynamicTemplates)
	if legacy {
		count++
	}
	if count == 0 {
		return nil
	}
	out := make([]TemplateMetadata, 0, count)
	if legacy {
		identity := f.validatedIdentity
		if identity == "" {
			identity, _ = f.validatedTemplate.Identity()
		}
		out = append(out, fcTemplateMetadata(fcValidatedTemplate{
			identity: identity, manifest: f.validatedTemplate, appManifest: f.w.templateManifest,
		}))
	}
	for _, id := range f.templateOrder {
		out = append(out, fcTemplateMetadata(f.templates[id]))
	}
	if len(f.dynamicTemplates) != 0 {
		for _, entry := range f.dynamicTemplates {
			out = append(out, fcTemplateMetadata(entry))
		}
		slices.SortFunc(out, func(a, b TemplateMetadata) int { return strings.Compare(a.ID, b.ID) })
	}
	return out
}

func (f *Firecracker) validateInstance(i core.Instance) error {
	tpl, ok := f.registeredTemplate(i.TemplateID)
	_, err := f.instanceBootMode(i, tpl, ok)
	return err
}

func (f *Firecracker) validateSuspension(ctx context.Context, i core.Instance) error {
	if err := f.validateInstance(i); err != nil {
		return err
	}
	if i.CreatedAt.IsZero() || !i.ExpiresAt.After(i.CreatedAt) || !i.ExpiresAt.After(time.Now()) {
		return errors.New("original instance lease expired or unavailable")
	}
	return nil
}

func (f *Firecracker) appManifestFor(templateID string) (imagespec.Manifest, error) {
	if tpl, ok := f.registeredTemplate(templateID); ok {
		return tpl.appManifest, nil
	}
	if len(f.w.config.Templates) == 0 {
		return f.w.templateManifest, nil
	}
	return imagespec.Manifest{}, errors.New("unknown Firecracker template")
}

func (f *Firecracker) ProveApplication(ctx context.Context, i core.Instance) error {
	manifest, err := f.appManifestFor(i.TemplateID)
	if err != nil {
		return err
	}
	return f.w.proveApplicationManifest(ctx, i, manifest)
}
func fcSnapshotID(ref string) (string, error) {
	id, ok := strings.CutPrefix(ref, "platform-")
	if !ok {
		return "", errors.New("invalid Firecracker snapshot reference")
	}
	id, ok = strings.CutSuffix(id, ":capture")
	if !ok || !identifier.MatchString(id) {
		return "", errors.New("invalid Firecracker snapshot reference")
	}
	return id, nil
}
func (f *Firecracker) vmDir(sid string) string {
	return f.vmDirByNativeID(f.resolveRunBinding(sid).nativeID)
}
func (f *Firecracker) vmDirByNativeID(id string) string {
	return filepath.Join(f.w.config.Home, "vms", id)
}
func (f *Firecracker) materializedSnapshotDir(sid string) string {
	id := f.resolveRunBinding(sid).nativeID
	return nativeMaterializedDir(f.w.config.Home, id)
}
func (f *Firecracker) netPath(sid string) string {
	return f.netPathByNativeID(f.resolveRunBinding(sid).nativeID)
}
func (f *Firecracker) netPathByNativeID(id string) string {
	return filepath.Join(f.w.config.Home, "networks", id+".json")
}

func (f *Firecracker) DirectPeerAddr(id string) (netip.Addr, error) {
	if !identifier.MatchString(id) {
		return netip.Addr{}, errors.New("invalid instance ID")
	}
	slot, err := f.slotForInstance(id)
	if err != nil {
		return netip.Addr{}, err
	}
	return firecracker.SlotPeerAddr(slot)
}

func (f *Firecracker) slotForInstance(sid string) (int, error) {
	id := f.resolveRunBinding(sid).nativeID
	f.netMu.RLock()
	if slot, ok := f.netByID[id]; ok && slot >= 1 && slot <= 32767 {
		f.netMu.RUnlock()
		return slot, nil
	}
	f.netMu.RUnlock()

	// Keep the read and cache fill under the same lock as release so that a
	// lookup racing with removal cannot republish a released index.
	f.netMu.Lock()
	defer f.netMu.Unlock()
	if slot, ok := f.netByID[id]; ok && slot >= 1 && slot <= 32767 {
		return slot, nil
	}
	data, err := os.ReadFile(f.netPathByNativeID(id))
	if err != nil {
		return 0, errors.New("sandbox network record unavailable")
	}
	var n fcNetwork
	if json.Unmarshal(data, &n) != nil || n.Index < 1 || n.Index > 32767 {
		return 0, errors.New("invalid sandbox network record")
	}
	if f.netByID == nil {
		f.netByID = make(map[string]int)
	}
	f.netByID[id] = n.Index
	if n.Vsock {
		f.markVsockLocked(id)
	}
	return n.Index, nil
}

func (f *Firecracker) directPeerEndpoint(i core.Instance, guestPort int) (netip.AddrPort, error) {
	if guestPort < 1 || guestPort > 65535 || !i.HasGuestPort(guestPort) {
		return netip.AddrPort{}, errors.New("guest port is not published")
	}
	peer, err := f.DirectPeerAddr(i.ID)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(peer, uint16(guestPort)), nil
}

func (f *Firecracker) helper(ctx context.Context, verb string, args ...string) ([]byte, error) {
	out := boundedOutput{max: 64 << 10}
	diagnostic := helperStderr{}
	if err := firecracker.RunNetworkHelper(f.w.config.HelperContext(ctx), f.w.config.Helper, verb, nil, &out, &diagnostic, args...); err != nil {
		if errors.Is(err, firecracker.ErrNetworkHelperNotDispatched) {
			return nil, err
		}
		return nil, fmt.Errorf("Firecracker network helper failed (%s): %s", verb, diagnostic.String())
	}
	return out.b.Bytes(), nil
}

func (f *Firecracker) downNetwork(ctx context.Context, sid string, slot int) error {
	id := f.resolveRunBinding(sid).nativeID
	// Failed net-up may roll back its root record while the node still owns a
	// reservation. Observe missing custody rather than asking root to act on an
	// unknown identifier.
	b, err := f.helper(ctx, "status", "--id", id, "--slot", strconv.Itoa(slot))
	if err != nil {
		return err
	}
	var status firecracker.Status
	if json.Unmarshal(b, &status) != nil || (status.Slot != 0 && status.Slot != slot) {
		return errors.New("invalid helper slot status")
	}
	// Signal planned reader teardown before root kills the NFLOG process.
	if err == nil && f.auditDetach != nil {
		data, readErr := os.ReadFile(f.netPathByNativeID(id))
		var network fcNetwork
		if readErr == nil && json.Unmarshal(data, &network) == nil && network.Index == slot && network.Receipt.Birth != "" {
			f.auditDetach(slot, network.Receipt.Birth)
		}
	}
	if status.Slot != 0 {
		_, err = f.helper(ctx, "net-down", "--id", id, "--slot", strconv.Itoa(slot))
	}
	return err
}
func (f *Firecracker) network(ctx context.Context, i core.Instance, s core.Storage, restore bool, initial fcNetwork) (fcNetwork, error) {
	n, err := f.reserveLaunchSlot(ctx, i.ID, fcNetwork{Index: initial.Index})
	if err != nil {
		return n, err
	}
	// The durable reservation, not the lock, owns the index from here on; the
	// helper runs unlocked so concurrent creates do not serialize on netns setup.
	guestPorts, publishedRanges := f.publishedTCPRangesForPolicy(i.Ports, PublishedTCPRangesFromContext(ctx))
	for _, p := range guestPorts {
		if p == 0 {
			return n, errors.New("invalid network port")
		}
	}
	nativeID := f.resolveRunBinding(i.ID).nativeID
	cached := f.takeNetworkPlan(i.ID)
	var plan firecracker.NetworkPlan
	if i.StorageMode != "none" || cached != nil && !restore {
		request, err := networkRequest(i.Egress.Request, i.StorageMode, s)
		if err != nil {
			return n, err
		}
		if !restore && cached.matches(request, i.Egress.Digest) {
			plan = cached.plan
		} else if i.StorageMode != "none" {
			plan, err = firecracker.PrepareNetwork(f.w.config.HelperContext(ctx), f.w.config.Helper, nativeID, n.Index, request)
			if err != nil {
				return n, err
			}
		}
	}
	if egress.ValidateCaptured(i.Egress) != nil {
		return n, errors.New("invalid captured egress")
	}
	plan.Policy = i.Egress
	plan.Restore = restore
	plan.RequestedConnLimit = EffectiveQoS(ctx).NetworkConnLimit
	plan.PublishedTCPRanges = publishedRanges
	if i.Egress.HasBroker() {
		ports, err := f.credentialBrokerPorts(i.Egress)
		if err != nil {
			return n, err
		}
		plan.CredentialBrokerPorts = ports
	}
	applied, err := firecracker.ApplyNetwork(f.w.config.HelperContext(ctx), f.w.config.Helper, nativeID, n.Index, plan, guestPorts)
	if err != nil {
		return n, err
	}
	n.Namespace, n.TapName, n.GuestMAC, n.Receipt, n.Guest = applied.Namespace, applied.Tap, applied.GuestMAC, applied.Receipt, applied.Guest
	n.BaseImageSHA256, n.SharedDirs, n.RootfsInit = initial.BaseImageSHA256, initial.SharedDirs, initial.RootfsInit
	err = f.writeNetwork(i.ID, n)
	if err == nil && f.auditAttach != nil {
		err = f.auditAttach(ctx, f.Config().Helper, i.ID, n.Index, n.Receipt)
	}
	return n, err
}

func (f *Firecracker) credentialBrokerPorts(c egress.Captured) ([]uint16, error) {
	if c.HasCredentialRoutes() && f.broker == nil {
		return nil, errors.New("credential broker provider unavailable")
	}
	if !c.HasCredentialRoutes() || len(c.CredentialRouteGrants) != 0 {
		// Never re-read the mutable route table between admission and
		// net-up/net-update. The same signed-off ports survive hibernation.
		return c.CredentialBrokerPorts(), nil
	}
	// Only legacy captures lack immutable origins. Stream routes still
	// require an explicit grant at TLS/request authorization.
	ports, err := f.broker.BrokerPortsFor(c.CredentialRoutes)
	if len(c.BrokerHosts) > 0 && !slices.Contains(ports, 443) {
		ports = append(ports, 443)
	}
	return ports, err
}

func networkRequest(policy egress.Request, mode string, s core.Storage) (firecracker.NetworkRequest, error) {
	request := firecracker.NetworkRequest{Request: policy}
	request.Request.Infrastructure = nil
	if mode != "none" {
		u, err := url.Parse(s.Endpoint)
		if err != nil {
			return request, errors.New("invalid storage endpoint")
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return request, errors.New("invalid storage endpoint port")
		}
		for _, address := range s.Addresses {
			request.Storage = append(request.Storage, firecracker.StorageEndpoint{Address: address, Port: uint16(value)})
		}
	}
	return request, nil
}

// ImmutableNetworkModeError is a pre-dispatch refusal for a VM born without a NIC.
type ImmutableNetworkModeError struct{}

func (*ImmutableNetworkModeError) Error() string         { return "air-gapped VM has no network device" }
func (*ImmutableNetworkModeError) CleanupComplete() bool { return true }
func (*ImmutableNetworkModeError) NativeStarted() bool   { return false }

// UpdateNetwork atomically replaces a running Firecracker sandbox's egress
// ruleset via vmm-helper net-update, refreshes guest /etc/resolv.conf, and
// synchronizes or purges the guest's ephemeral broker CA.
func (f *Firecracker) UpdateNetwork(ctx context.Context, i core.Instance, newEgress egress.Captured, brokerInit BrokerInitData) (int, firecracker.NetworkReceipt, error) {
	if egress.ValidateCaptured(newEgress) != nil {
		return 0, firecracker.NetworkReceipt{}, errors.New("invalid captured egress")
	}
	n, err := f.readNetwork(i.ID)
	if err != nil {
		return 0, firecracker.NetworkReceipt{}, errors.New("sandbox network record unavailable or invalid")
	}
	if n.Vsock {
		// A conflicting record is not proof that native mutation is impossible.
		if !f.AirGappedEligible(i) || n.Namespace != "" || n.TapName != "" || n.GuestMAC != "" ||
			n.Receipt != (firecracker.NetworkReceipt{}) || n.Guest != (firecracker.GuestNetwork{}) {
			return 0, firecracker.NetworkReceipt{}, errors.New("invalid air-gapped network record")
		}
		return 0, firecracker.NetworkReceipt{}, &ImmutableNetworkModeError{}
	}
	plan := firecracker.NetworkPlan{Policy: newEgress}
	if newEgress.HasBroker() {
		plan.CredentialBrokerPorts, err = f.credentialBrokerPorts(newEgress)
		if err != nil {
			return 0, firecracker.NetworkReceipt{}, err
		}
	}
	ctx, cancel := f.w.operation(ctx)
	defer cancel()
	updated, err := firecracker.UpdateNetwork(f.w.config.HelperContext(ctx), f.w.config.Helper, f.resolveRunBinding(i.ID).nativeID, n.Index, plan)
	if err != nil {
		cause := fmt.Errorf("net-update: %w", err)
		if errors.Is(err, firecracker.ErrNetworkHelperNotDispatched) {
			return 0, firecracker.NetworkReceipt{}, &StartupError{cause: cause, stage: "network", cleanupComplete: true, nativeStarted: false}
		}
		return 0, firecracker.NetworkReceipt{}, cause
	}
	n.Receipt = updated.Receipt
	n.Guest = updated.Guest
	if err := f.writeNetwork(i.ID, n); err != nil {
		return 0, firecracker.NetworkReceipt{}, fmt.Errorf("write network record: %w", err)
	}
	updatedInst := i
	updatedInst.Egress = newEgress
	if err := f.bootstrapGuestNetwork(ctx, updatedInst, n, false); err != nil {
		return n.Index, updated.Receipt, errors.Join(firecracker.ErrNetworkIntegrity, fmt.Errorf("bootstrap guest network: %w", err))
	}
	if brokerInit.CAPEM != "" {
		if err := f.w.syncBrokerCA(ctx, updatedInst, i.AccessToken, brokerInit.CAPEM, brokerInit.EnvVars); err != nil {
			return n.Index, updated.Receipt, errors.Join(firecracker.ErrNetworkIntegrity, fmt.Errorf("sync broker CA: %w", err))
		}
	} else if i.Egress.HasBroker() {
		if err := f.w.syncBrokerCA(ctx, updatedInst, i.AccessToken, "", nil); err != nil {
			return n.Index, updated.Receipt, errors.Join(firecracker.ErrNetworkIntegrity, fmt.Errorf("purge broker CA: %w", err))
		}
	}
	return n.Index, updated.Receipt, nil
}

// Only the storage projection survives into net-up. Match the exact helper
// wire request (including ordered pins) without retaining caller-owned slices.
type fcNetworkPlan struct {
	request []byte
	plan    firecracker.NetworkPlan
	expires time.Time
}

func (p *fcNetworkPlan) matches(request firecracker.NetworkRequest, digest string) bool {
	if p == nil || p.plan.Policy.Digest != digest || !time.Now().Before(p.expires) {
		return false
	}
	wire, err := json.Marshal(request)
	return err == nil && bytes.Equal(wire, p.request)
}

func (f *Firecracker) takeNetworkPlan(id string) *fcNetworkPlan {
	f.planMu.Lock()
	defer f.planMu.Unlock()
	p := f.plans[id]
	delete(f.plans, id)
	return p
}

// PlanEgress resolves through the root helper before accepting a create. Planning
// has no native effect; slot one supplies the node-wide fenced topology inventory.
func (f *Firecracker) PlanEgress(ctx context.Context, id string, request egress.Request, mode string, storage core.Storage) (egress.Captured, error) {
	r, err := networkRequest(request, mode, storage)
	if err != nil {
		return egress.Captured{}, err
	}
	plan, err := firecracker.PrepareNetwork(f.w.config.HelperContext(ctx), f.w.config.Helper, f.resolveRunBinding(id).nativeID, 1, r)
	if err != nil {
		return plan.Policy, err
	}
	wire, err := json.Marshal(r)
	if err != nil {
		return egress.Captured{}, err
	}
	// Abandoned admissions are short-lived and bounded. The helper still
	// authorizes the captured policy against live inventory at net-up.
	const maxPlans = 1024
	const ttl = 30 * time.Second
	now := time.Now()
	f.planMu.Lock()
	defer f.planMu.Unlock()
	if f.plans == nil {
		f.plans = make(map[string]*fcNetworkPlan)
	}
	if !now.Before(f.planSweep) {
		for key, p := range f.plans {
			if !now.Before(p.expires) {
				delete(f.plans, key)
			}
		}
		f.planSweep = now.Add(ttl)
	}
	if len(f.plans) >= maxPlans {
		for key := range f.plans {
			delete(f.plans, key)
			break
		}
	}
	f.plans[id] = &fcNetworkPlan{request: wire, plan: plan, expires: now.Add(ttl)}
	return plan.Policy, nil
}

func (f *Firecracker) CheckEgressRestore(ctx context.Context, id string, captured egress.Captured, mode string, storage core.Storage) error {
	current, err := f.PlanEgress(ctx, id, captured.Request, mode, storage)
	if err != nil {
		return err
	}
	ceilingMode := egress.Allowlist
	ceilingRules := current.Effective
	ceilingDomains := current.Domains
	if egress.HasBroadPublicTCP443(current.Effective) {
		ceilingMode = egress.Allow
		ceilingRules = nil
		ceilingDomains = nil
	}
	ceiling := egress.Ceiling{Version: egress.SchemaVersion, Mode: ceilingMode,
		Rules: ceilingRules, Domains: ceilingDomains,
		// This is the helper's resolved grant, not its configurable ceiling.
		// A missing grant in that answer must never be synthesized on restore.
		AllowCredentialBroker: new(false),
		CredentialRoutes:      current.CredentialRoutes,
		ProtectedAllow:        append(slices.Clone(current.ProtectedAllow), current.DomainProtectedAllow...),
		Infrastructure:        current.Infrastructure, IPv6: egress.IPv6{Enabled: current.IPv6}}
	for _, rule := range current.DNS {
		address := rule.CIDR.Addr()
		if !slices.Contains(ceiling.DNSServers, address) {
			ceiling.DNSServers = append(ceiling.DNSServers, address)
		}
	}
	return egress.CheckRestore(ceiling, captured)
}

// SetBrokerProvider attaches the node-agent credential broker provider used to
// resolve per-sandbox TLS ports, ephemeral CA PEM, and placeholder env vars.
func (f *Firecracker) SetBrokerProvider(p BrokerProvider) {
	f.broker = p
}

func (f *Firecracker) SetEgressAuditObserver(attach func(context.Context, string, string, int, firecracker.NetworkReceipt) error, detach func(int, string)) error {
	f.auditAttach, f.auditDetach = attach, detach
	dir := filepath.Join(f.w.config.Home, "networks")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	// Finish the sorted custody scan before starting any helper. Receipt
	// integrity checks stay in attach so failures still fence the binding.
	type liveSlot struct {
		id      string
		slot    int
		receipt firecracker.NetworkReceipt
	}
	live := make([]liveSlot, 0, len(entries))
	var custodyErr error
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !identifier.MatchString(id) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		var network fcNetwork
		if err != nil || json.Unmarshal(data, &network) != nil {
			if custodyErr == nil {
				custodyErr = errors.New("audit network custody unavailable")
			}
			continue
		}
		if network.Receipt.Birth == "" {
			continue // An unpublished reservation or anonymous standby has no tenant audit binding.
		}
		live = append(live, liveSlot{f.resourceSID(id), network.Index, network.Receipt})
	}
	attachErr := startup.Check(len(live), 16, func(i int) error {
		s := &live[i]
		return attach(context.Background(), f.w.config.Helper, s.id, s.slot, s.receipt)
	})
	if custodyErr != nil {
		return custodyErr
	}
	return attachErr
}

func (f *Firecracker) readNetwork(id string) (fcNetwork, error) {
	var n fcNetwork
	if err := readFCJSONLimit(f.netPath(id), &n, maxSharedFSMetadataBytes); err != nil {
		return fcNetwork{}, err
	}
	if n.Index < 1 || n.Index > 32767 || firecracker.ValidateSharedDirMounts(n.SharedDirs) != nil || n.RootfsInit != nil && !validFCInit(*n.RootfsInit) {
		return fcNetwork{}, nativeProofMismatch("invalid network ownership record")
	}
	return n, nil
}

// writeNetwork publishes whole records so reservation scans cannot see a
// partially written helper receipt.
func (f *Firecracker) writeNetwork(id string, n fcNetwork) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	path := f.netPath(id)
	// Ordinary cold starts do not pay a separate durability barrier. For
	// transferable custody this one physical file must survive the SQL bind.
	resources := f.w.resources
	durable := resources != nil && resources.nativeFor(id).NativeID != ""
	file, err := os.CreateTemp(filepath.Dir(path), ".network-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(b)
	if err == nil && durable {
		err = resources.syncNativeFile(file)
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	if durable {
		return resources.syncNativeDirectory(filepath.Dir(path))
	}
	return nil
}

func (f *Firecracker) scanNetworksLocked(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	used := make(map[int]string, len(entries)+len(f.retiringNet))
	byID := make(map[string]int, len(entries)+len(f.retiringNet))
	for id, slot := range f.retiringNet {
		used[slot], byID[id] = id, slot
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		if f.resolveRunBinding(id).nativeID != id {
			return errors.New("logical sandbox has a duplicate physical network record")
		}
		b, readErr := os.ReadFile(filepath.Join(dir, e.Name()))
		if errors.Is(readErr, os.ErrNotExist) {
			// Removal can unlink this record without netMu; pending
			// retirement remains reserved by retiringNet.
			continue
		}
		if readErr != nil {
			return readErr
		}
		var existing fcNetwork
		if json.Unmarshal(b, &existing) != nil || existing.Index < 1 || existing.Index > 32767 {
			return errors.New("invalid network ownership record")
		}
		if owner := used[existing.Index]; owner != "" && owner != id {
			return errors.New("conflicting Firecracker slot owners")
		}
		if slot := byID[id]; slot != 0 && slot != existing.Index {
			return errors.New("conflicting Firecracker slot reservations")
		}
		used[existing.Index] = id
		byID[id] = existing.Index
		if existing.Vsock {
			f.markVsockLocked(id)
		}
	}
	f.netUsed = used
	f.netByID = byID
	f.netDir = dir
	f.netLoaded = true
	return nil
}

// Reserve the slot before erasing the network record or cleaning helper-only
// custody. An allocator scan cannot drop it until the resident is settled.
func (f *Firecracker) reserveNetworkRetirement(id string, slot int) error {
	f.netMu.Lock()
	defer f.netMu.Unlock()
	if slot == 0 {
		slot = f.netByID[id]
	}
	if slot == 0 {
		return nil
	}
	conflicts := func() bool {
		cached, retiring, owner := f.netByID[id], f.retiringNet[id], f.netUsed[slot]
		return cached != 0 && cached != slot || retiring != 0 && retiring != slot || owner != "" && owner != id
	}
	if conflicts() {
		return errIndeterminateCustody
	}
	dir := filepath.Dir(f.netPathByNativeID(id))
	if !f.netLoaded || f.netDir != dir {
		if err := f.scanNetworksLocked(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errIndeterminateCustody, err)
		}
		if conflicts() {
			return errIndeterminateCustody
		}
	}
	if f.retiringNet == nil {
		f.retiringNet = make(map[string]int)
	}
	if f.netByID == nil {
		f.netByID = make(map[string]int)
	}
	if f.netUsed == nil {
		f.netUsed = make(map[int]string)
	}
	f.retiringNet[id], f.netByID[id], f.netUsed[slot] = slot, slot, id
	return nil
}

func (f *Firecracker) releaseNetworkIndex(id string, index int) {
	f.netMu.Lock()
	if v := f.vsocks[id]; v != nil {
		defer v.mux.Close()
	}
	defer f.netMu.Unlock()
	delete(f.vsocks, id)
	if retiring := f.retiringNet[id]; retiring != 0 {
		index = retiring
		delete(f.retiringNet, id)
	}
	if index >= 1 && f.netUsed[index] == id {
		delete(f.netUsed, index)
	}
	if cur, ok := f.netByID[id]; ok {
		delete(f.netByID, id)
		if f.netUsed[cur] == id {
			delete(f.netUsed, cur)
		}
	}
}

// ReserveBuildSlots partitions a local controller's jail before it starts
// admitting work. An old assignment must be drained, never silently reused.
func (f *Firecracker) ReserveBuildSlots(first, last int) error {
	f.netMu.Lock()
	defer f.netMu.Unlock()
	if err := f.refreshJailLocked(); err != nil {
		return err
	}
	if first <= 1 || last < first || last > f.maxSlots || f.buildSlotMin != 0 {
		return errors.New("template build slots exceed Firecracker jail capacity")
	}
	if err := f.scanNetworksLocked(filepath.Dir(f.netPath(""))); err != nil {
		return err
	}
	for slot := range f.netUsed {
		if slot >= first && slot <= last {
			return errors.New("template build slots overlap an existing sandbox")
		}
	}
	f.buildSlotMin, f.buildSlotMax = first, last
	return nil
}

func (f *Firecracker) isReservedBuilderEntry(id string, slot int) bool {
	return f.buildSlotMin > 0 && slot >= f.buildSlotMin && slot <= f.buildSlotMax && fctemplate.IsBuilderVMID(id)
}

// ReapOrphanedBuildVMs runs once, before sandbox inventory. A standalone
// builder may still be using the jail, so never infer abandonment from ID alone.
func (f *Firecracker) ReapOrphanedBuildVMs(ctx context.Context) error {
	driver, ok := f.driver.(fcCustodyDriver)
	if f.buildSlotMin == 0 || !ok {
		return nil
	}
	entries, err := driver.ListEntries(ctx)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if f.isReservedBuilderEntry(entry.ID, entry.Slot) {
			if err := f.reapBuildVM(ctx, driver, entry); err != nil {
				return err
			}
		}
	}
	return nil
}

func (f *Firecracker) reapBuildVM(ctx context.Context, driver fcSlotKiller, entry firecracker.ListEntry) error {
	cfg := f.w.config
	lease, err := os.OpenFile(filepath.Join(cfg.Home, "networks.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lease.Close()
	// ReserveBuildSlots already excluded durable sandbox assignments. Use
	// the builder's byte-range lock to distinguish a live lease from I/O errors.
	if acquired, err := firecracker.TryNetworkSlot(lease, entry.Slot); err != nil || !acquired {
		return err
	}
	if err := driver.KillSlot(ctx, entry.ID, entry.Slot); err != nil {
		return err
	}
	if cfg.Helper != "" {
		if err := f.downNetwork(ctx, entry.ID, entry.Slot); err != nil {
			return err
		}
	}
	var root string
	f.netMu.RLock()
	if f.jail != nil {
		root = f.jail.CgroupRoot
	} else if r := f.w.resources; r != nil && r.cfg.RuntimeCPU != nil {
		root = r.cfg.RuntimeCPU.Root
	}
	f.netMu.RUnlock()
	if err := fctemplate.RetireBuildCgroup(root, entry.ID); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(cfg.Home, "snapshots", entry.ID))
}

// reserveNetwork persists one unused index under the node-wide lock. An
// uncertain helper result after this point still requires net-down cleanup.
func (f *Firecracker) reserveNetwork(id string) (fcNetwork, error) {
	return f.reserveSlot(id, fcNetwork{})
}

func (f *Firecracker) reserveSlot(sid string, n fcNetwork) (fcNetwork, error) {
	id := f.resolveRunBinding(sid).nativeID
	// Query outside both reservation locks. A stale hint can cost a cold
	// miss, but cannot bypass the builder lease or grant any slot custody.
	var hints fcPreparedSnapshot
	if !n.Vsock && n.Index == 0 {
		hints = f.prepared.snapshot(f.w.config)
	}
	lock, err := os.OpenFile(filepath.Join(f.Config().Home, "networks.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return n, err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return n, err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	dir := filepath.Dir(f.netPathByNativeID(id))
	f.netMu.Lock()
	defer f.netMu.Unlock()
	if !f.netLoaded || f.netDir != dir {
		if err = f.scanNetworksLocked(dir); err != nil {
			return n, err
		}
	}
	if f.retiringNet[id] != 0 {
		return n, errors.New("Firecracker network retirement pending")
	}
	if err := f.refreshJailLocked(); err != nil {
		return n, err
	}
	maxSlots := f.maxSlots
	if maxSlots <= 0 || maxSlots > 32767 {
		maxSlots = 32767
	}
	// The helper warms the lower half of the full jail. Descending vsock
	// allocation reaches those slots only after exhausting the upper half.
	warm := maxSlots / 2
	required := n.Index
	if required < 0 || required > maxSlots {
		return n, errors.New("Firecracker required slot outside worker range")
	}
	trySlot := func(idx int) (bool, error) {
		if f.buildSlotMin != 0 && idx >= f.buildSlotMin && idx <= f.buildSlotMax {
			return false, nil
		}
		if _, taken := f.netUsed[idx]; taken {
			return false, nil
		}
		// A standalone builder may share this jail without sharing our
		// in-memory index. Hold the lease through writeNetwork.
		return firecracker.TryNetworkSlot(lock, idx)
	}
	findFree := func() (int, error) {
		if hints.Generation != 0 && time.Now().Before(hints.expires) {
			start, _ := slices.BinarySearch(hints.Slots, f.nextSlot+1)
			for offset := range hints.Slots {
				idx := hints.Slots[(start+offset)%len(hints.Slots)]
				if idx > warm {
					continue
				}
				if ok, err := trySlot(idx); err != nil || ok {
					return idx, err
				}
			}
		}
		count := maxSlots
		if required != 0 {
			count = 1
		}
		for offset := range count {
			idx := offset + 1
			if required != 0 {
				idx = required
			} else if n.Vsock {
				idx = maxSlots - offset
			} else if offset < warm {
				// Rotate within the warm range before spilling upwards.
				idx = (f.nextSlot+offset)%warm + 1
			}
			if ok, err := trySlot(idx); err != nil || ok {
				return idx, err
			}
		}
		return 0, nil
	}
	n.Index, err = findFree()
	if err != nil {
		return n, err
	}
	if n.Index == 0 {
		// Reconcile against disk once in case records were deleted outside Remove.
		if err = f.scanNetworksLocked(dir); err != nil {
			return n, err
		}
		n.Index, err = findFree()
		if err != nil {
			return n, err
		}
		if n.Index == 0 {
			if required != 0 {
				return n, errors.New("requested Firecracker slot is unavailable")
			}
			return n, ErrFirecrackerSlotsExhausted
		}
	}
	if _, err = os.Stat(f.netPathByNativeID(id)); !os.IsNotExist(err) {
		return n, errors.New("Firecracker network already owned")
	}
	if err = f.writeNetwork(sid, n); err != nil {
		// A failed directory sync can leave the new record visible. Force
		// reconciliation before another allocator may reuse this index.
		f.netLoaded = false
		return n, err
	}
	f.netUsed[n.Index] = id
	f.netByID[id] = n.Index
	if n.Vsock {
		f.markVsockLocked(id)
	} else if n.Index <= warm {
		f.nextSlot = n.Index % warm
	}
	return n, nil
}
func reflink(ctx context.Context, src, dst string) error {
	return cloneFCRootfs(ctx, nil, src, dst, firecracker.VerifiedRootfs{})
}

func cloneFCRootfs(ctx context.Context, driver fcDriver, src, dst string, verified firecracker.VerifiedRootfs) error {
	var err error
	if cloner, ok := driver.(interface {
		CloneRootfs(context.Context, string, string, firecracker.VerifiedRootfs) error
	}); ok {
		err = cloner.CloneRootfs(ctx, src, dst, verified)
	} else {
		err = fcRootfsCache.Clone(ctx, src, dst, 0600, verified)
	}
	if err != nil {
		return fmt.Errorf("Firecracker rootfs reflink failed: %w", err)
	}
	return nil
}
func (f *Firecracker) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	return f.start(ctx, i, s, nil)
}
func (f *Firecracker) Restore(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot) (core.LifecycleResult, error) {
	return f.start(ctx, i, s, &snap)
}

func (f *Firecracker) start(ctx context.Context, i core.Instance, s core.Storage, snap *core.Snapshot) (core.LifecycleResult, error) {
	return f.startVM(ctx, i, s, snap, nil, nil, nil)
}

// A rewind owns the existing network from the first teardown attempt, even
// before the new resource claim exists. All other starts acquire it below.
// A rewind or wake passes its checked descriptor and a continuation witness:
// the guest keeps its identity, and the witness advances only after thaw.
func (f *Firecracker) startVM(ctx context.Context, i core.Instance, s core.Storage, snap *core.Snapshot, cont *suspensionWitness, retained *fcNetwork, descriptor *fcCheckpointDescriptor) (result core.LifecycleResult, err error) {
	tpl, registered := f.pinTemplate(i.TemplateID)
	defer f.releaseTemplate(tpl.cache)
	stage := "validation"
	owned, rewindEntered := false, false
	var claim *StartupClaim
	category := phasetrace.CategoryCreate
	if snap != nil {
		category = phasetrace.CategoryRestore
	}
	var span phasetrace.Span
	phase := func(name string) {
		span.End()
		span = phasetrace.StartFromContext(ctx, category, name)
	}
	// One line per startup with cumulative step boundaries: operators locate a
	// slow or failed step without reading engine internals. Steps refine the
	// wire stage, whose value set is closed (nodeagent/wire.go).
	began, step, marks := time.Now(), "validation", make([]string, 0, 14)
	var uffdReady string
	mark := func(next string) {
		marks = append(marks, fmt.Sprintf("%s=%d", strings.ReplaceAll(step, " ", "_"), time.Since(began).Milliseconds()))
		step = next
		stage = firecrackerStartupStage(stage, next)
	}
	retain, indeterminateCustody := false, false
	if cont != nil || retained != nil {
		// StopForRewind leaves the retired serial inode in the jail until spawn.
		defer f.diagnostics.enter(i.ID, true)()
	}
	defer func() {
		span.End()
		cleanup := true
		if claim != nil {
			// Even without runtimeCPU, a run whose custody we cannot prove
			// keeps its full commitment instead of settling as ready.
			err = errors.Join(err, claim.Finish(owned, err == nil || retain && !indeterminateCustody))
		}
		if IsIndeterminateCustody(err) {
			// In particular a rewind that never stopped its source still
			// has native custody to preserve, not a rollback to run.
			indeterminateCustody, retain = true, true
		}
		// Remove owns listener teardown. After a possibly dispatched thaw,
		// the retained VM must keep both existing and new sharedfs streams.
		if err != nil && (owned || rewindEntered) && !retain {
			// Keep the attempt's terminal capture, not its expired deadline.
			c, stop := f.w.operation(context.WithoutCancel(ctx))
			e := f.Remove(c, i)
			stop()
			cleanup = e == nil
			if IsIndeterminateCustody(e) {
				indeterminateCustody = true
			}
			err = errors.Join(err, e)
		} else if err != nil && retain {
			cleanup = false
		}
		sid := sha256.Sum256([]byte(i.ID))
		outcome, failed := "ready", "none"
		if err != nil {
			outcome, failed = "failed", strings.ReplaceAll(step, " ", "_")
			cause := strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f {
					return ' '
				}
				return r
			}, strings.TrimSpace(err.Error()))
			if len(cause) > 256 {
				cause = cause[:256]
			}
			log.Printf("firecracker_startup sid_sha256=%x restore=%t outcome=%s failed_step=%s cleanup_complete=%t total_ms=%d steps_ms=%s error=%q", sid[:8], snap != nil, outcome, failed, cleanup, time.Since(began).Milliseconds(), strings.Join(marks, ","), cause)
		} else {
			log.Printf("firecracker_startup sid_sha256=%x restore=%t outcome=%s failed_step=%s cleanup_complete=%t total_ms=%d steps_ms=%s%s", sid[:8], snap != nil, outcome, failed, cleanup, time.Since(began).Milliseconds(), strings.Join(marks, ","), uffdReady)
		}
		if err != nil {
			result = core.LifecycleResult{}
			err = &StartupError{
				cause: err, stage: stage, cleanupComplete: cleanup, nativeStarted: owned,
				indeterminateCustody: indeterminateCustody,
			}
		}
	}()
	specs := sharedDirMounts(ctx)
	if cont != nil {
		if len(specs) != 0 && !slices.Equal(specs, cont.SharedDirs) {
			err = errors.New("shared directory grants differ from the retained sandbox")
			return
		}
		specs = cont.SharedDirs
	}
	if err = f.validateSharedFS(specs); err != nil {
		return
	}
	if len(specs) != 0 && i.StorageMode != "none" {
		if err = checkSharedDirOverlap(specs, "/dataset"); err != nil {
			return
		}
	}
	coldRestore, restoringCold := ctx.Value(checkpointColdBootKey{}).(fcCheckpointColdBoot)
	var source string
	var d fcCheckpointDescriptor
	if snap != nil {
		id, refErr := fcSnapshotID(snap.EngineRef)
		if refErr != nil {
			err = refErr
			return
		}
		egressMatches := snap.Egress.Digest == i.Egress.Digest
		if cont == nil && !egressMatches {
			egressMatches = egress.SameBasePolicy(snap.Egress, i.Egress)
		}
		if id != snap.ID || len(snap.AccessToken) < 32 || (snap.AccessToken == i.AccessToken) != (cont != nil) || snap.StorageMode != i.StorageMode || snap.StorageBindingID != i.StorageBindingID || snap.Endpoint != s.Endpoint || snap.Bucket != s.Bucket || !egressMatches {
			err = errors.New("snapshot identity, storage or egress mismatch")
			return
		}
		source = filepath.Join(f.Config().Home, "snapshots", id)
		if _, err = os.Stat(filepath.Join(source, "complete")); err != nil {
			return
		}
		switch {
		case coldRestore.rootfs != nil:
			d = *coldRestore.rootfs // already bound to the approved rootfs-only graph
		case descriptor != nil:
			d = *descriptor
		default:
			if d, err = readFCOptionalDescriptor(source); err != nil {
				return
			}
		}
		// Captured envd memory may still execute hooks even though this
		// worker no longer configures them. A fresh boot cannot load it.
		if !restoringCold && d.hasRetiredLifecycleHooks {
			stage, err = fcRetiredLifecycleHooksStage, ErrRetiredCheckpointHooks
			return
		}
	}
	if retained != nil {
		if rewindEntered, err = f.removeVM(ctx, i, retained); err != nil {
			return
		}
		// Don't start payload verification or admission on an expired request.
		if err = ctx.Err(); err != nil {
			return
		}
	}
	mode, err := f.instanceBootMode(i, tpl, registered)
	if err != nil {
		return
	}
	// A snapshot cannot gain or lose a NIC at load time. A networked
	// provision from a no-NIC template needs a fresh machine on the same disk.
	airGapped := tpl.manifest.Vsock && f.AirGappedEligible(i)
	cold := restoringCold || snap == nil && (mode == BootModeCold || tpl.manifest.Vsock && !airGapped || len(specs) != 0)
	rootfsInit := tpl.manifest.Init
	if cold && cont != nil && len(specs) != 0 {
		err = errors.New("shared directory continuation requires captured guest memory")
		return
	}
	boot, canBoot := f.driver.(fcColdBootDriver)
	if cold && !canBoot {
		err = errors.New("Firecracker driver cannot cold boot")
		return
	}
	if tpl.manifest.BaseImageSHA256 != "" && f.BaseStore == nil {
		err = errors.New("Firecracker shared drive requires worker.baseStoreDir")
		return
	}
	if err = validateInstanceStorage(i, s); err != nil {
		return
	}
	drives, _ := ctx.Value(fcVolumeDrivesKey{}).([]FCVolumeDrive)
	mountVolumes := len(drives) > 0 && f.mountGuestVolumes
	mountMode := VolumeMountModeFromContext(ctx)
	switch {
	case mountMode == MountRequireExisting:
		if snap == nil || cold || cont != nil || !mountVolumes {
			err = errors.New("verifying existing volume mounts requires a memory fork with guest volume mounts enabled and staged drives")
			return
		}
	case cont != nil && !cold:
		mountMode = MountResumeExisting
	default:
		mountMode = MountFresh
	}
	var volumePaths []string
	if len(drives) > 0 {
		if drives, err = ValidateFCVolumeDrives(drives); err != nil {
			return
		}
		if volumePaths, err = fcVolumePaths(drives, tpl.manifest.VolumeSlots); err != nil {
			return
		}
		for _, drive := range drives {
			if err = checkSharedDirOverlap(specs, drive.MountPath); err != nil {
				return
			}
		}
	}
	var memBackend firecracker.MemBackend
	if !cold {
		memBackend, err = f.resolveMemBackend()
		if err != nil {
			return
		}
	}
	var remote *RangeChunkUFFDBacking
	var remoteAuthenticated bool
	if fcMemBackendCanPage(memBackend) {
		if reader := TakeRemoteRangeReader(ctx); reader != nil {
			if reader.LogicalSize() != uint64(i.MemoryMB)<<20 {
				err = errors.Join(errors.New("remote UFFD memory size mismatch"), reader.Close())
				return
			}
			remoteAuthenticated = reader.Authenticated()
			remote, err = NewRangeChunkUFFDBacking(ctx, reader, nil, false)
			if err != nil {
				return
			}
			defer func() {
				if remote != nil {
					err = errors.Join(err, remote.Close())
				}
			}()
		}
	}
	ctx, cancel := f.w.operation(ctx)
	defer cancel()
	matDir := f.materializedSnapshotDir(i.ID)
	if _, e := os.Lstat(matDir); !os.IsNotExist(e) {
		err = errors.New("Firecracker materialized snapshot directory already exists")
		return
	}
	var compact *fcHibernationMetadata
	var base *fcVerifiedBase
	var overlay *fcUFFDOverlay
	if snap == nil {
		source = tpl.cacheDir
		if !registered && source == "" {
			source = f.w.config.TemplateDir
		}
	} else {
		if compact, err = readFCHibernation(source); err != nil {
			return
		}
		if d.Schema != "" {
			rootfsInit = d.Init
		} else if compact != nil {
			err = errors.New("Firecracker hibernation descriptor missing")
			return
		}
		if d.BaseImageSHA256 != tpl.manifest.BaseImageSHA256 || !cold && d.TemplateID != "" && d.TemplateID != i.TemplateID {
			err = errors.New("snapshot template mismatch")
			return
		}
		if !cold {
			// The snapshot cannot grant access. The explicit or retained
			// grants must match the mounted paths and access in captured RAM.
			// The recorded slot is historical, not a placement constraint.
			if d.SharedFSGrant != sharedDirGrantDigest(specs) {
				err = errors.New("snapshot shared directory grants do not match")
				return
			}
			if d.VCPUs == 0 && mode == BootModeCold || d.VCPUs != 0 && (d.VCPUs != i.CPUCount || d.MemMiB != i.MemoryMB) {
				err = errors.New("snapshot machine geometry mismatch")
				return
			}
			if d.Vsock && !airGapped {
				err = errors.New("no-NIC snapshot cannot restore with network grants")
				return
			}
			airGapped = d.Vsock
		} else if compact != nil {
			err = errors.New("cold restore requires a materialized rootfs")
			return
		}
	}
	if memBackend == firecracker.MemBackendHybrid {
		if remote != nil || snap != nil && (compact == nil || compact.usesUFFDOverlay(firecracker.MemBackendUffd)) {
			memBackend = firecracker.MemBackendUffd
		} else {
			memBackend = firecracker.MemBackendFile
		}
	}
	if compact != nil {
		if !compact.matches(d) || !d.matchesDisk(i.DiskSizeMB) {
			err = errors.New("hibernation descriptor or disk size mismatch")
			return
		}
		if cfg, ok := f.w.resources.DiskQuota(); ok && int64(compact.RootfsInodes) > cfg.MaxSandboxInodes {
			err = errors.New("hibernated rootfs exceeds guest inode limit")
			return
		}
		// A layered pager verifies memory on the exact inodes it pins.
		layered := compact.ParentSnapshotID != "" && compact.usesUFFDOverlay(memBackend)
		if err = compact.proveLocalPayloads(ctx, source, remote == nil && !layered); err != nil {
			return
		}
		defer f.releaseTemplate(f.pinTemplateBase(compact.BaseSnapshotID))
		base, err = compact.fcSnapshotBase.openForRestore(ctx, filepath.Join(filepath.Dir(source), compact.BaseSnapshotID), remote == nil)
		if err != nil {
			return
		}
		defer base.close()
		if remote == nil && compact.usesUFFDOverlay(memBackend) {
			overlay, err = fcOpenUFFDOverlay(ctx, source, compact, base)
			if err != nil {
				return
			}
			defer overlay.close()
		}
	}
	var verified firecracker.VerifiedRootfs
	if compact == nil {
		if verified, err = verifyFCRootfs(source, i.DiskSizeMB, f.w.resources); err != nil {
			return
		}
		if snap != nil && !cold && !remoteAuthenticated {
			// Descriptorless raw snapshots predate recorded member sizes.
			info, e := os.Lstat(filepath.Join(source, "snapshot.mem"))
			if remote != nil && errors.Is(e, os.ErrNotExist) {
				err = errors.New("raw snapshot without local memory requires authenticated CGUFFD2")
				return
			}
			if e != nil || !info.Mode().IsRegular() || info.Size() == 0 ||
				d.Schema != "" && info.Size() != d.Sizes["snapshot.mem"] {
				err = errors.New("snapshot memory file is missing or does not match the descriptor")
				return
			}
		}
	}
	// Templates and raw snapshots supply the guest inode count at admission.
	// Compact restores can only verify and record it after materialization.
	rootfsGeom := verified.Geometry()
	var passwd []byte
	if i.StorageMode != "none" {
		passwd, err = readCredentials(s)
		if err != nil {
			return
		}
	}
	mark("node resources")
	phase("resources")
	var rootfsBytes, extraBytes, diskInodes int64
	if f.w.resources.DiskQuotaEnabled() {
		rootfsBytes = SandboxDiskDemand(i.DiskSizeMB)
		diskInodes = f.w.resources.SandboxHostInodeDemand()
		if compact != nil {
			// All compact restores create matDir and snapshot.state.
			extraBytes = compact.StateLogicalBytes
			diskInodes = saturatingAdd(diskInodes, 2)
			switch {
			case remote != nil: // Hydration is charged separately below.
			case overlay == nil: // Private snapshot.mem, even for UFFD full.
				extraBytes = saturatingAdd(extraBytes, compact.MemLogicalBytes)
				diskInodes = saturatingAdd(diskInodes, 1)
			case overlay.chunks == nil: // Only FCSDF1 writes uffd.overlay.
				extraBytes = saturatingAdd(extraBytes, compact.MemPayload.DataBytes)
				diskInodes = saturatingAdd(diskInodes, 1)
			}
			if remote == nil && compact.Mode == fcHibernationModeDiff {
				// Both local backends retain the compressed parent for the next capture.
				extraBytes = saturatingAdd(extraBytes, compact.MemPayload.CompressedBytes)
				diskInodes = saturatingAdd(diskInodes, 1)
			}
			if overlay != nil {
				for _, ancestor := range overlay.ancestors {
					extraBytes = saturatingAdd(extraBytes, ancestor.payload.CompressedBytes)
					diskInodes = saturatingAdd(diskInodes, 1)
				}
			}
		}
		if remote != nil {
			extraBytes = saturatingAdd(extraBytes, remote.HydratedDataBytes())
			diskInodes = saturatingAdd(diskInodes, 1)
		}
	}
	var replacement nativeOwner
	if retained != nil {
		replacement = f.w.resources.nativeFor(i.ID)
	}
	claim, err = f.w.resources.acquireRun(ctx, replacement, i.ID, f.w.config.Home, i.CPUCount, f.w.resources.StartupCPUDemand(i.CPUCount), int64(i.MemoryMB)<<20, rootfsBytes, extraBytes, diskInodes, int64(rootfsGeom.InodesCount))
	if err != nil {
		return
	}
	mark("native restore")
	nativeID := f.resolveRunBinding(i.ID).nativeID
	_, vmErr := os.Lstat(f.vmDirByNativeID(nativeID))
	_, netErr := os.Lstat(f.netPath(i.ID))
	// A fresh, locally absent ID still goes through exclusive slot reservation
	// and the root helper's custody checks. Recovery must also prove UFFD custody.
	if replacement.State == nativeRewinding {
		// The source is gone and this claim excludes other starts. A cancelled
		// read is still pre-effect: Finish drops the reservation and the
		// bounded rollback above independently proves and cleans the slot.
		if _, _, err = f.aliasStatus(ctx, runBinding{nativeID, i.ID}, retained, true); err != nil {
			return
		}
	} else if snap != nil || cont != nil || !os.IsNotExist(vmErr) || !os.IsNotExist(netErr) {
		var alive bool
		alive, err = f.IsRunning(ctx, i)
		if err != nil {
			return
		}
		if alive {
			err = errors.New("Firecracker instance already running")
			return
		}
	}
	if !os.IsNotExist(vmErr) {
		err = errors.New("Firecracker VM directory already exists")
		return
	}
	if retained != nil {
		if netErr != nil || retained.Vsock != airGapped || cold {
			err = errors.New("Firecracker rewind network custody mismatch")
			return
		}
	} else if !os.IsNotExist(netErr) {
		err = errors.New("Firecracker network record already exists")
		return
	}
	if err = claim.BeginNative(); err != nil {
		return
	}
	owned = true
	f.diagnostics.forget(i.ID)
	var n fcNetwork
	baseID, prevBase := tpl.manifest.BaseImageSHA256, ""
	mark("network")
	phase("network")
	if retained != nil {
		n = *retained
		prevBase = retained.BaseImageSHA256
	} else {
		initial := fcNetwork{Vsock: airGapped, BaseImageSHA256: baseID, SharedDirs: specs, RootfsInit: &rootfsInit}
		if airGapped {
			n, err = f.reserveLaunchSlot(ctx, i.ID, initial)
		} else {
			n, err = f.network(ctx, i, s, snap != nil && !cold, initial)
		}
	}
	if err != nil {
		return
	}
	input := fcSnapshot{VolumeSlots: tpl.manifest.VolumeSlots, VolumePaths: volumePaths, Rewind: retained != nil}
	if airGapped || len(specs) != 0 {
		input.Vsock = &firecracker.VsockConfig{GuestCID: firecracker.VsockMinGuestCID, UDSPath: firecracker.JailVsockSock}
	}
	if len(specs) != 0 {
		if input.SharedFSSock, err = f.SharedFSUDSPath(i.ID); err != nil {
			return
		}
	}
	// Don't drop a same-base pin, even briefly.
	if prevBase != "" && prevBase != baseID {
		if err = f.unpinSnapshotBase(prevBase, "vm:"+nativeID); err != nil {
			return
		}
	}
	if retained != nil && (prevBase != baseID || !slices.Equal(n.SharedDirs, specs) || n.RootfsInit == nil || *n.RootfsInit != rootfsInit) {
		n.BaseImageSHA256, n.SharedDirs, n.RootfsInit = baseID, specs, &rootfsInit
		if err = f.writeNetwork(i.ID, n); err != nil {
			return
		}
	}
	if baseID != "" {
		// A live VM needs its own pin. A failed rewind and rollback can
		// leave the base recorded without a pin; re-pinning is idempotent.
		if err = f.pinSnapshotBase(baseID, "vm:"+nativeID); err != nil {
			return
		}
		var path string
		path, err = f.sharedDrive(ctx, baseID)
		if err != nil {
			return
		}
		input.ReadOnlyDrives = []string{path}
	}
	if err = os.Mkdir(f.vmDir(i.ID), 0700); err != nil {
		return
	}
	if remote != nil {
		if err = remote.StartHydration(f.vmDir(i.ID)); err != nil {
			return
		}
	}
	mark("disk")
	phase("disk")
	disk := filepath.Join(f.vmDir(i.ID), "rootfs.ext4")
	memDir := source
	if compact == nil {
		if err = cloneFCRootfs(ctx, f.driver, filepath.Join(source, "rootfs.ext4"), disk, verified); err != nil {
			return
		}
	} else {
		memDir = matDir
		if err = os.Mkdir(matDir, 0700); err != nil {
			return
		}
		dest := fcMaterialization{memDir: matDir, rootfsDir: f.vmDir(i.ID), keepParent: true, skipMem: remote != nil}
		if err = fcMaterializeRestore(ctx, source, compact, base, dest, memBackend); err != nil {
			return
		}
		if f.w.resources.DiskQuotaEnabled() {
			if rootfsGeom, err = validateFCRootfsWithQuota(dest.rootfsDir, i.DiskSizeMB, f.w.resources); err != nil {
				return
			}
			if compact.RootfsInodes != 0 && uint64(compact.RootfsInodes) != rootfsGeom.InodesCount {
				err = errors.New("hibernated rootfs inode count changed")
				return
			}
			if err = claim.SetResidentGuestInodes(int64(rootfsGeom.InodesCount)); err != nil {
				return
			}
		}
	}
	if cold {
		// The saved disk is now private. No captured RAM, identity or
		// dirty bitmap participates in fresh guest initialization.
		snap = nil
	} else {
		input.State = filepath.Join(memDir, "snapshot.state")
		if remote == nil {
			input.Mem = filepath.Join(memDir, "snapshot.mem")
		}
		if err = f.recordVMOrigin(i, snap, input.Mem, compact, tpl); err != nil {
			return
		}
	}
	mark("vmm restore")
	phase("vmm_restore")
	var run fcRun
	var terminated bool
	// The single start attempt: the node authority names the exact original
	// cgroup child and the helper places the VMM there before it executes.
	var placement RuntimeCPUPlacement
	if placement, err = claim.nativePlacement(); err != nil {
		return
	}
	if len(specs) != 0 {
		if err = f.startSharedFSForVM(context.Background(), i.ID, specs); err != nil {
			return
		}
	}
	if cold {
		machine := firecracker.Machine{
			VCPUs: i.CPUCount, MemoryMiB: i.MemoryMB, Balloon: (*firecracker.BalloonConfig)(f.w.config.Balloon),
			VolumeSlots: input.VolumeSlots, VolumePaths: input.VolumePaths, ReadOnlyDrives: input.ReadOnlyDrives, Vsock: input.Vsock,
			SharedFSSock: input.SharedFSSock,
		}
		var bootArgs string
		if coldRestore.rootfs != nil {
			bootArgs = bootArgsForInit(rootfsInit)
		} else {
			bootArgs = tpl.manifest.BootArgs()
		}
		run, err = boot.Boot(ctx, nativeID, machine, disk, n, placement, bootArgs)
	} else if memBackend == firecracker.MemBackendUffd {
		run, terminated, err = f.restoreWithUFFD(ctx, i.ID, input, disk, n, placement, snap == nil, overlay, remote)
		remote = nil // restoreWithUFFD consumes the backing even on failure.
	} else {
		run, err = f.driver.Restore(ctx, nativeID, input, disk, n, placement)
	}
	if err != nil {
		if !terminated && run.PID != 0 {
			dead, proofErr := f.proveVMRunExited(i.ID, n.Index, run)
			terminated = dead && proofErr == nil
			if proofErr != nil {
				err = errors.Join(err, proofErr)
			}
		}
		if !terminated && (run.PID != 0 || firecracker.SpawnACKLost(err)) {
			retain, indeterminateCustody = true, true
			err = claim.markNativeCustodyUnknown(err)
		}
		return
	}
	// A same-slot replacement is still frozen. Until thaw dispatch, failure
	// must retire both the new run and the slot inherited from the old one.
	// A strict restore must likewise retire a guest that cannot verify its
	// mounts, so its adopted leases can return to suspended custody.
	retain = retained == nil && len(specs) == 0 && mountMode != MountRequireExisting
	uid, uidErr := processUID(run.PID)
	var exited bool
	exited, indeterminateCustody, err = f.registerVMRun(claim, n.Index, run, uid, uidErr)
	if err != nil {
		if exited {
			retain = false
		} else if indeterminateCustody {
			retain = true
		}
		return
	}
	result, err = f.bootstrapVM(ctx, i, s, tpl, n, fcVMBootstrap{
		snap: snap, cont: cont, cold: cold, rewind: retained != nil,
		specs: specs, drives: drives, mountVolumes: mountVolumes, mountMode: mountMode,
		passwd: passwd, retain: &retain, mark: mark, phase: phase,
	})
	if err == nil {
		if h := f.sealTemplateHotSet(nativeID); h != nil {
			st := h.Stats()
			rec := phasetrace.FromContext(ctx)
			rec.AddCounter(phasetrace.CategoryUFFD, "faults", int64(st.Faults))
			rec.AddCounter(phasetrace.CategoryUFFD, "copy_ioctls", int64(st.CopyIoctls))
			rec.AddCounter(phasetrace.CategoryUFFD, "zero_ioctls", int64(st.ZeroIoctls))
			rec.AddCounter(phasetrace.CategoryUFFD, "pages_copied", int64(st.PagesCopied))
			rec.AddCounter(phasetrace.CategoryUFFD, "pages_zeroed", int64(st.PagesZeroed))
			rec.AddCounter(phasetrace.CategoryUFFD, "prefetch_pages", int64(st.PrefetchPages))
			rec.AddCounter(phasetrace.CategoryUFFD, "prefill_pages", int64(st.PrefillPages))
			rec.AddCounter(phasetrace.CategoryUFFD, "prefill_ioctls", int64(st.PrefillIoctls))
			uffdReady = fmt.Sprintf(" uffd_faults=%d uffd_copy_ioctls=%d uffd_zero_ioctls=%d uffd_pages_copied=%d uffd_pages_zeroed=%d uffd_prefetch_pages=%d uffd_prefill_pages=%d uffd_prefill_ioctls=%d",
				st.Faults, st.CopyIoctls, st.ZeroIoctls, st.PagesCopied, st.PagesZeroed, st.PrefetchPages, st.PrefillPages, st.PrefillIoctls)
		}
		mark("done")
	}
	return
}

func firecrackerStartupStage(stage, step string) string {
	switch step {
	case "node resources", "native restore", "envd initialization", "storage bootstrap transaction", "envd health", "application startup", "application readiness", "host listener readiness":
		return step
	default:
		return stage
	}
}

type fcVMBootstrap struct {
	snap                       *core.Snapshot
	cont                       *suspensionWitness
	cold, rewind, mountVolumes bool
	specs                      []firecracker.SharedDirMountSpec
	drives                     []FCVolumeDrive
	mountMode                  VolumeMountMode
	passwd                     []byte
	retain                     *bool
	mark, phase                func(string)
}

// bootstrapVM starts only after the helper has made the monitor and guest
// accessible. Fresh restores and standbys use exactly the same guest protocol.
func (f *Firecracker) bootstrapVM(ctx context.Context, i core.Instance, s core.Storage, tpl fcValidatedTemplate, n fcNetwork, b fcVMBootstrap) (result core.LifecycleResult, err error) {
	snap, cont, cold, airGapped := b.snap, b.cont, b.cold, n.Vsock
	specs, mountVolumes, drives, mountMode := b.specs, b.mountVolumes, b.drives, b.mountMode
	mark, phase := b.mark, b.phase
	if cfg := f.w.config.Balloon; cfg != nil && !cold {
		// A snapshot captures device features, including whether a balloon
		// exists and supports stats. Only resize the captured device here.
		if e := f.SetBalloonTarget(ctx, i.ID, cfg.AmountMiB); e != nil && !isFCBalloonMissing(e) {
			err = e
			return
		}
	}
	// Cold boots (including disk-only restores) do not run the pristine
	// memory image on which the builder observed these capabilities.
	directInit := !cold && snap == nil && tpl.identity != "" && tpl.manifest.Bootstrap.DirectInit()
	sw, closeStartupClient := f.w.withStartupKeepAlive(ctx, directInit)
	defer closeStartupClient()
	healthIdentity := i
	var healthWait envdHealthResponse
	if !directInit {
		mark("envd health wait")
		phase("envd_health")
		if snap != nil {
			healthIdentity.AccessToken = snap.AccessToken
		}
		healthWait, err = waitHealthWith(ctx, sw, healthIdentity)
		if err != nil {
			return
		}
	}
	nativeGuestNet := !airGapped && (directInit || healthWait.guestNetworkCap == "native-v1")
	mark("envd initialization")
	phase("envd_init")
	var inlineVersion string
	var initRes initFreshResult
	if snap == nil {
		var brokerInit BrokerInitData
		if i.Egress.HasBroker() {
			if f.broker == nil {
				err = errors.New("credential broker provider unavailable")
				return
			}
			brokerInit, err = f.broker.BrokerInitFor(i.ID, i.Egress.CredentialRoutes)
			if err != nil {
				return
			}
		}
		var guestNet *guestNetworkPayload
		if nativeGuestNet {
			if err = validateGuestNetworkInputs(healthIdentity, n); err != nil {
				return
			}
			var payload guestNetworkPayload
			payload, err = buildGuestNetworkPayload(healthIdentity.Egress, n.Guest, false)
			if err != nil {
				return
			}
			guestNet = &payload
		}
		initRes, err = sw.initializeFreshWithOptions(ctx, i, brokerInit, guestNet)
		if err != nil {
			return
		}
		if directInit && (!initRes.initReady || nativeGuestNet && !initRes.guestNetworkApplied || initRes.envdVersion != tpl.manifest.Bootstrap.EnvdVersion) {
			err = errors.New("fresh initialization did not confirm template bootstrap capabilities")
			return
		}
		if initRes.initReady {
			inlineVersion = initRes.envdVersion
		}
	}
	// Mounts and storage refresh use the captured token while frozen. S3
	// refresh can remount the dataset, so establish networking first.
	restoreV1 := snap != nil && healthWait.restoreBootstrapCap == "restore-v1"
	inlineRestoreNet := restoreV1 && nativeGuestNet && !mountVolumes && i.StorageMode == "none"
	if !airGapped && !inlineRestoreNet && (!nativeGuestNet || !initRes.guestNetworkApplied) {
		if err = f.bootstrapGuestNetworkWith(ctx, sw, healthIdentity, n, snap != nil, nativeGuestNet); err != nil {
			return
		}
	}
	if mountVolumes {
		if err = f.MountGuestVolumeDrives(ctx, healthIdentity, drives, mountMode); err != nil {
			return
		}
	}
	if snap != nil {
		if i.StorageMode != "none" {
			err = f.refreshFrozen(ctx, i, s, snap.AccessToken)
			if err != nil {
				return
			}
		}
		if len(specs) != 0 {
			if err = sw.bootstrapSharedFS(ctx, healthIdentity, specs, true); err != nil {
				return
			}
		}
		if cont != nil {
			if err = f.fcVMState(ctx, i, "Running"); err != nil {
				return
			}
		}
		// All frozen prerequisites are complete. Only an acknowledged inline
		// thaw may replace the legacy sequence and its final readiness probes.
		opts := restoreBootstrapOptions{
			fork: cont == nil, rewind: b.rewind,
			inlineNetwork: inlineRestoreNet, retainOnThaw: b.retain,
		}
		applied := false
		if restoreV1 {
			var version string
			applied, version, err = f.bootstrapRestoredGuest(ctx, sw, i, n, snap, opts)
			if err != nil {
				return
			}
			if applied && i.StorageMode == "none" {
				inlineVersion = version
			}
		}
		if !applied {
			if inlineRestoreNet {
				if err = f.bootstrapGuestNetworkWith(ctx, sw, healthIdentity, n, true, true); err != nil {
					return
				}
			}
			if err = f.bootstrapRestoredGuestLegacy(ctx, sw, i, snap, opts); err != nil {
				return
			}
			*b.retain = true
			if err = sw.Unfreeze(ctx, i); err != nil {
				return
			}
		}
		if cont != nil {
			run, e := f.fcSuspensionRun(ctx, i)
			if e != nil {
				err = e
				return
			}
			cont.Run, cont.Phase = run, "running"
			if len(specs) != 0 {
				cont.SharedFSSlot = n.Index
			}
			if err = f.w.writeSuspension(i, cont); err != nil {
				return
			}
		}
	} else if i.StorageMode != "none" {
		mark("storage bootstrap transaction")
		if err = sw.transactionStorage(ctx, i, s, b.passwd); err != nil {
			return
		}
	}
	if snap == nil && len(specs) != 0 {
		mark("envd initialization")
		if err = sw.bootstrapSharedFS(ctx, i, specs, false); err != nil {
			return
		}
	}
	mark("envd health")
	if i.StorageMode != "none" {
		err = sw.readStorageMarker(ctx, i, s, i.AccessToken)
	} else if inlineVersion == "" {
		err = sw.expect(ctx, i, http.MethodGet, "/files?path=%2Fetc%2Fhostname", i.AccessToken, nil, 200)
	}
	if err != nil {
		return
	}
	if inlineVersion != "" {
		result.EnvdVersion = inlineVersion
	} else {
		var health envdResponse
		health, err = sw.expectResponse(ctx, i, http.MethodGet, "/health", i.AccessToken, nil, 204)
		if err != nil {
			return
		}
		result.EnvdVersion = health.envdVersion
	}
	phase("app_ready")
	if snap == nil {
		if err = sw.syncFreshGuestClock(ctx, i); err != nil {
			return
		}
		mark("application startup")
		if err = f.w.startApplicationManifest(ctx, i, tpl.appManifest); err != nil {
			return
		}
	}
	mark("application readiness")
	if err = f.w.proveApplicationManifest(ctx, i, tpl.appManifest); err != nil {
		return
	}
	mark("host listener readiness")
	if !airGapped {
		err = f.w.provePortListeners(ctx, i, snap == nil)
	}
	return
}

// A failed UID lookup or early registration exit never authorizes teardown.
// The helper must still own this exact birth in our slot and report it dead.
func (f *Firecracker) registerVMRun(claim *StartupClaim, slot int, run fcRun, uid uint32, uidErr error) (exited, indeterminateCustody bool, err error) {
	err = uidErr
	if err == nil {
		err = claim.Register(RunIdentity{PID: uint32(run.PID), StartTicks: run.StartTicks, UID: uid}, f.w.config.Firecracker)
		if err == nil {
			return false, false, nil
		}
		if err != errRunExitedBeforeRegister {
			// A rejected identity cannot authorize slot-level cleanup.
			return false, true, claim.markNativeCustodyUnknown(err)
		}
	}
	if dead, proofErr := f.proveVMRunExited(claim.sid, slot, run); proofErr == nil && dead {
		return true, false, err
	}
	return false, true, claim.markNativeCustodyUnknown(err)
}

func (f *Firecracker) proveVMRunExited(id string, slot int, run fcRun) (bool, error) {
	// Settling native custody must not depend on the caller's lifetime.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return f.runExited(ctx, id, slot, run)
}

func processUID(pid int) (uint32, error) {
	b, e := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if e != nil {
		return 0, e
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				break
			}
			v, e := strconv.ParseUint(fields[1], 10, 32)
			return uint32(v), e
		}
	}
	return 0, errors.New("process UID unavailable")
}
func (f *Firecracker) waitHealth(ctx context.Context, i core.Instance) error {
	_, err := waitHealthWith(ctx, f.w, i)
	return err
}
func (f *Firecracker) Unfreeze(ctx context.Context, i core.Instance) error {
	return f.w.Unfreeze(ctx, i)
}
func (f *Firecracker) IsRunning(ctx context.Context, i core.Instance) (bool, error) {
	if !identifier.MatchString(i.ID) {
		return false, errors.New("invalid instance ID")
	}
	b := f.resolveRunBinding(i.ID)
	var st firecracker.Status
	var err error
	if b.nativeID != b.resourceSID {
		st, _, err = f.aliasStatus(ctx, b, nil, false)
	} else if driver, ok := f.driver.(fcCustodyDriver); ok {
		st, err = driver.Status(ctx, b.nativeID)
	} else {
		_, alive, err := f.driver.Alive(b.nativeID)
		return alive, err
	}
	if err != nil {
		return false, err
	}
	if st.Alive && st.UFFD {
		driver, ok := f.driver.(fcUFFDRunKiller)
		if !ok {
			return false, errIndeterminateCustody
		}
		return f.checkUFFDRun(ctx, driver, b.nativeID, st.Slot, st.Run, st.Pager)
	}
	return st.Alive, nil
}
func (f *Firecracker) RunningIDs(ctx context.Context) (map[string]bool, error) {
	if driver, ok := f.driver.(fcCustodyDriver); ok {
		entries, err := driver.ListEntries(ctx)
		if err != nil {
			return nil, err
		}
		out := make(map[string]bool, len(entries))
		for _, entry := range entries {
			if !entry.Alive || f.isReservedBuilderEntry(entry.ID, entry.Slot) {
				continue
			}
			b := f.resolveRunBinding(entry.ID)
			sid, resources := b.resourceSID, f.w.resources
			if (entry.UFFD || b.nativeID != sid) && resources != nil && (resources.NativeCustodyUnknown(sid) || resources.RebootRetiredUnknownCustody(sid)) {
				out[sid] = true // retained inventory, not a serving or kill authorization
				continue
			}
			if b.nativeID != sid {
				o := resources.nativeFor(sid)
				if o.NativeID != entry.ID || o.LogicalSID != sid {
					return nil, errNativeObservationChanged
				}
				r, receiptErr := resources.recoveryResident(ctx, o)
				if receiptErr != nil {
					return nil, receiptErr
				}
				st := inventoryStatus(entry)
				verified, proofErr := f.verifiedLiveNative(ctx, o, r, st)
				if proofErr != nil {
					return nil, proofErr
				}
				if !verified {
					if proofErr := f.fenceObservedAlias(ctx, o, r, st); !IsIndeterminateCustody(proofErr) {
						return nil, proofErr
					}
					out[sid] = true
					continue // In particular never issue an orphan pager kill.
				}
			}
			if entry.UFFD {
				alive, fenceErr := f.checkUFFDRun(ctx, driver, entry.ID, entry.Slot, entry.Run, entry.Pager)
				if !alive {
					if fenceErr == nil {
						continue
					}
					// Inventory still observed an occupant. A failed orphan
					// fence for an owned SID is not a failed inventory.
					if resources == nil {
						err = errors.Join(err, fenceErr)
						continue
					}
					if proofErr := f.fenceOrphanRun(ctx, b, entry, fenceErr); proofErr != nil {
						err = errors.Join(err, fenceErr, proofErr)
						continue
					}
				}
			}
			out[sid] = true
		}
		return out, err
	}
	ids, e := f.driver.List()
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		b := f.resolveRunBinding(id)
		if b.nativeID != b.resourceSID {
			st, _, err := f.aliasStatus(ctx, b, nil, false)
			if err != nil {
				return nil, err
			}
			if !st.Alive {
				return nil, errIndeterminateCustody
			}
		}
		out[b.resourceSID] = true
	}
	return out, e
}
func (f *Firecracker) Remove(ctx context.Context, i core.Instance) error {
	_, err := f.removeVM(ctx, i, nil)
	return err
}

// The first result tells a rewind whether it owns rollback of the retained
// slot. A failed preflight neither authorizes a kill nor implies custody loss.
func (f *Firecracker) removeVM(ctx context.Context, i core.Instance, retained *fcNetwork) (bool, error) {
	if !identifier.MatchString(i.ID) {
		return false, errors.New("invalid instance ID")
	}
	resources, home := f.w.resources, f.w.config.Home
	nativeID := f.resolveRunBinding(i.ID).nativeID
	if err := f.waitUFFDFence(ctx, nativeID); err != nil {
		return false, err
	}
	if err := resources.beginResidentRemoval(i.ID, home, true); err != nil {
		return false, err
	}
	defer resources.endResidentRemoval(i.ID)
	b := f.resolveRunBinding(i.ID)
	if b.nativeID != nativeID || b.resourceSID != i.ID {
		return false, errIndeterminateCustody
	}
	// Anonymous rollback and startup reaping require the same registered
	// process and cgroup proof as an aliased tenant before a slot-directed kill.
	if b.nativeID != b.resourceSID || resources.nativeFor(i.ID).NativeID != "" {
		st, r, err := f.aliasStatus(ctx, b, retained, true)
		if errors.Is(err, errResidentOwner) {
			return false, errors.Join(errIndeterminateCustody, err)
		}
		if err != nil {
			return false, err
		}
		if retained != nil && !st.Alive && !r.found {
			// A retry after source settlement has no birth left to stop.
			// Re-authenticate both durable keys, never dispatch another kill.
			err = resources.settleResidentRemoval(i.ID, home, false, true)
			return err == nil, err
		}
	}
	if retained == nil {
		if err := resources.beginNativeRetirement(ctx, i.ID, home); err != nil {
			return false, err
		}
	}
	return true, f.teardownVM(ctx, i, nativeID, retained, nil)
}

// A replacement retires the old process and resident ledger entry, not the
// sandbox's slot, audit reader, network receipt or shared drive pin.
func (f *Firecracker) teardownVM(ctx context.Context, i core.Instance, nativeID string, retained *fcNetwork, stopped *firecracker.Status) (err error) {
	f.takeNetworkPlan(i.ID)
	if closeErr := f.stopSharedFSForVM(i.ID); closeErr != nil {
		defer func() { err = errors.Join(err, closeErr) }()
	}
	var n fcNetwork
	var networkErr error
	if retained != nil {
		n = *retained
	} else {
		n, networkErr = f.readNetwork(i.ID)
		if networkErr == nil && n.Receipt.Birth != "" && f.auditDetach != nil {
			// Root kill can terminate the reader before net-down runs.
			f.auditDetach(n.Index, n.Receipt.Birth)
		}
	}
	// The helper unlinks the original jail on kill. Take its bounded tail
	// before that cut and publish a terminal observation only after success.
	var logs vmLogRecord
	if retained == nil {
		logs = f.readVMLogs(ctx, i.ID, true)
		logs.owner = i.Owner
	}
	err = f.dispatchVMRemoval(i.ID, func() error {
		if stopped != nil {
			if stopped.Slot == 0 {
				return nil // The helper proved no slot was created.
			}
			if stopped.AirGapped {
				cleaner, ok := f.driver.(fcDeadSlotCleaner)
				if !ok {
					return errIndeterminateCustody
				}
				return cleaner.CleanDeadSlot(ctx, nativeID, stopped.Slot, stopped.Run)
			}
			cleaner, ok := f.driver.(fcDeadNetworkCleaner)
			if !ok {
				return errIndeterminateCustody
			}
			return cleaner.DownDeadNetwork(ctx, nativeID, stopped.Slot, stopped.Run)
		}
		if d, ok := f.driver.(fcRewindStopper); retained != nil && ok {
			return d.StopForRewind(ctx, nativeID, n.Index)
		}
		if sk, ok := f.driver.(fcSlotKiller); networkErr == nil && ok {
			return sk.KillSlot(ctx, nativeID, n.Index)
		}
		return f.driver.Kill(ctx, nativeID)
	})
	if retained == nil {
		f.diagnostics.record(ctx, logs, err == nil)
	}
	if err != nil {
		return err
	}
	f.EvictVsock(i.ID)
	if retained == nil && stopped == nil {
		if err := f.reserveNetworkRetirement(nativeID, n.Index); err != nil {
			// A successful stop hands pager retirement to us even if the
			// slot and resident must remain in custody for reconciliation.
			return errors.Join(err, f.closeUFFD(nativeID))
		}
	}
	var wg sync.WaitGroup
	var memErr, filesErr, networkCleanupErr error
	wg.Go(func() {
		// Retire the stopped run's memory even when rewind keeps its slot.
		memErr = f.closeUFFD(nativeID)
		filesErr = errors.Join(
			os.RemoveAll(f.materializedSnapshotDir(i.ID)),
			os.RemoveAll(f.vmDir(i.ID)),
		)
	})
	retireNetwork := retained == nil && networkErr == nil
	if retireNetwork {
		wg.Go(func() {
			if !n.Vsock && stopped == nil {
				if networkCleanupErr = f.downNetwork(ctx, i.ID, n.Index); networkCleanupErr != nil {
					return
				}
			}
			networkCleanupErr = f.unpinSnapshotBase(n.BaseImageSHA256, "vm:"+nativeID)
		})
	}
	wg.Wait()
	if memErr != nil {
		defer func() { err = errors.Join(err, memErr) }()
	}
	if os.IsNotExist(networkErr) {
		networkErr = nil
	}
	if err := errors.Join(filesErr, networkCleanupErr, networkErr); err != nil {
		return err
	}
	if retireNetwork {
		if err := os.Remove(f.netPath(i.ID)); err != nil {
			return err
		}
	}
	f.reapTemplateBackings()
	if err := f.w.resources.settleResidentRemoval(i.ID, f.w.config.Home, false, retained != nil); err != nil {
		return err
	}
	if retained == nil {
		f.releaseNetworkIndex(nativeID, n.Index)
	}
	return nil
}
func (f *Firecracker) ProveInstance(ctx context.Context, i core.Instance, s core.Storage) error {
	if e := f.validateInstance(i); e != nil {
		return e
	}
	if e := validateInstanceStorage(i, s); e != nil {
		return e
	}
	ctx, cancel := f.w.operation(ctx)
	defer cancel()
	ok, e := f.IsRunning(ctx, i)
	if e != nil {
		return e
	}
	if !ok {
		return errors.New("Firecracker instance is absent")
	}
	if e = f.proveSharedFS(i.ID, nil); e != nil {
		return e
	}
	if e = f.w.expect(ctx, i, http.MethodGet, "/health", i.AccessToken, nil, 204); e != nil {
		return e
	}
	if i.StorageMode != "none" {
		return f.w.readStorageMarker(ctx, i, s, i.AccessToken)
	}
	return f.w.expect(ctx, i, http.MethodGet, "/files?path=%2Fetc%2Fhostname", i.AccessToken, nil, 200)
}

// boundedOutput caps helper replies; an oversized reply is a protocol error.
type boundedOutput struct {
	b   bytes.Buffer
	max int
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.b.Len()+len(p) > b.max {
		return 0, errors.New("helper output exceeds bound")
	}
	return b.b.Write(p)
}

// helperStderr keeps a printable, single-line excerpt while draining the full
// stream. Oversized diagnostics must not abort or stall the helper.
type helperStderr struct {
	b [200]byte
	n int
}

func (s *helperStderr) Write(p []byte) (int, error) {
	n := min(len(p), len(s.b)-s.n)
	for j, b := range p[:n] {
		if b < ' ' || b > '~' {
			b = ' '
		}
		s.b[s.n+j] = b
	}
	s.n += n
	return len(p), nil
}

func (s *helperStderr) String() string { return strings.TrimSpace(string(s.b[:s.n])) }
