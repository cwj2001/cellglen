package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type fcDriverAdapter struct{ *firecracker.Driver }

var _ fcColdBootDriver = fcDriverAdapter{}
var _ fcUFFDRestoreDriver = fcDriverAdapter{}
var _ fcCustodyDriver = fcDriverAdapter{}
var _ fcRewindStopper = fcDriverAdapter{}
var _ fcLiveVolumeDriver = fcDriverAdapter{}
var _ fcStandbyDriver = fcDriverAdapter{}

func (n fcNetwork) driverNetwork() firecracker.Network {
	if n.Vsock {
		return firecracker.Network{Slot: n.Index}
	}
	return firecracker.Network{Namespace: n.Namespace, TapName: n.TapName, GuestMAC: n.GuestMAC}
}

func (d fcDriverAdapter) Boot(ctx context.Context, id string, m firecracker.Machine, disk string, n fcNetwork, p RuntimeCPUPlacement, bootArgs string) (fcRun, error) {
	r, err := d.Driver.Boot(ctx, id, m, disk, n.driverNetwork(), firecracker.Placement{Name: p.Name}, bootArgs)
	return fcRun(r), err
}

func (d fcDriverAdapter) Restore(ctx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement) (fcRun, error) {
	r, err := d.Driver.Restore(ctx, id, s, disk, n.driverNetwork(), firecracker.Placement{Name: p.Name})
	return fcRun(r), err
}

func (d fcDriverAdapter) PrepareStandby(ctx, ackCtx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement) (fcRun, error) {
	r, err := d.Driver.PrepareStandby(firecracker.WithStandbySpawnACKContext(ctx, ackCtx), id, s, disk, n.driverNetwork(), firecracker.Placement{Name: p.Name})
	return fcRun(r), err
}

func (d fcDriverAdapter) RestoreWithUFFD(ctx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement, uffdSock string) (fcRun, error) {
	r, err := d.Driver.RestoreWithUFFD(ctx, id, s, disk, n.driverNetwork(), firecracker.Placement{Name: p.Name}, uffdSock)
	return fcRun(r), err
}
func (d fcDriverAdapter) CreateSnapshot(ctx context.Context, id, dest string) error {
	return d.Driver.CreateSnapshot(ctx, id, dest)
}
func (d fcDriverAdapter) CreateDiffSnapshot(ctx context.Context, id, dest string) error {
	return d.Driver.CreateDiffSnapshot(ctx, id, dest)
}
func (d fcDriverAdapter) Alive(id string) (fcRun, bool, error) {
	r, ok, e := d.Driver.Alive(id)
	return fcRun(r), ok, e
}
func (d fcDriverAdapter) KillSlot(ctx context.Context, id string, slot int) error {
	return d.Driver.KillSlot(ctx, id, slot)
}

func (d fcDriverAdapter) AttachVolume(ctx context.Context, id string, slot int, hostPath string, readOnly bool) error {
	return d.Driver.AttachVolume(ctx, id, slot, hostPath, readOnly)
}

func (d fcDriverAdapter) DetachVolume(ctx context.Context, id string, slot int) error {
	return d.Driver.DetachVolume(ctx, id, slot)
}

var loadFCJailConfig = firecracker.LoadJailConfig

// Policy publication replaces the root-owned inode. Revalidate only on a
// change, while holding netMu, before any allocator can use the new range.
func (f *Firecracker) refreshJailLocked() error {
	if f.jail == nil {
		return nil
	}
	info, err := os.Lstat(firecracker.JailConfigPath)
	if err != nil {
		return err
	}
	if prev := f.jailFile; prev != nil && os.SameFile(prev, info) && prev.ModTime() == info.ModTime() && prev.Mode() == info.Mode() && prev.Size() == info.Size() {
		return nil
	}
	next, err := loadFCJailConfig(firecracker.JailConfigPath)
	if err != nil {
		return err
	}
	if !helperpolicy.SameAuthority(*f.jail, next) || next.Slots < f.maxSlots {
		return errors.New("Firecracker jail authority changed; drain and reopen required")
	}
	f.jail, f.jailFile, f.maxSlots = &next, info, next.Slots
	return nil
}

func (f *Firecracker) currentJail() (*firecracker.JailConfig, error) {
	f.netMu.Lock()
	defer f.netMu.Unlock()
	if err := f.refreshJailLocked(); err != nil {
		return nil, err
	}
	if f.jail == nil {
		return nil, errors.New("Firecracker jail authority unavailable")
	}
	return f.jail, nil
}

// HostQoS supplies a read-only ceiling for fresh admission. The helper
// independently clamps against its current policy at execution.
func (f *Firecracker) HostQoS() (qos.WorkloadQoS, error) {
	c, err := f.currentJail()
	if err != nil {
		return qos.WorkloadQoS{}, err
	}
	return qos.WorkloadQoS{DriveRateLimit: c.DriveRateLimit, NetworkRateLimit: c.NetworkRateLimit, NetworkConnLimit: c.NetworkConnLimit}, nil
}

// EgressPolicy supplies evidence only. The agent independently binds this
// projection to the digest returned by the privileged planner.
func (f *Firecracker) EgressPolicy() (firecracker.JailConfig, []netip.Addr, error) {
	c, err := f.currentJail()
	if err != nil {
		return firecracker.JailConfig{}, nil, err
	}
	hosts, err := helperpolicy.HostInventory(*c)
	return *c, hosts, err
}

// CheckFirecrackerDefaultPlacement checks the cgroup compatibility of runs
// without runtimeCPU. Legacy resource accounting requires the node's cgroup.
func CheckFirecrackerDefaultPlacement(root string, readFile func(string) ([]byte, error)) error {
	// Mirror the helper's default: only a delegating non-root cgroup uses a leaf.
	placement := root
	if _, err := readFile(filepath.Join(root, "cgroup.type")); err == nil {
		enabled, err := readFile(filepath.Join(root, "cgroup.subtree_control"))
		if err != nil {
			return fmt.Errorf("inspect helper cgroup delegation: %w", err)
		}
		if len(bytes.TrimSpace(enabled)) != 0 {
			placement = filepath.Join(root, "vmm-default")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect helper cgroup type: %w", err)
	}
	self, err := readProcessCgroup("self", readFile)
	if err != nil {
		return fmt.Errorf("verify default Firecracker cgroup placement: %w", err)
	}
	if placement != self {
		return fmt.Errorf("default Firecracker cgroup %q does not match the node's cgroup %q; configure nodeResources.runtimeCPU with root %q", placement, self, root)
	}
	return nil
}

// NewFirecracker opens one or more operator-built pristine templates. The drive
// path in each snapshot is the constant jail path, so templates are independent
// of Home.
func NewFirecracker(c Config, resources *NodeResources) (*Firecracker, error) {
	if e := validateFCConfig(c); e != nil {
		return nil, e
	}
	if resources == nil {
		return nil, errors.New("worker requires the shared node resource authority")
	}
	jail, e := loadFCJailConfig(firecracker.JailConfigPath)
	if e != nil {
		return nil, e
	}
	if jail.Home != c.Home || jail.Firecracker != c.Firecracker || jail.Kernel != c.Kernel || jail.NodeUID != os.Getuid() {
		return nil, errors.New("worker paths or UID disagree with helper authority")
	}
	if p := resources.cfg.RuntimeCPU; p != nil {
		if p.Root != jail.CgroupRoot {
			return nil, errors.New("RuntimeCPU root disagrees with helper cgroup authority")
		}
	} else if err := CheckFirecrackerDefaultPlacement(jail.CgroupRoot, os.ReadFile); err != nil {
		return nil, err
	}
	resolver, e := JailedFCSocketResolver(jail.StateDir)
	if e != nil {
		return nil, e
	}
	balloon, e := NewFCBalloonClient(resolver)
	if e != nil {
		return nil, e
	}
	c = c.normalized()
	// Embedded controllers may scan slot reservations immediately upon return,
	// before the agent has opened its operation journal.
	if e := resources.loadNativeBindings(context.Background()); e != nil {
		return nil, e
	}
	loaded, e := loadFCStartupTemplates(c, resources, true)
	if e != nil {
		return nil, e
	}
	if p := resources.cfg.RuntimeCPU; p != nil && !p.ScaleByVCPU {
		maxVCPUs := 0
		for i := range loaded {
			maxVCPUs = max(maxVCPUs, loaded[i].manifest.VCPUs)
		}
		if maxVCPUs > 1 && p.PeriodUS > p.QuotaUS/uint64(maxVCPUs) {
			slog.Warn("Flat runtimeCPU quota throttles multi-vCPU templates; set scaleByVcpu: true for a per-vCPU quota or raise quotaUS",
				"maxVCPUs", maxVCPUs, "quotaUS", p.QuotaUS, "periodUS", p.PeriodUS)
		}
	}
	var limits firecracker.RootfsLimits
	if diskCfg, ok := resources.DiskQuota(); ok {
		limits = firecracker.RootfsLimits{MaxDiskBytes: diskCfg.MaxSandboxDiskBytes, MaxInodes: diskCfg.MaxSandboxInodes}
	}
	tr := firecracker.NewSlotPeerHTTPTransport()
	tr.DisableCompression = true
	tr.DisableKeepAlives = true
	w := &Worker{config: c, resources: resources, client: &http.Client{Transport: tr, Timeout: time.Duration(c.OperationTimeoutSeconds) * time.Second}}
	f := &Firecracker{w: w, balloon: balloon, jail: &jail, maxSlots: jail.Slots, mountGuestVolumes: true,
		driver: fcDriverAdapter{&firecracker.Driver{Root: c.Home, Helper: c.Helper, HelperSocket: c.HelperSocket, DiskLimits: limits}}}
	f.jailStateDir = jail.StateDir
	f.configureGuestTransport(tr)
	if c.BaseStoreDir != "" {
		f.BaseStore, e = templatebuild.OpenBaseStore(c.BaseStoreDir)
		if e != nil {
			return nil, e
		}
	}
	for _, entry := range loaded {
		if entry.loadFailed {
			continue
		}
		if _, err := f.sharedDrive(context.Background(), entry.manifest.BaseImageSHA256); err != nil {
			return nil, err
		}
	}
	if len(c.Templates) == 0 {
		f.template = loaded[0].cacheDir
		f.validatedTemplate = loaded[0].manifest
		f.validatedIdentity = loaded[0].identity
		w.templateManifest = loaded[0].appManifest
	} else {
		f.templates = make(map[string]fcValidatedTemplate, len(loaded))
		f.templateOrder = make([]string, 0, len(loaded))
		for _, entry := range loaded {
			if entry.loadFailed {
				f.failedStaticTemplates = append(f.failedStaticTemplates, entry.id)
				continue
			}
			f.templates[entry.id] = entry
			f.templateOrder = append(f.templateOrder, entry.id)
		}
	}
	if c.SharedFS != nil {
		if err := f.ReloadSharedFS(*c.SharedFS); err != nil {
			return nil, err
		}
	}
	return f, nil
}
