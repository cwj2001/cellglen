package firecracker

import (
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/egress"
)

const MaxVolumeSlots = 8
const MaxReadOnlyDrives = 2

func VolumeDriveID(slot int) string { return "vol" + strconv.Itoa(slot) }

func JailVolumePlaceholder(slot int) string { return "/volumes/" + VolumeDriveID(slot) }
func JailVolumeImage(slot int) string       { return "/attachments/" + VolumeDriveID(slot) }

func ReadOnlyDriveID(slot int) string   { return "ro" + strconv.Itoa(slot) }
func JailReadOnlyDrive(slot int) string { return "/shared/" + ReadOnlyDriveID(slot) }

type BalloonConfig struct {
	AmountMiB             int64 `json:"amount_mib"`
	DeflateOnOOM          bool  `json:"deflate_on_oom"`
	StatsPollingIntervalS int   `json:"stats_polling_interval_s"`
	FreePageReporting     bool  `json:"free_page_reporting,omitempty"`
}

func (c BalloonConfig) Validate(memoryMiB int) error {
	if c.AmountMiB < 0 || c.AmountMiB > int64(memoryMiB) || c.AmountMiB > math.MaxUint32 || c.StatsPollingIntervalS < 0 || c.StatsPollingIntervalS > math.MaxUint16 {
		return errors.New("invalid Firecracker balloon size or statistics interval")
	}
	return nil
}

// ClaimConfiguration supplies workload pacing and the receipt the paused
// networked birth must have before resume, never device geometry or paths.
type ClaimConfiguration struct {
	DriveRateLimit   *DriveRateLimit         `json:"driveRateLimit,omitempty"`
	NetworkRateLimit *NetworkRateLimitConfig `json:"networkRateLimit,omitempty"`
	ExpectedReceipt  *NetworkReceipt         `json:"expectedReceipt,omitempty"`
}

func (c ClaimConfiguration) validate() error {
	if c.DriveRateLimit != nil {
		if err := c.DriveRateLimit.ValidateResolved(); err != nil {
			return err
		}
	}
	if c.NetworkRateLimit != nil {
		if err := c.NetworkRateLimit.ValidateResolved(); err != nil {
			return err
		}
	}
	if c.ExpectedReceipt != nil {
		return c.ExpectedReceipt.Validate()
	}
	return nil
}

func DecodeClaimConfiguration(data []byte) (ClaimConfiguration, error) {
	var c ClaimConfiguration
	if len(data) == 0 {
		return c, nil
	}
	if len(data) > 4<<10 {
		return c, errors.New("claim configuration too large")
	}
	fields, err := objectFields(data, "driveRateLimit", "networkRateLimit", "expectedReceipt")
	if err != nil {
		return c, err
	}
	if raw, ok := fields["driveRateLimit"]; ok {
		if err := json.Unmarshal(raw, &c.DriveRateLimit); err != nil {
			return c, err
		}
	}
	if raw, ok := fields["networkRateLimit"]; ok {
		if err := json.Unmarshal(raw, &c.NetworkRateLimit); err != nil {
			return c, err
		}
	}
	if raw, ok := fields["expectedReceipt"]; ok {
		if err := validateReceiptFields(raw); err != nil {
			return c, err
		}
		if err := json.Unmarshal(raw, &c.ExpectedReceipt); err != nil {
			return c, err
		}
	}
	return c, c.validate()
}

// SpawnConfiguration is recorded by root before monitor creation. First
// execution accepts no new paths or mutable snapshot selection.
type SpawnConfiguration struct {
	VCPUs            int                     `json:"vcpus,omitempty"`
	MemoryMiB        int                     `json:"memoryMiB,omitempty"`
	BootArgs         string                  `json:"bootArgs,omitempty"`
	Balloon          *BalloonConfig          `json:"balloon,omitempty"`
	VolumeSlots      int                     `json:"volumeSlots,omitempty"`
	VolumePaths      []string                `json:"volumePaths,omitempty"`
	ReadOnlyDrives   []string                `json:"readOnlyDrives,omitempty"`
	Vsock            *VsockConfig            `json:"vsock,omitempty"`
	SharedFSSock     string                  `json:"sharedFSSock,omitempty"` // Worker-side socket; never passed to the monitor API.
	DriveRateLimit   *TokenBucketLimit       `json:"driveRateLimit,omitempty"`
	NetworkRateLimit *NetworkRateLimitConfig `json:"networkRateLimit,omitempty"`
	// Networked rewind only: omission clears the slot's request, not its installed limit.
	RequestedConnLimit *egress.ConnLimit `json:"requestedConnLimit,omitempty"`
}

func DecodeSpawnConfiguration(data []byte) (SpawnConfiguration, error) {
	if len(data) > 64<<10 {
		return SpawnConfiguration{}, errors.New("spawn configuration too large")
	}
	fields, err := objectFields(data, "vcpus", "memoryMiB", "bootArgs", "balloon", "volumeSlots", "volumePaths", "readOnlyDrives", "vsock", "sharedFSSock", "driveRateLimit", "networkRateLimit", "requestedConnLimit")
	if err != nil {
		return SpawnConfiguration{}, err
	}
	if raw, ok := fields["balloon"]; ok {
		if _, err := objectFields(raw, "amount_mib", "deflate_on_oom", "stats_polling_interval_s", "free_page_reporting"); err != nil {
			return SpawnConfiguration{}, err
		}
	}
	if raw, ok := fields["vsock"]; ok {
		if _, err := objectFields(raw, "guest_cid", "uds_path", "vsock_id"); err != nil {
			return SpawnConfiguration{}, err
		}
	}
	var configuration SpawnConfiguration
	if json.Unmarshal(data, &configuration) != nil || !utf8.ValidString(configuration.BootArgs) || len(configuration.BootArgs) > 4096 || strings.ContainsRune(configuration.BootArgs, 0) {
		return SpawnConfiguration{}, errors.New("invalid spawn configuration")
	}
	return configuration, configuration.validateLimits()
}

func (c SpawnConfiguration) validateLimits() error {
	if c.RequestedConnLimit != nil {
		if err := c.RequestedConnLimit.Validate(); err != nil {
			return err
		}
	}
	if c.DriveRateLimit != nil {
		if err := c.DriveRateLimit.ValidateResolved(); err != nil {
			return err
		}
	}
	if c.NetworkRateLimit != nil {
		return c.NetworkRateLimit.ValidateResolved()
	}
	return nil
}

func (c SpawnConfiguration) Validate(load bool, maximumMemoryMiB int64) error {
	if err := c.validateLimits(); err != nil {
		return err
	}
	if c.VolumeSlots < 0 || c.VolumeSlots > MaxVolumeSlots || len(c.VolumePaths) > c.VolumeSlots {
		return errors.New("volume images exceed the Firecracker template's slots")
	}
	if len(c.ReadOnlyDrives) > MaxReadOnlyDrives {
		return errors.New("too many read-only drives")
	}
	for _, paths := range [][]string{c.VolumePaths, c.ReadOnlyDrives} {
		for i, path := range paths {
			if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0) {
				return errors.New("volume image path must be canonical and absolute")
			}
			if slices.Contains(paths[:i], path) {
				return errors.New("duplicate volume image path")
			}
		}
	}
	for _, path := range c.ReadOnlyDrives {
		if slices.Contains(c.VolumePaths, path) {
			return errors.New("read-only drive overlaps writable volume")
		}
	}
	if load {
		if c.VCPUs != 0 || c.MemoryMiB != 0 || c.BootArgs != "" || c.Balloon != nil {
			return errors.New("snapshot spawn cannot override captured machine configuration")
		}
	} else if c.VCPUs < 1 || c.VCPUs > 512 || c.MemoryMiB < 1 || int64(c.MemoryMiB) > maximumMemoryMiB || len(c.BootArgs) > 4096 || strings.ContainsRune(c.BootArgs, 0) {
		return errors.New("invalid cold machine configuration")
	}
	if c.Vsock != nil {
		if err := c.Vsock.Validate(); err != nil {
			return err
		}
		if len(c.Vsock.UDSPath) >= 108 || filepath.Dir(c.Vsock.UDSPath) != JailVsockDir {
			return errors.New("invalid jailed vsock socket path")
		}
	}
	if c.SharedFSSock != "" && (!canonicalSharedPath(c.SharedFSSock) || c.Vsock == nil || c.Vsock.UDSPath != JailVsockSock) {
		return errors.New("sharedfs requires a canonical listener path and the standard jailed vsock socket")
	}
	if c.Balloon != nil {
		return c.Balloon.Validate(c.MemoryMiB)
	}
	return nil
}

// ValidateVsockPlacement binds the listener to this VM. Each jail owns its
// userspace vsock socket, so a captured guest CID is independent of the slot.
func (c SpawnConfiguration) ValidateVsockPlacement(home, id string, _ int, airGapped bool) error {
	if c.SharedFSSock != "" {
		expected, err := HostSharedFSUDSPath(home, id)
		if err != nil || c.SharedFSSock != expected {
			return errors.New("sharedfs socket must be the VM's canonical sharedfs.sock")
		}
	}
	if airGapped || c.SharedFSSock != "" {
		if c.Vsock == nil || c.Vsock.GuestCID != VsockMinGuestCID || c.Vsock.UDSPath != JailVsockSock {
			return errors.New("air-gapped and sharedfs VMs require guest CID 3 and the standard jailed vsock socket")
		}
	}
	return nil
}
