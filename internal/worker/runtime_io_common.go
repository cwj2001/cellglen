package worker

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

var (
	ErrUnsupportedBackingDevice    = errors.New("unsupported disk I/O backing device")
	ErrInvalidDiskIOLimits         = errors.New("invalid disk I/O limits")
	ErrRuntimeIOUnsupported        = errors.New("runtime disk I/O throttling unsupported")
	ErrDiskIOControllerUnavailable = fmt.Errorf("%w: cgroup v2 io controller unavailable", ErrRuntimeIOUnsupported)
	ErrDiskIOReadbackMismatch      = errors.New("io.max readback mismatch")
)

// DeviceID identifies a block device by its Linux major and minor numbers.
type DeviceID struct {
	Major uint32
	Minor uint32
}

func (d DeviceID) String() string { return fmt.Sprintf("%d:%d", d.Major, d.Minor) }

func (d DeviceID) IsZero() bool { return d == (DeviceID{}) }

func (d DeviceID) Validate() error {
	// A zero minor is common for whole disks. A zero major is anonymous.
	if d.Major == 0 {
		return fmt.Errorf("%w: device major must be positive", ErrInvalidDiskIOLimits)
	}
	return nil
}

// ParseDeviceID accepts only decimal major:minor, without signs or whitespace.
func ParseDeviceID(s string) (DeviceID, error) {
	major, minor, ok := strings.Cut(s, ":")
	if !ok {
		return DeviceID{}, fmt.Errorf("%w: expected major:minor", ErrInvalidDiskIOLimits)
	}
	// Explicit base 10 excludes signs, prefixes, separators and non-ASCII digits.
	maj, err := strconv.ParseUint(major, 10, 32)
	if err != nil {
		return DeviceID{}, fmt.Errorf("%w: invalid device major", ErrInvalidDiskIOLimits)
	}
	min, err := strconv.ParseUint(minor, 10, 32)
	if err != nil {
		return DeviceID{}, fmt.Errorf("%w: invalid device minor", ErrInvalidDiskIOLimits)
	}
	dev := DeviceID{Major: uint32(maj), Minor: uint32(min)}
	if err := dev.Validate(); err != nil {
		return DeviceID{}, err
	}
	return dev, nil
}

// DiskIOLimits specifies per-device ceilings in bytes or operations per second.
// A zero field means max. Use ClearDiskIOLimits to remove all four ceilings.
type DiskIOLimits struct {
	ReadBPS   uint64 `json:"readBPS,omitempty"`
	WriteBPS  uint64 `json:"writeBPS,omitempty"`
	ReadIOPS  uint64 `json:"readIOPS,omitempty"`
	WriteIOPS uint64 `json:"writeIOPS,omitempty"`
}

func (l DiskIOLimits) IsZero() bool { return l == (DiskIOLimits{}) }

func (l DiskIOLimits) Validate() error {
	if l.IsZero() {
		return fmt.Errorf("%w: at least one finite ceiling required", ErrInvalidDiskIOLimits)
	}
	return l.validateBounds()
}

// Unlike an explicit throttle request, kernel readback may be all max.
func (l DiskIOLimits) validateBounds() error {
	if l.ReadBPS > math.MaxInt64 || l.WriteBPS > math.MaxInt64 {
		return fmt.Errorf("%w: bytes per second exceed int64", ErrInvalidDiskIOLimits)
	}
	if l.ReadIOPS > math.MaxUint32 || l.WriteIOPS > math.MaxUint32 {
		return fmt.Errorf("%w: operations per second exceed uint32", ErrInvalidDiskIOLimits)
	}
	return nil
}

// FormatIOMax returns one complete io.max update, including unlimited fields.
func FormatIOMax(dev DeviceID, limits DiskIOLimits) (string, error) {
	if err := limits.Validate(); err != nil {
		return "", err
	}
	return formatIOMaxLine(dev, limits)
}

// FormatIOMaxClear resets only the specified device.
func FormatIOMaxClear(dev DeviceID) (string, error) {
	return formatIOMaxLine(dev, DiskIOLimits{})
}

func formatIOMaxLine(dev DeviceID, limits DiskIOLimits) (string, error) {
	if err := dev.Validate(); err != nil {
		return "", err
	}
	value := func(n uint64) string {
		if n == 0 {
			return "max"
		}
		return strconv.FormatUint(n, 10)
	}
	return dev.String() + " rbps=" + value(limits.ReadBPS) + " wbps=" + value(limits.WriteBPS) +
		" riops=" + value(limits.ReadIOPS) + " wiops=" + value(limits.WriteIOPS) + "\n", nil
}

// ParseIOMax rejects incomplete or ambiguous observations, including malformed
// entries for other devices. The kernel may omit fully cleared devices.
func ParseIOMax(content string) (map[DeviceID]DiskIOLimits, error) {
	entries := make(map[DeviceID]DiskIOLimits)
	for line := range strings.SplitSeq(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 5 {
			return nil, fmt.Errorf("%w: expected device and four io.max fields", ErrInvalidDiskIOLimits)
		}
		dev, err := ParseDeviceID(fields[0])
		if err != nil {
			return nil, err
		}
		if _, exists := entries[dev]; exists {
			return nil, fmt.Errorf("%w: duplicate io.max device %s", ErrInvalidDiskIOLimits, dev)
		}
		var limits DiskIOLimits
		remaining := map[string]*uint64{
			"rbps": &limits.ReadBPS, "wbps": &limits.WriteBPS,
			"riops": &limits.ReadIOPS, "wiops": &limits.WriteIOPS,
		}
		for _, field := range fields[1:] {
			key, value, ok := strings.Cut(field, "=")
			target := remaining[key]
			if !ok || target == nil {
				return nil, fmt.Errorf("%w: malformed, unknown or duplicate io.max field", ErrInvalidDiskIOLimits)
			}
			delete(remaining, key)
			if value == "max" {
				continue
			}
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil || n == 0 {
				return nil, fmt.Errorf("%w: expected positive %s or max", ErrInvalidDiskIOLimits, key)
			}
			*target = n
		}
		if err := limits.validateBounds(); err != nil {
			return nil, err
		}
		entries[dev] = limits
	}
	return entries, nil
}
