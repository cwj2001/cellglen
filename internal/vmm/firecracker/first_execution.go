package firecracker

import (
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

const MaxVolumeSlots = 8

func VolumeDriveID(slot int) string { return "vol" + strconv.Itoa(slot) }

func JailVolumePlaceholder(slot int) string { return "/volumes/" + VolumeDriveID(slot) }
func JailVolumeImage(slot int) string       { return "/attachments/" + VolumeDriveID(slot) }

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

// SpawnConfiguration is recorded by root before monitor creation. First execution
// selects only cold/load; no caller path or mutable snapshot is accepted there.
type SpawnConfiguration struct {
	VCPUs       int            `json:"vcpus,omitempty"`
	MemoryMiB   int            `json:"memoryMiB,omitempty"`
	BootArgs    string         `json:"bootArgs,omitempty"`
	Balloon     *BalloonConfig `json:"balloon,omitempty"`
	VolumeSlots int            `json:"volumeSlots,omitempty"`
	VolumePaths []string       `json:"volumePaths,omitempty"`
}

func DecodeSpawnConfiguration(data []byte) (SpawnConfiguration, error) {
	if len(data) > 64<<10 {
		return SpawnConfiguration{}, errors.New("spawn configuration too large")
	}
	fields, err := objectFields(data, "vcpus", "memoryMiB", "bootArgs", "balloon", "volumeSlots", "volumePaths")
	if err != nil {
		return SpawnConfiguration{}, err
	}
	if raw, ok := fields["balloon"]; ok {
		if _, err := objectFields(raw, "amount_mib", "deflate_on_oom", "stats_polling_interval_s", "free_page_reporting"); err != nil {
			return SpawnConfiguration{}, err
		}
	}
	var configuration SpawnConfiguration
	if json.Unmarshal(data, &configuration) != nil || !utf8.ValidString(configuration.BootArgs) || len(configuration.BootArgs) > 4096 || strings.ContainsRune(configuration.BootArgs, 0) {
		return SpawnConfiguration{}, errors.New("invalid spawn configuration")
	}
	return configuration, nil
}

func (c SpawnConfiguration) Validate(load bool, maximumMemoryMiB int64) error {
	if c.VolumeSlots < 0 || c.VolumeSlots > MaxVolumeSlots || len(c.VolumePaths) > c.VolumeSlots {
		return errors.New("volume images exceed the Firecracker template's slots")
	}
	for i, path := range c.VolumePaths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0) {
			return errors.New("volume image path must be canonical and absolute")
		}
		for _, previous := range c.VolumePaths[:i] {
			if path == previous {
				return errors.New("duplicate volume image path")
			}
		}
	}
	if load {
		if c.VCPUs != 0 || c.MemoryMiB != 0 || c.BootArgs != "" || c.Balloon != nil {
			return errors.New("snapshot spawn cannot override captured machine configuration")
		}
		return nil
	}
	if len(c.VolumePaths) != 0 || c.VCPUs < 1 || c.VCPUs > 512 || c.MemoryMiB < 1 || int64(c.MemoryMiB) > maximumMemoryMiB || len(c.BootArgs) > 4096 || strings.ContainsRune(c.BootArgs, 0) {
		return errors.New("invalid cold machine configuration")
	}
	if c.Balloon != nil {
		return c.Balloon.Validate(c.MemoryMiB)
	}
	return nil
}
