package firecracker

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// SpawnConfiguration is recorded by root before monitor creation. First execution
// selects only cold/load; no caller path or mutable snapshot is accepted there.
type SpawnConfiguration struct {
	VCPUs     int    `json:"vcpus,omitempty"`
	MemoryMiB int    `json:"memoryMiB,omitempty"`
	BootArgs  string `json:"bootArgs,omitempty"`
}

func DecodeSpawnConfiguration(data []byte) (SpawnConfiguration, error) {
	if len(data) > 8192 {
		return SpawnConfiguration{}, errors.New("spawn configuration too large")
	}
	if _, err := objectFields(data, "vcpus", "memoryMiB", "bootArgs"); err != nil {
		return SpawnConfiguration{}, err
	}
	var configuration SpawnConfiguration
	if json.Unmarshal(data, &configuration) != nil || !utf8.ValidString(configuration.BootArgs) || len(configuration.BootArgs) > 4096 || strings.ContainsRune(configuration.BootArgs, 0) {
		return SpawnConfiguration{}, errors.New("invalid spawn configuration")
	}
	return configuration, nil
}

func (c SpawnConfiguration) Validate(load bool, maximumMemoryMiB int64) error {
	if load {
		if c != (SpawnConfiguration{}) {
			return errors.New("snapshot spawn cannot override captured machine configuration")
		}
		return nil
	}
	if c.VCPUs < 1 || c.VCPUs > 512 || c.MemoryMiB < 1 || int64(c.MemoryMiB) > maximumMemoryMiB || len(c.BootArgs) > 4096 || strings.ContainsRune(c.BootArgs, 0) {
		return errors.New("invalid cold machine configuration")
	}
	return nil
}
