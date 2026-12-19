package main

import (
	"errors"

	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func (h *authority) currentBootPolicy(fn func(firecracker.JailConfig) error) error {
	if h.policyHeld {
		return fn(h.config)
	}
	lock, err := helperpolicy.Lock(jailConfigPath, false)
	if err != nil {
		return err
	}
	defer lock.Close()
	configuration, err := firecracker.LoadJailConfig(jailConfigPath)
	if err != nil {
		return err
	}
	original := h.config
	if configuration.UIDBase != original.UIDBase || configuration.Slots != original.Slots || configuration.NodeUID != original.NodeUID || configuration.Home != original.Home || configuration.StateDir != original.StateDir || configuration.Firecracker != original.Firecracker || configuration.Kernel != original.Kernel || configuration.CgroupRoot != original.CgroupRoot || configuration.MaxCaptureMiB != original.MaxCaptureMiB {
		return errors.New("helper custody configuration changed during spawn")
	}
	return fn(configuration)
}

func currentBootPolicy(fn func(firecracker.JailConfig) error) error {
	return current.currentBootPolicy(fn)
}
