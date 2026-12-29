package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/hostboot"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

func matchesHelperAuthority(w *worker.Config, resources *worker.NodeResourceConfig, jail firecracker.JailConfig) bool {
	return w.Home == jail.Home && w.Firecracker == jail.Firecracker && w.Kernel == jail.Kernel &&
		(resources.RuntimeCPU == nil || resources.RuntimeCPU.Root == jail.CgroupRoot)
}

func (env *hostEnv) bootConfigPath() string {
	return filepath.Join(filepath.Dir(env.jailConfigPath), filepath.Base(hostboot.ConfigPath))
}

func executeHostBootVerify(configPath string, env hostEnv) error {
	uid := env.geteuid()
	if uid <= 0 {
		return errors.New("boot-verify must run as the unprivileged node service user")
	}
	jail, err := env.readBootPolicy(env.jailConfigPath)
	if err != nil {
		return fmt.Errorf("read installed helper policy: %w", err)
	}
	if uid != jail.NodeUID {
		return errors.New("boot-verify must run as the node UID in the installed helper policy")
	}
	// Both local and node-agent units use this role-independent preflight.
	data, err := readServiceConfig(configPath, env, uid, maxHostServiceConfigBytes)
	if err != nil {
		return errors.New("unable to safely read service configuration")
	}
	var config struct {
		Worker        worker.Config             `json:"worker"`
		NodeResources worker.NodeResourceConfig `json:"nodeResources"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return errors.New("invalid service configuration")
	}
	if !matchesHelperAuthority(&config.Worker, &config.NodeResources, jail) {
		return errors.New("service configuration does not match installed helper policy")
	}
	if config.NodeResources.RuntimeCPU == nil {
		if err := worker.CheckFirecrackerDefaultPlacement(jail.CgroupRoot, env.readFile); err != nil {
			return err
		}
	}
	return env.verifyBoot(jail, uid, env.bootConfigPath())
}
