package cli

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cwj2001/cellglen/internal/worker"
)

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
	data, err := readSafeConfigBytes(configPath, env, 2<<20)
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
	if config.Worker.Home != jail.Home || (config.NodeResources.RuntimeCPU != nil && config.NodeResources.RuntimeCPU.Root != jail.CgroupRoot) {
		return errors.New("service configuration does not match installed helper policy")
	}
	return env.verifyBoot(jail, uid)
}
