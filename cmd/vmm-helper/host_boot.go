package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/hostboot"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// Production probes authenticate root; tests can run an unprivileged listener.
var socketCheckExpectedUID uint32

func socketCheck(args []string) error {
	// The K8s probe runs directly; a delegated helper invocation must not
	// open arbitrary sockets with root credentials on the node's behalf.
	if os.Geteuid() == 0 && os.Getenv("SUDO_UID") != "" {
		return errors.New("socket-check does not accept delegated sudo")
	}
	f := flag.NewFlagSet("socket-check", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("socket", "", "")
	ping := f.Bool("ping", false, "")
	timeout := f.Duration("timeout", time.Second, "")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *path == "" || f.NArg() != 0 {
		return errors.New("socket-check requires --socket PATH [--ping] [--timeout DURATION]")
	}
	if *timeout < 100*time.Millisecond || *timeout > 30*time.Second {
		return errors.New("socket-check --timeout must be between 100ms and 30s")
	}
	var st unix.Stat_t
	if err := unix.Lstat(*path, &st); err != nil {
		return fmt.Errorf("stat helper socket: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("helper socket path is not a Unix socket")
	}
	deadline := time.Now().Add(*timeout)
	conn, err := (&net.Dialer{Deadline: deadline}).Dial("unix", *path)
	if err != nil {
		return fmt.Errorf("connect to helper socket: %w", err)
	}
	if !*ping {
		return conn.Close()
	}
	defer conn.Close()
	uconn := conn.(*net.UnixConn)
	if err := uconn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set helper ping deadline: %w", err)
	}
	cred, err := firecracker.PeerCredentials(uconn)
	if err != nil {
		return fmt.Errorf("check helper peer: %w", err)
	}
	if cred.Uid != socketCheckExpectedUID {
		return fmt.Errorf("helper peer UID %d does not match expected UID %d", cred.Uid, socketCheckExpectedUID)
	}
	req := firecracker.HelperRPCRequest{Verb: firecracker.HelperPingVerb}
	if err := firecracker.WriteHelperRPCRequest(uconn, req, nil); err != nil {
		return fmt.Errorf("send helper ping: %w", err)
	}
	resp, output, fd, err := firecracker.ReadHelperRPCResponse(uconn)
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		return fmt.Errorf("read helper ping: %w", err)
	}
	if !resp.OK || fd != nil || string(output) != "pong\n" {
		return errors.New("invalid helper ping response")
	}
	return nil
}

func bootPrepare(args []string) error {
	// sudo grants the node only the helper binary; never let such an
	// invocation choose a privileged host preparation policy or mutate it.
	if err := requireBootAdministrator(os.Getuid(), os.Geteuid(), os.Getenv("SUDO_UID")); err != nil {
		return err
	}
	f := flag.NewFlagSet("boot-prepare", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	policyPath := f.String("policy", "", "")
	bootPath := f.String("boot-config", "", "")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *policyPath == "" || f.NArg() != 0 {
		return errors.New("boot-prepare requires --policy PATH [--boot-config PATH]")
	}
	if err := hostboot.CheckPolicyParent(*policyPath); err != nil {
		return err
	}
	// Pin publication while reading the policy and restoring its paths.
	lock, err := helperpolicy.Lock(*policyPath, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	policy, err := hostboot.ReadPolicy(*policyPath)
	if err != nil {
		return fmt.Errorf("read helper policy: %w", err)
	}
	cfg, err := loadBootConfig(*policyPath, *bootPath, policy.Slots, hostboot.ReadConfig, os.ReadFile)
	if err != nil {
		return err
	}
	if err := hostboot.CheckKVM(false); err != nil {
		return err
	}
	if _, err := hostboot.PrepareState(policy.StateDir); err != nil {
		return fmt.Errorf("prepare VMM state: %w", err)
	}
	gid := policy.NodeUID
	if u, err := user.LookupId(strconv.Itoa(policy.NodeUID)); err == nil {
		if g, err := strconv.Atoi(u.Gid); err == nil && g > 0 {
			gid = g
		}
	}
	if _, err := hostboot.PrepareCgroup(policy.CgroupRoot, policy.NodeUID, gid, cfg); err != nil {
		return fmt.Errorf("prepare workload cgroup: %w", err)
	}
	return nil
}

func loadBootConfig(policyPath, override string, slots int, readConfig func(string) (hostboot.Config, error), readFile func(string) ([]byte, error)) (hostboot.Config, error) {
	path := override
	if path == "" {
		path = filepath.Join(filepath.Dir(policyPath), filepath.Base(hostboot.ConfigPath))
	}
	cfg, err := readConfig(path)
	if override == "" && errors.Is(err, os.ErrNotExist) {
		total, swap, err := hostboot.ReadMemInfo(readFile)
		if err != nil {
			return hostboot.Config{}, fmt.Errorf("size fallback host boot configuration: %w", err)
		}
		maxBytes, highBytes := hostboot.ComputeNodeParentMemoryLimits(total, swap, 0, uint64(os.Getpagesize()))
		cfg = hostboot.Config{
			Version: 1, ParentQuotaUS: uint64(slots) * 100000, PeriodUS: 100000,
			ParentMemoryMaxBytes: maxBytes, ParentMemoryHighBytes: highBytes,
		}
	} else if err != nil {
		return hostboot.Config{}, fmt.Errorf("read host boot config: %w", err)
	}
	return cfg, cfg.Validate()
}

func requireBootAdministrator(uid, euid int, sudoUID string) error {
	if uid != 0 || euid != 0 || (sudoUID != "" && sudoUID != "0") {
		return errors.New("boot-prepare requires direct root execution (not delegated sudo)")
	}
	return nil
}
