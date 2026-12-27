package cli

import (
	"fmt"
	"os"
	"slices"

	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/hostboot"
)

const (
	// Match the reserve enforced by worker.NodeResources.
	memoryReserveMiB    = 4096
	maxAutoMemoryPoolMB = 4096
	maxMemoryPoolMB     = 16 * 1024 * 1024
)

func readMemTotal(readFile func(string) ([]byte, error)) uint64 {
	// Day-zero sizing and doctor treat failed discovery as unknown.
	total, _ := hostboot.ReadMemTotal(readFile)
	return total
}

func defaultMemoryPoolMB(memTotalBytes uint64) int {
	if memTotalBytes == 0 {
		return maxAutoMemoryPoolMB
	}
	// Clamp before narrowing to int; even the largest possible total fits int64 in MiB.
	availMiB := int64(memTotalBytes >> 20)
	return int(min(maxAutoMemoryPoolMB, max(512, availMiB-memoryReserveMiB)))
}

func resolveMemoryPoolMB(poolMB, templateMB int, explicit bool) (int, error) {
	if !explicit {
		poolMB = defaultMemoryPoolMB(readMemTotal(os.ReadFile))
	}
	if poolMB < templateMB || poolMB > maxMemoryPoolMB {
		return 0, hintErr(fmt.Sprintf("--memory-pool-mb must be at least the template memory (%d MiB) and at most %d MiB", templateMB, maxMemoryPoolMB))
	}
	return poolMB, nil
}

func normalizeSandboxDomainFlag(raw string) (string, error) {
	domain, err := guestproxy.NormalizeSandboxDomain(raw)
	if err != nil {
		return "", hintErr("--sandbox-domain must be a DNS suffix, e.g. sandbox.example.com or localhost")
	}
	return domain, nil
}

func withSandboxSAN(dnsNames []string, sandboxDomain string) []string {
	if sandboxDomain == "" {
		return dnsNames
	}
	name := "*." + sandboxDomain
	if slices.Contains(dnsNames, name) {
		return dnsNames
	}
	return append(dnsNames, name)
}
