package nodeagent

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"regexp"
	"runtime"

	"github.com/cwj2001/cellglen/internal/core"
	"golang.org/x/sys/unix"
)

var (
	cpuModelLabel      = regexp.MustCompile(`^[A-Za-z0-9(][A-Za-z0-9 ._(),@+-]{0,127}$`)
	kernelReleaseLabel = regexp.MustCompile(`^[0-9]+\.[0-9]+[A-Za-z0-9._+-]*$`)
	hardwareIPv4       = regexp.MustCompile(`\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b`)
)

// CaptureHardwareFingerprint collects best-effort Linux facts without opening
// devices, starting processes, or retaining raw system data. Device availability
// describes presence and permissions, not whether a VM can actually launch.
func CaptureHardwareFingerprint(stateDir string) core.NodeHardwareFingerprint {
	hardware := core.NodeHardwareFingerprint{
		Architecture:        runtime.GOARCH,
		VCPUs:               runtime.NumCPU(),
		KVMAvailable:        hardwareDeviceAvailable("/dev/kvm"),
		VhostVSockAvailable: hardwareDeviceAvailable("/dev/vhost-vsock"),
	}
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		hardware.CPUModel = hardwareCPUModel(f)
		f.Close()
	}
	var mem unix.Sysinfo_t
	if unix.Sysinfo(&mem) == nil {
		hardware.TotalRAMBytes = uint64(mem.Totalram) * uint64(mem.Unit)
	}
	var uts unix.Utsname
	if unix.Uname(&uts) == nil {
		hardware.KernelRelease = hardwareKernelRelease(unix.ByteSliceToString(uts.Release[:]))
	}
	var fs unix.Statfs_t
	if unix.Statfs(stateDir, &fs) == nil {
		hardware.StateFilesystem = hardwareFilesystemName(uint32(fs.Type))
	}
	return hardware
}

func hardwareCPUModel(r io.Reader) string {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		key, value, found := bytes.Cut(scanner.Bytes(), []byte(":"))
		if !found {
			continue
		}
		switch string(bytes.TrimSpace(key)) {
		case "model name", "Processor", "cpu", "uarch":
			value = bytes.Trim(value, " \t")
			if cpuModelLabel.Match(value) && !hardwareIPv4.Match(value) {
				return string(value)
			}
		}
	}
	return ""
}

func hardwareKernelRelease(value string) string {
	if len(value) <= 64 && kernelReleaseLabel.MatchString(value) && !hardwareIPv4.MatchString(value) {
		return value
	}
	return ""
}

func hardwareDeviceAvailable(path string) bool {
	var st unix.Stat_t
	return unix.Stat(path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFCHR && unix.Access(path, unix.R_OK|unix.W_OK) == nil
}

func hardwareFilesystemName(magic uint32) string {
	switch magic {
	case unix.XFS_SUPER_MAGIC:
		return "xfs"
	case unix.EXT4_SUPER_MAGIC:
		return "ext4"
	case unix.TMPFS_MAGIC:
		return "tmpfs"
	case unix.OVERLAYFS_SUPER_MAGIC:
		return "overlay"
	case unix.BTRFS_SUPER_MAGIC:
		return "btrfs"
	case unix.F2FS_SUPER_MAGIC:
		return "f2fs"
	case unix.NFS_SUPER_MAGIC:
		return "nfs"
	default:
		return ""
	}
}
