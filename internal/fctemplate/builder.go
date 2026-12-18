package fctemplate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

var baseImagePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/@:+-]{0,255}$`)

// BuildOptions configures an in-process Firecracker template build.
type BuildOptions struct {
	Out       string
	Helper    string
	Envd      string
	Source    string
	Rootfs    string // optional prebuilt ext4 rootfs file; when set, skips container/mkfs build
	BaseImage string
	WithS3FS  bool
	Slot      int
	Port      int // legacy localhost port; accepted for compatibility but not used
	Memory    int
	VCPUs     int
	DiskMiB   int
	Group     string
	Stdout    io.Writer
	Stderr    io.Writer
}

// ValidBaseImageRef reports whether ref is empty or a safe Docker/OCI container reference.
func ValidBaseImageRef(ref string) bool {
	if ref == "" {
		return true
	}
	return baseImagePattern.MatchString(ref) && !strings.Contains(ref, "..")
}

// ValidateBuildOptions validates template build geometry, port, and container image ref.
func ValidateBuildOptions(o BuildOptions) error {
	if o.DiskMiB < 1 || int64(o.DiskMiB) > (1<<63-1)/MiB || o.VCPUs < 1 || o.VCPUs > 32 || o.Memory < 128 || o.Memory > 1048576 {
		return errors.New("invalid template CPU, memory or raw disk geometry")
	}
	if o.Port != 0 && (o.Port < 1024 || o.Port > 65535) {
		return errors.New("invalid temporary localhost envd port")
	}
	if !ValidBaseImageRef(o.BaseImage) {
		return errors.New("invalid base-image container reference")
	}
	if o.Rootfs != "" && (!filepath.IsAbs(o.Rootfs) || filepath.Clean(o.Rootfs) != o.Rootfs) {
		return errors.New("rootfs must be a canonical absolute path")
	}
	return nil
}

func detectContainerRuntime(lookPath func(string) (string, error)) (string, error) {
	for _, rt := range []string{"docker", "podman"} {
		if _, err := lookPath(rt); err == nil {
			return rt, nil
		}
	}
	return "", errors.New("neither docker nor podman found in PATH")
}

// ContainerBuildArgs returns the `<runtime> build` arguments for the template recipe.
func ContainerBuildArgs(tag, work, baseImage string, withS3FS bool) []string {
	args := []string{"build"}
	if baseImage != "" {
		args = append(args, "--build-arg", "BASE_IMAGE="+baseImage)
	}
	if withS3FS {
		args = append(args, "--build-arg", "INCLUDE_S3FS=1")
	}
	return append(args, "-t", tag, work)
}

func maybeSudoCmd(ctx context.Context, useSudo bool, name string, args ...string) *exec.Cmd {
	if useSudo {
		return exec.CommandContext(ctx, "sudo", append([]string{"-n", name}, args...)...)
	}
	return exec.CommandContext(ctx, name, args...)
}

func runMaybeSudo(ctx context.Context, stdout, stderr io.Writer, useSudo bool, name string, args ...string) error {
	c := maybeSudoCmd(ctx, useSudo, name, args...)
	c.Stdout = stdout
	c.Stderr = stderr
	return c.Run()
}

func runCommand(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	c.Stdout = stdout
	c.Stderr = stderr
	return c.Run()
}

func hashFile(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string) error {
	a, e := os.Open(src)
	if e != nil {
		return e
	}
	defer a.Close()
	b, e := os.Create(dst)
	if e != nil {
		return e
	}
	_, e = io.Copy(b, a)
	return errors.Join(e, b.Close())
}

// BuildRootfs builds the guest container image (using docker or podman), exports
// its root filesystem, and writes a populated ext4 image to diskPath. When the
// caller is already real+effective root, container/tar/mkfs commands run
// directly without invoking sudo; otherwise sudo -n is used.
func BuildRootfs(ctx context.Context, o BuildOptions, diskPath string) error {
	if err := ValidateBuildOptions(o); err != nil {
		return err
	}
	if !filepath.IsAbs(diskPath) || filepath.Clean(diskPath) != diskPath {
		return errors.New("diskPath must be a canonical absolute path")
	}
	if !filepath.IsAbs(o.Envd) {
		return errors.New("envd must be an absolute path")
	}
	stdout := o.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := o.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	if ctx == nil {
		ctx = context.Background()
	}
	useSudo := os.Getuid() != 0 || os.Geteuid() != 0

	runtime, e := detectContainerRuntime(exec.LookPath)
	if e != nil {
		return e
	}
	work, e := os.MkdirTemp("", "cellglen-rootfs-work-")
	if e != nil {
		return e
	}
	defer func() { _ = runMaybeSudo(context.Background(), stdout, stderr, useSudo, "rm", "-rf", "--", work) }()

	for src, dst := range map[string]string{
		filepath.Join(o.Source, "Dockerfile"): "Dockerfile",
		filepath.Join(o.Source, "init.sh"):    "init.sh",
		o.Envd:                                "envd",
	} {
		if e = copyFile(src, filepath.Join(work, dst)); e != nil {
			return e
		}
	}
	tag := fmt.Sprintf("cellglen-fc-template:%d", os.Getpid())
	if e = runMaybeSudo(ctx, stdout, stderr, useSudo, runtime, ContainerBuildArgs(tag, work, o.BaseImage, o.WithS3FS)...); e != nil {
		return e
	}
	defer func() { _ = runMaybeSudo(context.Background(), stdout, stderr, useSudo, runtime, "image", "rm", tag) }()

	c := maybeSudoCmd(ctx, useSudo, runtime, "create", tag)
	b, e := c.Output()
	if e != nil {
		return e
	}
	container := strings.TrimSpace(string(b))
	defer func() { _ = runMaybeSudo(context.Background(), stdout, stderr, useSudo, runtime, "rm", container) }()

	tree := filepath.Join(work, "tree")
	if e = os.Mkdir(tree, 0755); e != nil {
		return e
	}
	export := maybeSudoCmd(ctx, useSudo, runtime, "export", container)
	extract := maybeSudoCmd(ctx, useSudo, "tar", "-xf", "-", "-C", tree)
	pipe, e := export.StdoutPipe()
	if e != nil {
		return e
	}
	extract.Stdin = pipe
	export.Stderr = stderr
	extract.Stderr = stderr
	if e = extract.Start(); e != nil {
		return e
	}
	if e = export.Run(); e != nil {
		return e
	}
	if e = extract.Wait(); e != nil {
		return e
	}
	f, e := os.OpenFile(diskPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	e = errors.Join(f.Truncate(int64(o.DiskMiB)*MiB), f.Close())
	if e != nil {
		_ = os.Remove(diskPath)
		return e
	}
	if e = runMaybeSudo(ctx, stdout, stderr, useSudo, "mkfs.ext4", "-q", "-F", "-d", tree, diskPath); e != nil {
		_ = os.Remove(diskPath)
		return e
	}
	return nil
}

// Build builds (unless o.Rootfs is supplied) an Alpine/Debian+envd ext4 rootfs,
// boots a temporary Firecracker VM as jail.NodeUID via the root-owned helper,
// captures a pristine snapshot, and writes a verified firecracker.template/2
// manifest to o.Out.
func Build(ctx context.Context, o BuildOptions) (err error) {
	if err := ValidateBuildOptions(o); err != nil {
		return err
	}
	stdout := o.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := o.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	jail, e := firecracker.LoadJailConfig(firecracker.JailConfigPath)
	if e != nil {
		return e
	}
	if jail.NodeUID != os.Getuid() {
		return errors.New("builder must run as configured nodeUID")
	}
	root, binary, kernel := jail.Home, jail.Firecracker, jail.Kernel
	for _, p := range []string{root, o.Out, binary, kernel, o.Helper, o.Envd} {
		if !filepath.IsAbs(p) {
			return errors.New("root, out, firecracker, kernel, helper, envd must be absolute paths")
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if _, e := os.Stat(filepath.Join(o.Out, "template.json")); e == nil {
		return errors.New("template already exists")
	}
	if e := os.MkdirAll(o.Out, 0755); e != nil {
		return e
	}

	disk := o.Rootfs
	if disk == "" {
		diskDir, e := os.MkdirTemp(filepath.Dir(o.Out), "template-disk-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(diskDir)
		disk = filepath.Join(diskDir, "rootfs.ext4")
		if e = BuildRootfs(ctx, o, disk); e != nil {
			return e
		}
	} else {
		st, statErr := os.Lstat(disk)
		if statErr != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return errors.New("prebuilt rootfs must be an existing regular file")
		}
	}

	d := firecracker.Driver{Helper: o.Helper, Root: root}
	id := "template-builder"
	capture := filepath.Join(root, "snapshots", "template-builder")
	if e = os.MkdirAll(filepath.Dir(capture), 0700); e != nil {
		return e
	}
	if e = os.Mkdir(capture, 0700); e != nil {
		return e
	}
	defer os.RemoveAll(capture)
	networkPlan, e := firecracker.PrepareNetwork(ctx, o.Helper, id, o.Slot, firecracker.NetworkRequest{})
	if e != nil {
		return e
	}
	applied, e := firecracker.ApplyNetwork(ctx, o.Helper, id, o.Slot, networkPlan, []uint16{core.EnvdPort})
	if e != nil {
		return e
	}
	defer func() {
		if err != nil {
			if serial, readErr := os.ReadFile(filepath.Join(jail.StateDir, "vms", id, "serial.log")); readErr == nil {
				_, _ = stderr.Write(serial)
			}
		}
		err = errors.Join(err, d.Kill(context.Background(), id))
		err = errors.Join(err, firecracker.RunNetworkHelper(context.Background(), o.Helper, "net-down", nil, stdout, stderr, "--id", id, "--slot", fmt.Sprint(o.Slot)))
	}()
	peer, e := firecracker.SlotPeerAddr(o.Slot)
	if e != nil {
		return e
	}
	n := struct{ Namespace, Tap, MAC string }{applied.Namespace, applied.Tap, applied.GuestMAC}
	if _, e = d.Boot(ctx, id, firecracker.Machine{VCPUs: o.VCPUs, MemoryMiB: o.Memory}, disk, firecracker.Network{Namespace: n.Namespace, TapName: n.Tap, GuestMAC: n.MAC}, firecracker.Placement{Name: o.Group}, "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init.sh quiet"); e != nil {
		return e
	}
	tr := firecracker.NewSlotPeerHTTPTransport()
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	healthURL := fmt.Sprintf("http://%s/health", netip.AddrPortFrom(peer, core.EnvdPort))
	deadline := time.Now().Add(40 * time.Second)
	for {
		r, e := client.Get(healthURL)
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				break
			}
		}
		if time.Now().After(deadline) {
			return errors.New("envd health timeout; inspect VM serial.log")
		}
		time.Sleep(10 * time.Millisecond)
	}
	serial, e := os.ReadFile(filepath.Join(jail.StateDir, "vms", id, "serial.log"))
	if e != nil {
		return e
	}
	if !strings.Contains(string(serial), "fuse") {
		return errors.New("kernel lacks observed FUSE support")
	}
	if e = d.Pause(ctx, id); e != nil {
		return e
	}
	if e = d.CreateSnapshot(ctx, id, capture); e != nil {
		return e
	}
	for _, name := range []string{"snapshot.mem", "snapshot.state"} {
		if e = runCommand(ctx, stdout, stderr, "cp", "--reflink=auto", "--sparse=always", "--", filepath.Join(capture, name), filepath.Join(o.Out, name)); e != nil {
			return e
		}
		if e = os.Chmod(filepath.Join(o.Out, name), firecracker.RestoreInputMode); e != nil {
			return e
		}
	}
	if e = runCommand(ctx, stdout, stderr, "cp", "--reflink=auto", "--sparse=always", "--", filepath.Join(root, "vms", id, "rootfs.ext4"), filepath.Join(o.Out, "rootfs.ext4")); e != nil {
		return e
	}
	if e = os.Chmod(filepath.Join(o.Out, "rootfs.ext4"), 0444); e != nil {
		return e
	}
	meta := Manifest{Schema: Schema, VCPUs: o.VCPUs, MemMiB: o.Memory, DiskSizeMB: o.DiskMiB, DrivePath: firecracker.JailDisk}
	for _, asset := range []struct {
		path   string
		digest *string
	}{{binary, &meta.FirecrackerSHA256}, {kernel, &meta.KernelSHA256}, {o.Envd, &meta.EnvdSHA256}} {
		*asset.digest, e = hashFile(asset.path)
		if e != nil {
			return e
		}
	}
	meta, e = meta.Measure(o.Out)
	if e != nil {
		return e
	}
	b, e := json.MarshalIndent(meta, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(o.Out, "template.json"), append(b, '\n'), 0644); e != nil {
		return e
	}
	fmt.Fprintf(stdout, "template ready: %s\n", o.Out)
	return nil
}
