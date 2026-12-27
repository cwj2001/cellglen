package fctemplate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/oci"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const BuilderVMIDPrefix = "template-builder-"

const BootArgs = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init.sh quiet"

var builderVMID = regexp.MustCompile(`^` + BuilderVMIDPrefix + `[a-z0-9]+$`)

// IsBuilderVMID recognizes temporary VMMs created by Build.
func IsBuilderVMID(id string) bool { return builderVMID.MatchString(id) }

var baseImagePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/@:+-]{0,255}$`)

// BuildOptions configures an in-process Firecracker template build.
type BuildOptions struct {
	Out                 string
	ManifestVersion     int // 0 (default) and 3 select v3; 2 selects the legacy flat hash.
	Helper              string
	Envd                string
	Source              string
	Rootfs              string // optional prebuilt ext4 rootfs file; when set, skips container/mkfs build
	BaseImage           string
	BaseImageDiskPath   string `json:"baseImageDiskPath,omitempty"` // optional shared read-only drive, separate from the container image
	BaseRootfsDir       string `json:"baseRootfsDir,omitempty"`     // extracted tree corresponding to BaseImageDiskPath
	WithS3FS            bool
	WithCodeInterpreter bool
	Slot                int
	Port                int // legacy localhost port; accepted for compatibility but not used
	Memory              int
	VCPUs               int
	DiskMiB             int
	VolumeSlots         int
	Vsock               bool
	Balloon             *firecracker.BalloonConfig
	Group               string
	Stdout              io.Writer
	Stderr              io.Writer

	ContainerRuntime  string
	UseOCI            bool        `json:"-"` // Selected before any preset expands to a base image.
	OCIClient         *oci.Client `json:"-"`
	DockerfileContent string
	Browser           *BrowserPresetSpec
	BuildArgs         map[string]string
	StartCmd          string
	ReadyCmd          string
}

// ManifestSchema returns the wire schema for validated build options.
func (o BuildOptions) ManifestSchema() string {
	if o.ManifestVersion == 2 {
		return Schema
	}
	return SchemaV3
}

// ValidBaseImageRef reports whether ref is empty or a safe Docker/OCI container reference.
func ValidBaseImageRef(ref string) bool {
	if ref == "" {
		return true
	}
	return baseImagePattern.MatchString(ref) && !strings.Contains(ref, "..")
}

var buildArgName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func (o BuildOptions) usesOCI() bool { return o.UseOCI || o.ContainerRuntime == "oci" }

func (o BuildOptions) validateExecution() error {
	if err := ValidateBuildOptions(o); err != nil {
		return err
	}
	if o.usesOCI() && (o.BaseImage == "" || o.OCIClient == nil) {
		return errors.New("OCI build requires a base image and registry client")
	}
	return nil
}

// ValidateBuildOptions validates both the fixed VM geometry and optional build inputs.
func ValidateBuildOptions(o BuildOptions) error {
	if o.ManifestVersion != 0 && o.ManifestVersion != 2 && o.ManifestVersion != 3 {
		return errors.New("template manifest version must be 2 or 3")
	}
	if o.DiskMiB < 1 || int64(o.DiskMiB) > (1<<63-1)/MiB || o.VCPUs < 1 || o.VCPUs > 32 || o.Memory < 128 || o.Memory > 1048576 {
		return errors.New("invalid template CPU, memory or raw disk geometry")
	}
	if o.VolumeSlots < 0 || o.VolumeSlots > firecracker.MaxVolumeSlots {
		return errors.New("invalid template volume slot count")
	}
	if o.Balloon != nil {
		if err := o.Balloon.Validate(o.Memory); err != nil {
			return err
		}
	}
	if o.Port != 0 && (o.Port < 1024 || o.Port > 65535) {
		return errors.New("invalid temporary localhost envd port")
	}
	if !ValidBaseImageRef(o.BaseImage) {
		return errors.New("invalid base-image container reference")
	}
	if o.usesOCI() && (o.DockerfileContent != "" || o.Browser != nil || o.WithS3FS || o.WithCodeInterpreter ||
		len(o.BuildArgs) != 0 || o.StartCmd != "" || o.ReadyCmd != "" || o.Rootfs != "" || o.BaseRootfsDir != "") {
		return errors.New("OCI builds require a plain base image without a container recipe, application commands or prebuilt rootfs")
	}
	if p := o.Browser; p != nil {
		if o.BaseImage != "" || o.Rootfs != "" || o.DockerfileContent != "" || len(o.BuildArgs) != 0 || o.WithCodeInterpreter || o.WithS3FS {
			return errors.New("browser preset conflicts with a custom image, rootfs, Dockerfile, build arguments, code interpreter or s3fs")
		}
		if p.VCPUs != o.VCPUs || p.MemoryMiB != o.Memory || p.DiskMiB != o.DiskMiB {
			return errors.New("browser preset and build geometry must match")
		}
		if err := p.Validate(); err != nil {
			return err
		}
	}
	if o.Rootfs != "" && (!filepath.IsAbs(o.Rootfs) || filepath.Clean(o.Rootfs) != o.Rootfs) {
		return errors.New("rootfs must be a canonical absolute path")
	}
	if path := o.BaseImageDiskPath; path != "" {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errors.New("base image disk must be a canonical absolute path")
		}
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("stat base image disk: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() < 512 || info.Size()%512 != 0 {
			return errors.New("base image disk must be a regular file of one or more whole 512-byte sectors")
		}
	}
	if dir := o.BaseRootfsDir; dir != "" {
		if o.BaseImageDiskPath == "" {
			return errors.New("base rootfs directory requires a base image disk")
		}
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
			return errors.New("base rootfs directory must be a canonical absolute non-root path")
		}
		info, err := os.Stat(dir)
		if err != nil {
			return fmt.Errorf("stat base rootfs directory: %w", err)
		}
		if !info.IsDir() {
			return errors.New("base rootfs must be a directory")
		}
	}
	switch o.ContainerRuntime {
	case "", "docker", "podman", "buildah", "oci":
	default:
		return errors.New("container runtime must be docker, podman, buildah or oci")
	}
	if len(o.DockerfileContent) > 256<<10 || strings.IndexByte(o.DockerfileContent, 0) >= 0 {
		return errors.New("inline Dockerfile exceeds 256 KiB or contains a NUL")
	}
	if len(o.BuildArgs) > 32 {
		return errors.New("too many container build arguments")
	}
	for key, value := range o.BuildArgs {
		if !buildArgName.MatchString(key) || len(value) > 1024 || strings.ContainsAny(value, "\x00\r\n") {
			return errors.New("invalid container build argument")
		}
		if (key == "BASE_IMAGE" && o.BaseImage != "") || (key == "INCLUDE_S3FS" && o.WithS3FS) ||
			(key == "INCLUDE_CODE_INTERPRETER" && o.WithCodeInterpreter) {
			return fmt.Errorf("container build argument %s conflicts with a build option", key)
		}
	}
	return validateAppCommands(o)
}

func detectContainerRuntime(lookPath func(string) (string, error)) (string, error) {
	for _, rt := range []string{"docker", "podman", "buildah"} {
		if _, err := lookPath(rt); err == nil {
			return rt, nil
		}
	}
	return "", errors.New("docker, podman and buildah not found in PATH")
}

// ContainerBuildArgs returns the `<runtime> build` arguments for the template recipe.
func ContainerBuildArgs(tag, work, baseImage string, withS3FS bool) []string {
	return ContainerBuildArgsWithOptions(tag, work, BuildOptions{BaseImage: baseImage, WithS3FS: withS3FS})
}

// ContainerBuildArgsWithOptions returns the container build argv for validated options.
func ContainerBuildArgsWithOptions(tag, work string, o BuildOptions) []string {
	args := []string{"build"}
	if o.ContainerRuntime == "buildah" {
		args[0] = "bud"
	}
	if o.BaseImage != "" {
		args = append(args, "--build-arg", "BASE_IMAGE="+o.BaseImage)
	}
	if o.WithS3FS {
		args = append(args, "--build-arg", "INCLUDE_S3FS=1")
	}
	if o.WithCodeInterpreter {
		args = append(args, "--build-arg", "INCLUDE_CODE_INTERPRETER=1")
	}
	for _, key := range slices.Sorted(maps.Keys(o.BuildArgs)) {
		args = append(args, "--build-arg", key+"="+o.BuildArgs[key])
	}
	return append(args, "-t", tag, work)
}

func maybeSudoCmd(ctx context.Context, useSudo bool, name string, args ...string) *exec.Cmd {
	if useSudo {
		cmd := exec.CommandContext(ctx, "sudo", append([]string{"-n", name}, args...)...)
		// Give sudo a chance to forward cancellation to its privileged child.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		return cmd
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

func runMaybeSudo(ctx context.Context, stdout, stderr io.Writer, useSudo bool, name string, args ...string) error {
	c := maybeSudoCmd(ctx, useSudo, name, args...)
	c.Stdout = stdout
	c.Stderr = stderr
	return c.Run()
}

func hashFile(ctx context.Context, path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	buf := hashBuffers.Get().(*[MiB]byte)
	defer hashBuffers.Put(buf)
	if _, e = io.CopyBuffer(h, contextReader{ctx: ctx, reader: f}, buf[:]); e != nil {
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

// BuildRootfs writes a populated ext4 image to diskPath. Only the legacy
// container recipes need privileged container and filesystem commands.
func BuildRootfs(ctx context.Context, o BuildOptions, diskPath string) error {
	if err := o.validateExecution(); err != nil {
		return err
	}
	if !filepath.IsAbs(diskPath) || filepath.Clean(diskPath) != diskPath {
		return errors.New("diskPath must be a canonical absolute path")
	}
	if !filepath.IsAbs(o.Envd) {
		return errors.New("envd must be an absolute path")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, err := buildRootfs(ctx, o, diskPath)
	return err
}

// The OCI recipe measures envd during injection; never reopen its source.
func buildRootfs(ctx context.Context, o BuildOptions, diskPath string) (string, error) {
	if o.usesOCI() {
		return buildOCIRootfs(ctx, o, diskPath)
	}
	return "", buildContainerRootfs(ctx, o, diskPath)
}

func buildContainerRootfs(ctx context.Context, o BuildOptions, diskPath string) error {
	stdout := o.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := o.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	useSudo := os.Getuid() != 0 || os.Geteuid() != 0

	if o.ContainerRuntime == "" {
		runtime, err := detectContainerRuntime(exec.LookPath)
		if err != nil {
			return err
		}
		o.ContainerRuntime = runtime
	}
	work, e := os.MkdirTemp(filepath.Dir(diskPath), "cellglen-rootfs-work-")
	if e != nil {
		return e
	}
	defer cleanupContainerCommand(useSudo, "rm", "-rf", "--", work)

	if e = prepareBuildContext(o, work); e != nil {
		return e
	}
	return buildContainerDisk(ctx, stdout, stderr, useSudo, o, work, diskPath)
}

// PublishLayeredRootfs writes the canonical delta tar before publishing its manifest.
func PublishLayeredRootfs(ctx context.Context, baseDir, templateDir, baseSHA256, outDir string) (LayeredRootfsManifest, error) {
	var m LayeredRootfsManifest
	if !layeredDigest.MatchString(baseSHA256) {
		return m, errors.New("invalid base image SHA256")
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return m, err
	}
	deltaDir, err := os.MkdirTemp(outDir, ".delta-*")
	if err != nil {
		return m, err
	}
	defer os.RemoveAll(deltaDir)
	if _, err := BuildLayeredDelta(ctx, baseDir, templateDir, deltaDir); err != nil {
		return m, err
	}

	f, err := os.CreateTemp(outDir, ".delta-*.tar")
	if err != nil {
		return m, err
	}
	defer os.Remove(f.Name())
	deltaSHA, deltaBytes, err := WriteDeltaTar(ctx, deltaDir, f)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close(), ctx.Err()); err != nil {
		return m, err
	}
	if err := os.Rename(f.Name(), filepath.Join(outDir, "delta.tar")); err != nil {
		return m, err
	}
	m = LayeredRootfsManifest{
		BaseID: baseSHA256, BaseSHA256: baseSHA256, DeltaSHA256: deltaSHA,
		DeltaBytes: deltaBytes, OverlayLayout: OverlayLayout,
	}
	return m, WriteLayeredRootfsManifest(outDir, m)
}

func createSparseDisk(diskPath string, size int64) error {
	f, err := os.OpenFile(diskPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := errors.Join(f.Truncate(size), f.Close()); err != nil {
		_ = os.Remove(diskPath)
		return err
	}
	return nil
}

func buildContainerDisk(ctx context.Context, stdout, stderr io.Writer, useSudo bool, o BuildOptions, work, diskPath string) error {
	runtime := o.ContainerRuntime
	unique := strings.ToLower(rand.Text())
	tag := "localhost/cellglen-fc-template:" + unique
	container := "cellglen-fc-template-" + unique
	if runtime == "buildah" {
		defer cleanupContainerCommand(useSudo, runtime, "rmi", tag)
	} else {
		defer cleanupContainerCommand(useSudo, runtime, "image", "rm", tag)
	}
	if err := runMaybeSudo(ctx, stdout, stderr, useSudo, runtime, ContainerBuildArgsWithOptions(tag, work, o)...); err != nil {
		return err
	}

	var tree string
	if runtime == "buildah" {
		defer cleanupContainerCommand(useSudo, runtime, "rm", container)
		if err := runMaybeSudo(ctx, stdout, stderr, useSudo, runtime, "from", "--pull=never", "--name", container, tag); err != nil {
			return err
		}
		defer cleanupContainerCommand(useSudo, runtime, "umount", container)
		mount := maybeSudoCmd(ctx, useSudo, runtime, "mount", container)
		mount.Stderr = stderr
		path, err := mount.Output()
		if err != nil {
			return err
		}
		tree = strings.TrimSuffix(string(path), "\n")
		if !filepath.IsAbs(tree) || filepath.Clean(tree) != tree || tree == "/" || strings.ContainsAny(tree, "\r\n") {
			return errors.New("Buildah did not return an absolute root filesystem mount path")
		}
	} else {
		defer cleanupContainerCommand(useSudo, runtime, "rm", "--force", container)
		if err := runMaybeSudo(ctx, stdout, stderr, useSudo, runtime, "create", "--name", container, tag, "/bin/true"); err != nil {
			return err
		}
		tree = filepath.Join(work, "tree")
		if err := os.Mkdir(tree, 0755); err != nil {
			return err
		}
		if err := exportContainerTree(ctx, stderr, useSudo, runtime, container, tree, int64(o.DiskMiB)*MiB); err != nil {
			return err
		}
	}
	if err := createSparseDisk(diskPath, int64(o.DiskMiB)*MiB); err != nil {
		return err
	}
	e := runMaybeSudo(ctx, stdout, stderr, useSudo, "mkfs.ext4", "-q", "-F", "-d", tree, diskPath)
	if e == nil && o.BaseRootfsDir != "" && o.Out != "" {
		var baseSHA string
		baseSHA, e = hashFile(ctx, o.BaseImageDiskPath)
		if e == nil {
			_, e = PublishLayeredRootfs(ctx, o.BaseRootfsDir, tree, baseSHA, o.Out)
		}
	}
	if e != nil {
		_ = os.Remove(diskPath)
	}
	return e
}

func cleanupContainerCommand(useSudo bool, name string, args ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = runMaybeSudo(ctx, io.Discard, io.Discard, useSudo, name, args...)
}

type serializedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (w *serializedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}

func exportContainerTree(ctx context.Context, stderr io.Writer, useSudo bool, runtime, container, tree string, diskBytes int64) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	diagnostics := &serializedWriter{w: stderr}
	export := maybeSudoCmd(ctx, useSudo, runtime, "export", container)
	export.Stderr = diagnostics
	reader, err := export.StdoutPipe()
	if err != nil {
		return err
	}
	if err = export.Start(); err != nil {
		return err
	}
	extract := maybeSudoCmd(ctx, useSudo, "tar", "--numeric-owner", "-xf", "-", "-C", tree)
	extract.Stderr = diagnostics
	writer, err := extract.StdinPipe()
	if err == nil {
		err = extract.Start()
	}
	if err != nil {
		cancel()
		return errors.Join(err, export.Wait())
	}
	err = copyContainerTree(ctx, writer, reader, diskBytes)
	if err != nil {
		cancel()
	}
	return errors.Join(err, writer.Close(), reader.Close(), export.Wait(), extract.Wait())
}

// Build builds (unless o.Rootfs is supplied) an Alpine/Debian+envd ext4 rootfs,
// boots a temporary Firecracker VM as jail.NodeUID via the root-owned helper,
// captures a pristine snapshot, and writes a verified manifest to o.Out.
func Build(ctx context.Context, o BuildOptions) error {
	_, err := BuildVerified(ctx, o)
	return err
}

// ErrArtifactsChanged reports a failed integrity check during publication.
var ErrArtifactsChanged = errors.New("template artifacts changed during build")

// BuildVerified returns the measurement used to publish template.json so the
// caller can verify the immediate handoff without hashing unchanged files again.
func BuildVerified(ctx context.Context, o BuildOptions) (*MeasuredTemplate, error) {
	var measured MeasuredTemplate
	if err := build(ctx, o, &measured); err != nil {
		return nil, err
	}
	return &measured, nil
}

type buildCgroup struct {
	firecracker.Placement
	parent *os.File
}

// A delegated domain with controllers enabled cannot itself host processes.
// Use the unique VM ID as the leaf name and pin its parent through teardown.
func prepareBuildCgroup(root, group, id string) (buildCgroup, error) {
	if group != "" {
		return buildCgroup{Placement: firecracker.Placement{Name: group}}, nil
	}
	parent, err := os.OpenFile(root, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		// Legacy non-delegated roots are placed by the privileged helper.
		return buildCgroup{}, nil
	}
	if err != nil {
		return buildCgroup{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(parent.Fd()), &st); err != nil || st.Uid != uint32(os.Getuid()) || st.Mode&0300 != 0300 {
		parent.Close()
		return buildCgroup{}, err
	}
	if err := unix.Mkdirat(int(parent.Fd()), id, 0755); err != nil {
		parent.Close()
		return buildCgroup{}, fmt.Errorf("create template build cgroup %s: %w", id, err)
	}
	return buildCgroup{Placement: firecracker.Placement{Name: id}, parent: parent}, nil
}

func (g buildCgroup) release(killErr error) error {
	if g.parent == nil {
		return killErr
	}
	defer g.parent.Close()
	if killErr != nil {
		return killErr
	}
	if err := unix.Unlinkat(int(g.parent.Fd()), g.Name, unix.AT_REMOVEDIR); err != nil {
		return fmt.Errorf("remove template build cgroup %s: %w", g.Name, err)
	}
	return nil
}

// RetireBuildCgroup removes only the transient leaf of a reaped build VM.
// Legacy placements and builds that already cleaned up have no such leaf.
func RetireBuildCgroup(cgroupRoot, id string) error {
	if cgroupRoot == "" {
		return nil
	}
	if !IsBuilderVMID(id) {
		return errors.New("invalid template build VM ID")
	}
	fd, err := unix.Open(cgroupRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open template build cgroup root: %w", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("stat template build cgroup root: %w", err)
	}
	if st.Uid != uint32(os.Getuid()) || st.Mode&0300 != 0300 {
		// Legacy non-delegated roots never have builder-created leaf cgroups.
		return nil
	}
	if err := unix.Unlinkat(fd, id, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove template build cgroup %s: %w", id, err)
	}
	return nil
}

func build(ctx context.Context, o BuildOptions, measured *MeasuredTemplate) (err error) {
	if err := o.validateExecution(); err != nil {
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
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.Slot > jail.Slots {
		return errors.New("template build slot outside configured Firecracker jail")
	}
	if _, e := os.Stat(filepath.Join(o.Out, "template.json")); e == nil {
		return errors.New("template already exists")
	}
	if e := os.MkdirAll(o.Out, 0755); e != nil {
		return e
	}

	meta := Manifest{Schema: o.ManifestSchema(), VCPUs: o.VCPUs, MemMiB: o.Memory, DiskSizeMB: o.DiskMiB, DrivePath: firecracker.JailDisk, VolumeSlots: o.VolumeSlots, Vsock: o.Vsock}
	disk := o.Rootfs
	if disk == "" {
		diskDir, e := os.MkdirTemp(filepath.Dir(o.Out), "template-disk-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(diskDir)
		disk = filepath.Join(diskDir, "rootfs.ext4")
		if meta.EnvdSHA256, e = buildRootfs(ctx, o, disk); e != nil {
			return e
		}
		if o.usesOCI() {
			meta.Init = OCIInit
		}
	} else {
		st, statErr := os.Lstat(disk)
		if statErr != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return errors.New("prebuilt rootfs must be an existing regular file")
		}
	}

	d := firecracker.Driver{Helper: o.Helper, Root: root}
	id := BuilderVMIDPrefix + strings.ToLower(rand.Text())
	capture := filepath.Join(root, "snapshots", id)
	if e = os.MkdirAll(filepath.Dir(capture), 0700); e != nil {
		return e
	}
	if e = os.Mkdir(capture, 0700); e != nil {
		return e
	}
	defer os.RemoveAll(capture)
	lease, e := firecracker.ReserveBuildSlot(root, o.Slot)
	if e != nil {
		return e
	}
	defer lease.Close()
	machine := firecracker.Machine{VCPUs: o.VCPUs, MemoryMiB: o.Memory, VolumeSlots: o.VolumeSlots, Balloon: o.Balloon}
	if o.BaseImageDiskPath != "" {
		machine.ReadOnlyDrives = []string{o.BaseImageDiskPath}
	}
	var n firecracker.Network
	var tr *http.Transport
	var healthURL string
	if o.Vsock {
		n.Slot = o.Slot
		machine.Vsock = &firecracker.VsockConfig{GuestCID: firecracker.VsockMinGuestCID, UDSPath: firecracker.JailVsockSock}
		path, err := firecracker.HostVsockUDSPath(jail.StateDir, id)
		if err != nil {
			return err
		}
		mux, err := firecracker.NewVsockMux(path, machine.Vsock.GuestCID)
		if err != nil {
			return err
		}
		defer mux.Close()
		tr, healthURL = mux.NewHTTPTransport(), firecracker.VsockEnvdURL(0)+"/health"
	} else {
		peer, e := firecracker.SlotPeerAddr(o.Slot)
		if e != nil {
			return e
		}
		networkPlan, e := firecracker.PrepareNetwork(ctx, o.Helper, id, o.Slot, firecracker.NetworkRequest{})
		if e != nil {
			return e
		}
		applied, e := firecracker.ApplyNetwork(ctx, o.Helper, id, o.Slot, networkPlan, []uint16{core.EnvdPort})
		if !errors.Is(e, firecracker.ErrNetworkHelperNotDispatched) {
			defer func() {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				err = errors.Join(err, firecracker.RunNetworkHelper(cleanupCtx, o.Helper, "net-down", nil, stdout, stderr, "--id", id, "--slot", fmt.Sprint(o.Slot)))
			}()
		}
		if e != nil {
			return e
		}
		n = firecracker.Network{Namespace: applied.Namespace, TapName: applied.Tap, GuestMAC: applied.GuestMAC}
		tr, healthURL = firecracker.NewSlotPeerHTTPTransport(), fmt.Sprintf("http://%s/health", netip.AddrPortFrom(peer, core.EnvdPort))
	}
	group, e := prepareBuildCgroup(jail.CgroupRoot, o.Group, id)
	if e != nil {
		return e
	}
	defer func() {
		if err != nil {
			if serial, readErr := os.ReadFile(filepath.Join(jail.StateDir, "vms", id, "serial.log")); readErr == nil {
				_, _ = stderr.Write(serial)
			}
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err = errors.Join(err, group.release(d.KillSlot(cleanupCtx, id, o.Slot)))
	}()
	if _, e = d.Boot(ctx, id, machine, disk, n, group.Placement, meta.BootArgs()); e != nil {
		return e
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	bootstrap, e := waitBuildHealth(ctx, client, healthURL)
	if e != nil {
		return e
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
	meta.Bootstrap = bootstrap
	assets := []struct {
		path   string
		digest *string
	}{
		{binary, &meta.FirecrackerSHA256}, {kernel, &meta.KernelSHA256},
		{o.Envd, &meta.EnvdSHA256}, {o.BaseImageDiskPath, &meta.BaseImageSHA256},
	}
	if e = startup.Check(len(assets), len(assets), func(i int) error {
		asset := assets[i]
		if asset.path == "" || *asset.digest != "" {
			return nil
		}
		digest, err := hashFile(ctx, asset.path)
		*asset.digest = digest
		return err
	}); e != nil {
		return e
	}
	*measured, e = meta.copyArtifacts(ctx, o.Out, filepath.Join(root, "vms", id), capture)
	if e != nil {
		return e
	}
	if e = measured.publish(ctx, o); e != nil {
		return e
	}
	fmt.Fprintf(stdout, "template ready: %s\n", o.Out)
	return nil
}

func (m Manifest) copyArtifacts(ctx context.Context, out, vm, capture string) (MeasuredTemplate, error) {
	// Use the same parallelism, stamp ordering and geometry checks as Measure.
	measured, err := m.measureArtifacts(out, func(dst string) (artifactStamp, string, error) {
		name := filepath.Base(dst)
		dir, mode := capture, os.FileMode(firecracker.RestoreInputMode)
		if name == "rootfs.ext4" {
			dir, mode = vm, 0444
		}
		src := filepath.Join(dir, name)
		if m.Schema == SchemaV3 {
			return copyMeasuredArtifact(ctx, src, dst, mode, true)
		}
		return copyArtifactSparse(ctx, src, dst, mode)
	})
	if err != nil {
		// Don't leave successful siblings blocking an exclusive-create retry.
		for i, a := range measured.Manifest.artifacts() {
			path := filepath.Join(out, a.name)
			if measured.stamps[i].matches(path) {
				_ = os.Remove(path)
			}
		}
	}
	return measured, err
}

// copyArtifactSparse preserves the single ordered SHA-256 pass for v2.
func copyArtifactSparse(ctx context.Context, src, dst string, mode os.FileMode) (artifactStamp, string, error) {
	return copyMeasuredArtifact(ctx, src, dst, mode, false)
}

// The digest comes from the source pass, but the stamp must belong to the
// exact output inode we wrote, never a subsequent open of the destination.
func copyMeasuredArtifact(ctx context.Context, src, dst string, mode os.FileMode, chunked bool) (stamp artifactStamp, digest string, err error) {
	if err := ctx.Err(); err != nil {
		return artifactStamp{}, "", err
	}
	// Skipped pages must start out empty. Don't allow another open for writing
	// while the copy is in progress or truncate an existing link.
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0)
	if err != nil {
		return artifactStamp{}, "", err
	}
	defer func() {
		if err != nil {
			// Never unlink a replacement on cancellation or a failed copy.
			created, statErr := out.Stat()
			current, pathErr := os.Lstat(dst)
			if statErr == nil && pathErr == nil && os.SameFile(created, current) {
				_ = os.Remove(dst)
			}
		}
		err = errors.Join(err, out.Close())
	}()

	source, digest, err := measureFile(ctx, src, true, out, chunked)
	if err != nil {
		return artifactStamp{}, "", err
	}
	// Age the last write before granting access. Chmod changes ctime, not
	// mtime, so a write during finalization must not become part of our stamp.
	written, err := statArtifact(out)
	if err != nil {
		return artifactStamp{}, "", err
	}
	if err := written.settle(ctx); err != nil {
		return artifactStamp{}, "", err
	}
	if err := out.Chmod(mode); err != nil {
		return artifactStamp{}, "", err
	}
	if err := out.Sync(); err != nil {
		return artifactStamp{}, "", err
	}
	stamp, err = statArtifact(out)
	if err != nil {
		return artifactStamp{}, "", err
	}
	if stamp.size != source.size || stamp.mtime != written.mtime {
		return artifactStamp{}, "", fmt.Errorf("%w: %s", ErrArtifactsChanged, dst)
	}
	if err := stamp.settle(ctx); err != nil {
		return artifactStamp{}, "", err
	}
	return stamp, digest, ctx.Err()
}

func (m *MeasuredTemplate) publish(ctx context.Context, o BuildOptions) error {
	if err := WriteAppManifest(o); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !m.ArtifactsUnchanged(o.Out) {
		if err := m.Manifest.ValidateArtifactsContext(ctx, o.Out); err != nil {
			return errors.Join(ErrArtifactsChanged, err)
		}
	}
	b, err := json.MarshalIndent(m.Manifest, "", "  ")
	if err != nil {
		return err
	}
	if int64(len(b))+1 > m.Manifest.ManifestLimit() {
		// Indentation is optional; the publication newline is not.
		b, err = m.Manifest.canonicalJSON()
		if err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(o.Out, ".template-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Chmod(0644)
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	marker := filepath.Join(o.Out, "template.json")
	if err := os.Rename(f.Name(), marker); err != nil {
		return err
	}
	if !m.ArtifactsUnchanged(o.Out) {
		if err := m.Manifest.ValidateArtifactsContext(ctx, o.Out); err != nil {
			return errors.Join(ErrArtifactsChanged, err, os.Remove(marker))
		}
	}
	return nil
}

func waitBuildHealth(ctx context.Context, client *http.Client, url string) (BootstrapCapabilities, error) {
	healthCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(healthCtx, http.MethodGet, url, nil)
	if err != nil {
		return BootstrapCapabilities{}, err
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if response, err := client.Do(request); err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusNoContent {
				return verifiedBuildBootstrap(response.Header), nil
			}
		}
		select {
		case <-healthCtx.Done():
			if err := ctx.Err(); err != nil {
				return BootstrapCapabilities{}, err
			}
			return BootstrapCapabilities{}, errors.New("envd health timeout; inspect VM serial.log")
		case <-ticker.C:
		}
	}
}

func verifiedBuildBootstrap(h http.Header) BootstrapCapabilities {
	single := func(name string) string {
		if values := h.Values(name); len(values) == 1 {
			return values[0]
		}
		return ""
	}
	b := BootstrapCapabilities{
		GuestNetwork:   single("X-Envd-Guest-Network"),
		ProcessEnvMode: single("X-Envd-Process-Env-Mode"),
		InitReady:      single("X-Envd-Init-Ready"),
		EnvdVersion:    single("X-Envd-Version"),
	}
	if !b.DirectInit() {
		return BootstrapCapabilities{}
	}
	return b
}
