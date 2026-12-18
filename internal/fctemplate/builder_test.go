package fctemplate

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestDetectContainerRuntime(t *testing.T) {
	lookup := func(avail ...string) func(string) (string, error) {
		return func(name string) (string, error) {
			if slices.Contains(avail, name) {
				return "/usr/bin/" + name, nil
			}
			return "", errors.New("not found")
		}
	}
	if rt, err := detectContainerRuntime(lookup("docker", "podman")); err != nil || rt != "docker" {
		t.Fatalf("both present: got (%q, %v), want (docker, nil)", rt, err)
	}
	if rt, err := detectContainerRuntime(lookup("podman")); err != nil || rt != "podman" {
		t.Fatalf("podman fallback: got (%q, %v), want (podman, nil)", rt, err)
	}
	if rt, err := detectContainerRuntime(lookup()); err == nil || rt != "" {
		t.Fatalf("neither present: got (%q, %v), want error", rt, err)
	}
}

func TestValidateBuildOptionsAndContainerBuildArgs(t *testing.T) {
	opts := BuildOptions{
		Out:       "/srv/cellglen/templates/python",
		Helper:    "/usr/local/bin/vmm-helper",
		Envd:      "/opt/cellglen/envd",
		Source:    "/usr/local/share/cellglen/fc-template",
		Rootfs:    "/srv/cellglen/templates/.stage/rootfs.ext4",
		BaseImage: "python:3.12-alpine",
		Slot:      12,
		VCPUs:     2,
		Memory:    1024,
		DiskMiB:   2048,
	}
	for _, port := range []int{0, 1024, 49990, 65535} {
		opts.Port = port
		if err := ValidateBuildOptions(opts); err != nil {
			t.Errorf("ValidateBuildOptions with port %d: %v", port, err)
		}
	}

	for _, tc := range []struct {
		name      string
		baseImage string
		withS3FS  bool
		want      []string
	}{
		{
			name:      "default",
			baseImage: "",
			withS3FS:  false,
			want:      []string{"build", "-t", "tag:1", "/tmp/work"},
		},
		{
			name:      "base-image without s3fs",
			baseImage: "python:3.12-alpine",
			withS3FS:  false,
			want:      []string{"build", "--build-arg", "BASE_IMAGE=python:3.12-alpine", "-t", "tag:1", "/tmp/work"},
		},
		{
			name:      "default with s3fs",
			baseImage: "",
			withS3FS:  true,
			want:      []string{"build", "--build-arg", "INCLUDE_S3FS=1", "-t", "tag:1", "/tmp/work"},
		},
		{
			name:      "base-image with s3fs",
			baseImage: "python:3.12-alpine",
			withS3FS:  true,
			want:      []string{"build", "--build-arg", "BASE_IMAGE=python:3.12-alpine", "--build-arg", "INCLUDE_S3FS=1", "-t", "tag:1", "/tmp/work"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ContainerBuildArgs("tag:1", "/tmp/work", tc.baseImage, tc.withS3FS)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ContainerBuildArgs(%q, %v): got %v want %v", tc.baseImage, tc.withS3FS, got, tc.want)
			}
		})
	}

	// Root execution omits sudo -n; non-root prepends sudo -n.
	directCmd := maybeSudoCmd(context.Background(), false, "docker", "build", "-t", "tag:1", "/tmp/work")
	if !slices.Equal(directCmd.Args, []string{"docker", "build", "-t", "tag:1", "/tmp/work"}) {
		t.Fatalf("direct cmd unexpected args: %v", directCmd.Args)
	}
	sudoCmd := maybeSudoCmd(context.Background(), true, "podman", "build", "-t", "tag:1", "/tmp/work")
	if !slices.Equal(sudoCmd.Args, []string{"sudo", "-n", "podman", "build", "-t", "tag:1", "/tmp/work"}) {
		t.Fatalf("sudo cmd unexpected args: %v", sudoCmd.Args)
	}
}

func TestValidateBuildOptionsRejections(t *testing.T) {
	base := BuildOptions{
		VCPUs:   1,
		Memory:  512,
		DiskMiB: 1024,
		Port:    49990,
	}
	for _, tc := range []struct {
		name   string
		mutate func(*BuildOptions)
	}{
		{"invalid base image whitespace", func(o *BuildOptions) { o.BaseImage = "alpine:3.23 --network=host" }},
		{"invalid base image leading dash", func(o *BuildOptions) { o.BaseImage = "-alpine" }},
		{"invalid base image traversal", func(o *BuildOptions) { o.BaseImage = "ghcr.io/org/../evil:latest" }},
		{"invalid base image semicolon", func(o *BuildOptions) { o.BaseImage = "alpine;rm" }},
		{"relative rootfs", func(o *BuildOptions) { o.Rootfs = "relative/rootfs.ext4" }},
		{"unclean rootfs", func(o *BuildOptions) { o.Rootfs = "/tmp/../rootfs.ext4" }},
		{"invalid vcpus", func(o *BuildOptions) { o.VCPUs = 0 }},
		{"invalid memory", func(o *BuildOptions) { o.Memory = 64 }},
		{"invalid disk", func(o *BuildOptions) { o.DiskMiB = 0 }},
		{"negative port", func(o *BuildOptions) { o.Port = -1 }},
		{"privileged port", func(o *BuildOptions) { o.Port = 80 }},
		{"port above range", func(o *BuildOptions) { o.Port = 65536 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := base
			tc.mutate(&o)
			if err := ValidateBuildOptions(o); err == nil {
				t.Fatalf("expected rejection for %s (%+v)", tc.name, o)
			}
		})
	}
}
