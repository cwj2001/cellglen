package fctemplate

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/oci"
)

func TestOCIOptionsValidateBeforeImageSelection(t *testing.T) {
	client, err := oci.NewClient(oci.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, base := range []BuildOptions{{ContainerRuntime: "oci"}, {UseOCI: true}} {
		base.VCPUs, base.Memory, base.DiskMiB = 1, 128, 32
		if err := ValidateBuildOptions(base); err != nil {
			t.Fatalf("builder defaults: %v", err)
		}
		for _, change := range []func(*BuildOptions){
			func(o *BuildOptions) { o.DockerfileContent = "FROM busybox" },
			func(o *BuildOptions) { o.Browser = &BrowserPresetSpec{} },
			func(o *BuildOptions) { o.WithS3FS = true },
			func(o *BuildOptions) { o.WithCodeInterpreter = true },
			func(o *BuildOptions) { o.BuildArgs = map[string]string{"FOO": "1"} },
			func(o *BuildOptions) { o.StartCmd = "start" },
			func(o *BuildOptions) { o.ReadyCmd = "ready" },
			func(o *BuildOptions) { o.Rootfs = "/rootfs" },
			func(o *BuildOptions) { o.BaseRootfsDir = "/base" },
		} {
			o := base
			change(&o)
			if err := ValidateBuildOptions(o); err == nil || !strings.Contains(err.Error(), "OCI") {
				t.Errorf("accepted conflicting recipe or checked paths first: %+v, %v", o, err)
			}
		}
		for _, missingClient := range []bool{false, true} {
			o := base
			if missingClient {
				o.BaseImage = "busybox"
			} else {
				o.OCIClient = client
			}
			for _, err := range []error{BuildRootfs(t.Context(), o, filepath.Join(t.TempDir(), "disk")), Build(t.Context(), o)} {
				if err == nil || !strings.Contains(err.Error(), "OCI") {
					t.Fatalf("execution did not reject missing OCI input before host access: %v", err)
				}
			}
		}
	}
	data, err := json.Marshal(BuildOptions{UseOCI: true, OCIClient: client})
	if err != nil || strings.Contains(string(data), "OCI") {
		t.Fatalf("leaked in-process recipe selection: %s, %v", data, err)
	}
}
