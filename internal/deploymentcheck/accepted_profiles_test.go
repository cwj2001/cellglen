package deploymentcheck_test

import (
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestSupportedNodeMetadataAndCeilings(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*deploymentFixture)
	}{
		{"explicit ceiling is not admission", func(f *deploymentFixture) {
			f.nodes[0].HTTPPorts = []int{8080}
			f.nodes[0].PortMax = f.nodes[0].PortMin + 1
			f.nodes[0].MaxInstances = 2
			f.controller.Nodes[0].PortMax = f.nodes[0].PortMax
			f.controller.Nodes[0].MaxInstances = 2
		}},
		{"executing node owns its native paths", func(f *deploymentFixture) {
			f.nodes[0].Worker.Home = "/tmp/dc-node-other"
			f.nodes[0].Worker.Firecracker = "/opt/node/firecracker"
			f.nodes[0].Worker.Kernel = "/opt/node/vmlinux"
		}},
		{"remote controller needs metadata not native paths", func(f *deploymentFixture) {
			f.controller.Worker.Home = ""
			f.controller.Worker.Firecracker = ""
			f.controller.Worker.Kernel = ""
			f.controller.Worker.Helper = ""
			f.controller.Worker.TemplateDir = ""
		}},
		{"ordinary path substring is not a placeholder", func(f *deploymentFixture) {
			f.controller.Worker.Firecracker = "/opt/replace-helper"
			f.nodes[0].Worker.Firecracker = f.controller.Worker.Firecracker
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := fixture(t)
			test.change(&f)
			result := checkFixture(t, f)
			if !result.OK {
				t.Fatalf("documented profile rejected: %+v", result)
			}
			if !contains(result.NotChecked, "capacity_readiness") || !contains(result.NotChecked, "native_artifacts") {
				t.Fatal("static success was promoted to runtime admission")
			}
		})
	}
}

func datasetBindings() []core.StorageBinding {
	var result []core.StorageBinding
	for _, id := range []string{"dataset-a", "dataset-b"} {
		result = append(result, core.StorageBinding{ID: id, Storage: core.Storage{
			Endpoint: "https://objects.internal:19000", Bucket: id, Region: "test-region",
			Addresses: []string{"127.0.0.1", "127.0.0.2"}, CredentialsFile: "/private/dataset.keys", CAFile: "/private/dataset.ca", ReadinessSHA256: strings.Repeat("b", 64),
		}})
	}
	return result
}

func TestDatasetBindingConsistency(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*deploymentFixture)
		valid  bool
	}{
		{"matching nonempty catalogs", func(f *deploymentFixture) {}, true},
		{"catalog order is not identity", func(f *deploymentFixture) {
			f.nodes[0].StorageBindings[0], f.nodes[0].StorageBindings[1] = f.nodes[0].StorageBindings[1], f.nodes[0].StorageBindings[0]
		}, true},
		{"host credential paths are not credential equivalence", func(f *deploymentFixture) {
			f.nodes[0].StorageBindings[0].Storage.CredentialsFile = "/private/node-dataset.keys"
			f.nodes[0].StorageBindings[0].Storage.CAFile = "/private/node-dataset.ca"
		}, true},
		{"region mismatch", func(f *deploymentFixture) { f.nodes[0].StorageBindings[0].Storage.Region = "other-region" }, false},
		{"bucket mismatch", func(f *deploymentFixture) { f.nodes[0].StorageBindings[0].Storage.Bucket = "other-bucket" }, false},
		{"endpoint mismatch", func(f *deploymentFixture) {
			f.nodes[0].StorageBindings[0].Storage.Endpoint = "https://different.internal:19000"
		}, false},
		{"address pins mismatch", func(f *deploymentFixture) { f.nodes[0].StorageBindings[0].Storage.Addresses[0] = "127.0.0.3" }, false},
		{"readiness content mismatch", func(f *deploymentFixture) {
			f.nodes[0].StorageBindings[0].Storage.ReadinessSHA256 = strings.Repeat("c", 64)
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := fixture(t)
			f.controller.StorageBindings, f.nodes[0].StorageBindings = datasetBindings(), datasetBindings()
			f.controller.DefaultStorageBindingID = "dataset-a"
			test.change(&f)
			result := checkFixture(t, f)
			if test.valid {
				if !result.OK {
					t.Fatalf("coherent dataset binding was rejected: %+v", result)
				}
			} else {
				if result.OK || len(result.Problems) != 1 || result.Problems[0].Code != "storage_bindings_mismatch" {
					t.Fatalf("dataset mismatch did not reach cross-profile validation: %+v", result)
				}
			}
		})
	}
}
