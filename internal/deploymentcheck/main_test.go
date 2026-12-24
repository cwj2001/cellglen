package deploymentcheck_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwj2001/cellglen/internal/deploymentcheck"
)

func TestCoordinatedExamplesRequireExplicitExampleMode(t *testing.T) {
	opts := deploymentcheck.Options{
		Controller:               filepath.Join("..", "..", "docs", "examples", "controller.example.json"),
		Nodes:                    []string{filepath.Join("..", "..", "docs", "examples", "node.example.json")},
		Gateway:                  filepath.Join("..", "..", "docs", "examples", "gateway.example.json"),
		AllowExamplePlaceholders: true,
	}
	result := deploymentcheck.Check(opts)
	if !result.OK || result.Mode != "example" {
		t.Fatalf("example check failed: %+v", result)
	}
	for _, fact := range []string{"tls_material", "native_artifacts", "configured_path_permissions", "postgresql", "node_registration", "capacity_readiness", "saved_owner_incarnation"} {
		if !contains(result.NotChecked, fact) {
			t.Fatalf("missing unverified fact %q: %+v", fact, result)
		}
	}
	opts.AllowExamplePlaceholders = false
	strict := deploymentcheck.Check(opts)
	if strict.OK {
		t.Fatal("deployment mode accepted instructional placeholders")
	}
}

func TestManagementAllowanceDeploymentAndExamplePolicy(t *testing.T) {
	for _, mode := range []string{"deployment", "example"} {
		t.Run(mode, func(t *testing.T) {
			for _, role := range []string{"controller", "node", "gateway"} {
				t.Run(role, func(t *testing.T) {
					for _, policy := range []struct {
						name  string
						value string
						valid bool
					}{
						{"missing", "", true},
						{"zero", "0", true},
						{"negative", "-1", false},
						{"duration overflow", "9223372037", false},
						{"explicit test allowance", "2", true},
						{"independent positive policy", "7", true},
					} {
						t.Run(policy.name, func(t *testing.T) {
							opts := fixtureOptions(t, fixture(t))
							path := opts.Controller
							switch role {
							case "node":
								path = opts.Nodes[0]
							case "gateway":
								path = opts.Gateway
							}
							data, err := os.ReadFile(path)
							if err != nil {
								t.Fatal(err)
							}
							var fields map[string]json.RawMessage
							if err := json.Unmarshal(data, &fields); err != nil {
								t.Fatal(err)
							}
							if policy.value == "" {
								delete(fields, "managementBodyTimeoutSeconds")
							} else {
								fields["managementBodyTimeoutSeconds"] = json.RawMessage(policy.value)
							}
							data, err = json.Marshal(fields)
							if err != nil {
								t.Fatal(err)
							}
							if err := os.WriteFile(path, data, 0600); err != nil {
								t.Fatal(err)
							}
							opts.AllowExamplePlaceholders = mode == "example"
							result := deploymentcheck.Check(opts)
							wantOK := policy.valid
							if result.OK != wantOK || result.Mode != mode {
								t.Fatalf("wrong policy outcome: %+v", result)
							}
							if !wantOK && (len(result.Problems) != 1 || result.Problems[0] != (deploymentcheck.Problem{Role: role, Index: 0, Code: "invalid_fields"})) {
								t.Fatalf("allowance rejection was not sanitized field validation: %+v", result)
							}
							after, readErr := os.ReadFile(path)
							if readErr != nil || !bytes.Equal(data, after) {
								t.Fatal("checker changed supplied configuration")
							}
						})
					}
				})
			}
		})
	}
}
