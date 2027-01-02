package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/server"
)

func hasPassingDensityCheck(res doctorResult) bool {
	return slices.ContainsFunc(res.Checks, func(c doctorCheck) bool {
		return c.Name == "nested_kvm_density" && c.Status == "pass" && !c.Required
	})
}

func TestControllerDoctorRejectsDuplicateTemplateAliases(t *testing.T) {
	const path = "/install/config/controller.json"
	for _, tc := range []struct{ name, aliases string }{
		{"duplicate field", `"templateAliases":null,"templateAlias\u0065s":{"base":"test"}`},
		{"duplicate key", `"templateAliases":{"base":"one","b\u0061se":"two"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := doctorEnv{
				readFile: func(name string) ([]byte, error) {
					if name != path {
						t.Fatalf("unexpected probe: %s", name)
					}
					return []byte(`{"dataDir":"/install/data",` + tc.aliases + `}`), nil
				},
				lstat: func(name string) (fileMeta, error) {
					t.Fatalf("invalid configuration reached a filesystem probe: %s", name)
					return fileMeta{}, os.ErrNotExist
				},
			}
			result := executeControllerDoctor("/install", path, "cellglen-controller.service", env)
			if len(result.Checks) != 1 || result.Checks[0].Name != "controller_config" ||
				result.Checks[0].Status != "fail" || !result.Checks[0].Required ||
				!strings.Contains(result.Checks[0].Detail, "failed strict JSON decode") {
				t.Fatalf("doctor did not reject duplicate aliases at decode: %+v", result.Checks)
			}
		})
	}
}

func TestDoctorNestedKVMDensity(t *testing.T) {
	const nested = "processor : 0\nflags\t: fpu vmx\thypervisor sse\n"
	for _, tc := range []struct {
		name         string
		maxInstances int
		cpuinfo      string
		readErr      error
		want         string
	}{
		{"bare metal", 2000, "model name : hypervisor\nflags : fpu vmx not_hypervisor\n", nil, "pass"},
		{"nested at limit", 900, nested, nil, "pass"},
		{"nested above limit", 1500, nested, nil, "warn"},
		{"unreadable cpuinfo", 1500, "", os.ErrPermission, "warn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := doctorEnv{readFile: func(path string) ([]byte, error) {
				if path != "/proc/cpuinfo" {
					t.Fatalf("unexpected probe: %s", path)
				}
				return []byte(tc.cpuinfo), tc.readErr
			}}
			check := checkDoctorNestedKVMDensity(tc.maxInstances, env)
			if check.Name != "nested_kvm_density" || check.Status != tc.want || check.Required {
				t.Fatalf("want non-required %s, got %+v", tc.want, check)
			}
			if tc.want == "warn" && tc.readErr == nil {
				if !strings.Contains(check.Detail, "shadow-EPT/VMCS") || !strings.Contains(check.Fix, "maxInstances <= 900") || !strings.Contains(check.Fix, "bare-metal") {
					t.Fatalf("missing density risk or recommendation: %+v", check)
				}
			}
		})
	}
}

func TestDoctorRejectsRemoteControllerExecutionTuning(t *testing.T) {
	for _, topology := range []struct{ name, field string }{
		{"static", `"nodes":[{}]`},
		{"registry", `"nodeRegistry":{"enabled":true}`},
	} {
		t.Run(topology.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config", "controller.json")
			for _, tc := range []struct{ field, value string }{
				{"standbyPool", "null"},
				{"tieredDemotion", "null"},
				{"balloonReclaim", "null"},
				{"enableRangeUffdRestore", "false"},
				{"enableRangeUffdRestore", "null"},
			} {
				t.Run(tc.field+"="+tc.value, func(t *testing.T) {
					raw := []byte(`{"clusterId":"test","controllerIdentity":"controller","tls":{},` +
						topology.field + `,"` + tc.field + `":` + tc.value + `}`)
					env := doctorEnv{
						lstat: func(string) (fileMeta, error) { return fileMeta{}, nil },
						readFile: func(p string) ([]byte, error) {
							if p == path {
								return raw, nil
							}
							return nil, os.ErrNotExist
						},
					}
					res := executeDoctor(doctorOptions{dir: dir}, env)
					want := path + " failed field validation: configure " + tc.field + " on each remote execution node"
					if res.OK || res.Role != "controller" || len(res.Checks) != 1 {
						t.Fatalf("expected controller config rejection: %+v", res)
					}
					if got := res.Checks[0]; got.Name != "controller_config" || got.Status != "fail" || !got.Required || got.Detail != want {
						t.Fatalf("wanted %q, got %+v", want, got)
					}
				})
			}
		})
	}
}

func TestDoctorSandboxdDoesNotProbeUsingRemoteExecutionTuning(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "local")
	var out, diag bytes.Buffer
	if code := Run(t.Context(), []string{"init", "--dir", dir, "--memory-pool-mb", "4096"}, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("init failed: %s %s", out.String(), diag.String())
	}
	env, _, files, _ := healthyDoctorEnv(t, dir)
	path := filepath.Join(dir, "config", "sandboxd.json")
	delete(files, filepath.Join(dir, "config", "vmm-helper.json"))
	var cfg server.Config
	if err := json.Unmarshal(files[path], &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Worker.Home = filepath.Join(dir, "candidate-home")
	base, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, topology := range []struct{ name, field string }{
		{"static", `"nodes":[{}]`},
		{"registry", `"nodeRegistry":{"enabled":true}`},
	} {
		t.Run(topology.name, func(t *testing.T) {
			for _, tc := range []struct{ field, value, code string }{
				{"standbyPool", "null", "invalid_fields"},
				{"tieredDemotion", "null", "invalid_fields"},
				{"balloonReclaim", "null", "invalid_fields"},
				{"enableRangeUffdRestore", "false", "invalid_fields"},
				{"enableRangeUffdRestore", "null", "invalid_input"},
			} {
				t.Run(tc.field+"="+tc.value, func(t *testing.T) {
					raw := append([]byte(`{`+topology.field+`,"`+tc.field+`":`+tc.value+`,`), base[1:]...)
					files[path] = raw
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
					var probed string
					env.probeReflink = func(p string) error {
						probed = p
						return nil
					}
					res := executeDoctor(doctorOptions{dir: dir, helperConfig: "/etc/cellglen/vmm-helper.json"}, env)
					want := path + " failed deployment check (controller:" + tc.code + ")"
					if res.OK || res.Role != "local" || !slices.ContainsFunc(res.Checks, func(c doctorCheck) bool {
						return c.Name == "deployment_config" && c.Status == "fail" && c.Required && c.Detail == want
					}) {
						t.Fatalf("wanted %q, got %+v", want, res)
					}
					if probed != filepath.Join(dir, "home") {
						t.Fatalf("used home from rejected sandboxd.json: %q", probed)
					}
				})
			}
		})
	}
}

func TestDoctorSudoProbeInterfaces(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		readErr error
		want    string
	}{
		{"disabled lowercase", "Set probe_interfaces false\n", nil, "pass"},
		{"disabled set case-insensitive boolean aliases", "  set  probe_interfaces   OFF \n", nil, "pass"},
		{"disabled with inline comment", "Set probe_interfaces false # avoid getifaddrs scan\n", nil, "pass"},
		{"false then inline-commented true warns", "Set probe_interfaces false\nSet probe_interfaces true # override\n", nil, "warn"},
		{"multiline continuation false", "Set probe_interfaces \\\n    false\n", nil, "pass"},
		{"multiline continuation true warns", "Set probe_interfaces false\nSet probe_interfaces \\\n    true\n", nil, "warn"},
		{"comment with trailing backslash does not eat next directive", "# comment \\\nSet probe_interfaces false\n", nil, "pass"},
		{"disabled numeric zero", "Set probe_interfaces 0\n", nil, "pass"},
		{"disabled no", "Set probe_interfaces no\n", nil, "pass"},
		{"uppercase variable name rejected by sudo", "Set PROBE_INTERFACES false\n", nil, "warn"},
		{"trailing garbage rejected", "Set probe_interfaces false extra\n", nil, "warn"},
		{"last directive wins false", "Set probe_interfaces true\nSet probe_interfaces false\n", nil, "pass"},
		{"last directive wins true", "Set probe_interfaces false\nSet probe_interfaces true\n", nil, "warn"},
		{"CRLF file", "Path askpass /bin/true\r\nSet probe_interfaces false\r\n", nil, "pass"},
		{"commented out only", "#Set probe_interfaces false\n", nil, "warn"},
		{"missing file", "", os.ErrNotExist, "warn"},
		{"permission denied", "", os.ErrPermission, "warn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := doctorEnv{readFile: func(path string) ([]byte, error) {
				if path != "/etc/sudo.conf" {
					t.Fatalf("unexpected probe: %s", path)
				}
				return []byte(tc.content), tc.readErr
			}}
			check := checkDoctorSudoProbeInterfaces("sudo cellglen host setup --dir /srv/cellglen", env)
			if check.Name != "sudo_probe_interfaces" || check.Status != tc.want || check.Required {
				t.Fatalf("want non-required %s, got %+v", tc.want, check)
			}
		})
	}
}
