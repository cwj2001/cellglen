#!/usr/bin/env python3
"""Offline Helm chart validation suite for deploy/helm/cellglen.

Validates Chart.yaml, .helmignore, values.yaml, values.schema.json, all
Kubernetes templates, rendered YAML manifests across multiple operator profiles,
strict Go struct JSON field parity, zero hardcoded secrets/private hostnames,
and CellGlen's real `cellglen config check` on rendered ConfigMap JSON files.

Run:
    python3 -m unittest discover -s validation -p 'test_helm_chart.py' -v
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART_DIR = ROOT / "deploy" / "helm" / "cellglen"
TEMPLATES_DIR = CHART_DIR / "templates"

EXPECTED_TEMPLATES = {
    "_helpers.tpl",
    "NOTES.txt",
    "controller-configmap.yaml",
    "controller-deployment.yaml",
    "controller-ingress.yaml",
    "controller-pdb.yaml",
    "controller-service.yaml",
    "gateway-configmap.yaml",
    "gateway-deployment.yaml",
    "gateway-ingress.yaml",
    "gateway-pdb.yaml",
    "gateway-service.yaml",
    "networkpolicy.yaml",
    "node-agent-configmap.yaml",
    "node-agent-daemonset.yaml",
    "node-agent-service.yaml",
    "serviceaccount.yaml",
    "servicemonitor.yaml",
}

# Embedded Go text/template renderer implementing the Helm/Sprig subset used by
# deploy/helm/cellglen so every template is parsed and rendered by Go's real
# text/template engine even when the `helm` CLI is not installed locally.
GO_HELM_RENDERER = r'''package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"text/template"
)

func deepEmpty(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.String, reflect.Slice, reflect.Map, reflect.Array:
		return rv.Len() == 0
	case reflect.Bool:
		return !rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return rv.Float() == 0
	}
	return false
}

func toInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		i, _ := x.Int64()
		return int(i)
	case string:
		i, _ := strconv.Atoi(x)
		return i
	default:
		return 0
	}
}

func renderYAML(v any, indent int) string {
	pad := strings.Repeat(" ", indent)
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	case string:
		b, _ := json.Marshal(x)
		return string(b)
	case []any:
		if len(x) == 0 {
			return "[]"
		}
		var lines []string
		for _, item := range x {
			switch item.(type) {
			case map[string]any, []any:
				sub := renderYAML(item, indent+2)
				subLines := strings.Split(sub, "\n")
				lines = append(lines, pad+"- "+strings.TrimLeft(subLines[0], " "))
				lines = append(lines, subLines[1:]...)
			default:
				lines = append(lines, pad+"- "+renderYAML(item, indent+2))
			}
		}
		return strings.Join(lines, "\n")
	case map[string]any:
		if len(x) == 0 {
			return "{}"
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var lines []string
		for _, k := range keys {
			val := x[k]
			keyOut := k
			if strings.ContainsAny(k, " :/#@*!&|>'\"{}[]") || k == "" {
				b, _ := json.Marshal(k)
				keyOut = string(b)
			}
			switch vt := val.(type) {
			case map[string]any:
				if len(vt) == 0 {
					lines = append(lines, pad+keyOut+": {}")
				} else {
					lines = append(lines, pad+keyOut+":")
					lines = append(lines, renderYAML(vt, indent+2))
				}
			case []any:
				if len(vt) == 0 {
					lines = append(lines, pad+keyOut+": []")
				} else {
					lines = append(lines, pad+keyOut+":")
					lines = append(lines, renderYAML(vt, indent+2))
				}
			default:
				lines = append(lines, pad+keyOut+": "+renderYAML(val, indent+2))
			}
		}
		return strings.Join(lines, "\n")
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func indentText(spaces int, s string) string {
	pad := strings.Repeat(" ", spaces)
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = pad + l
	}
	return strings.Join(lines, "\n")
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: render <templates-dir> <context-json>\n")
		os.Exit(2)
	}
	tplDir := os.Args[1]
	ctxRaw, err := os.ReadFile(os.Args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read context: %v\n", err)
		os.Exit(1)
	}
	dec := json.NewDecoder(bytes.NewReader(ctxRaw))
	dec.UseNumber()
	var ctx map[string]any
	if err := dec.Decode(&ctx); err != nil {
		fmt.Fprintf(os.Stderr, "decode context: %v\n", err)
		os.Exit(1)
	}

	var root *template.Template
	funcs := template.FuncMap{
		"default": func(d any, given ...any) any {
			if len(given) == 0 || deepEmpty(given[0]) {
				return d
			}
			return given[0]
		},
		"empty": deepEmpty,
		"contains": func(substr, s string) bool {
			return strings.Contains(s, substr)
		},
		"replace": func(old, newStr, s string) string {
			return strings.ReplaceAll(s, old, newStr)
		},
		"trimSuffix": func(suffix, s string) string {
			return strings.TrimSuffix(s, suffix)
		},
		"trunc": func(n int, s string) string {
			if len(s) <= n {
				return s
			}
			return s[:n]
		},
		"quote": func(v any) string {
			return strconv.Quote(fmt.Sprint(v))
		},
		"dir": func(p string) string {
			return path.Dir(p)
		},
		"int": toInt,
		"dict": func(values ...any) (map[string]any, error) {
			if len(values)%2 != 0 {
				return nil, fmt.Errorf("dict requires even args")
			}
			m := make(map[string]any, len(values)/2)
			for i := 0; i < len(values); i += 2 {
				m[fmt.Sprint(values[i])] = values[i+1]
			}
			return m, nil
		},
		"set": func(m map[string]any, k string, v any) map[string]any {
			m[k] = v
			return m
		},
		"list": func(v ...any) []any {
			if v == nil {
				return []any{}
			}
			return v
		},
		"append": func(l []any, v any) []any {
			return append(l, v)
		},
		"kindIs": func(target string, v any) bool {
			if v == nil {
				return target == "invalid"
			}
			return reflect.TypeOf(v).Kind().String() == target
		},
		"toYaml": func(v any) string {
			return renderYAML(v, 0)
		},
		"toJson": func(v any) (string, error) {
			b, err := json.Marshal(v)
			return string(b), err
		},
		"toPrettyJson": func(v any) (string, error) {
			b, err := json.MarshalIndent(v, "", "  ")
			return string(b), err
		},
		"fromJson": func(s string) (any, error) {
			d := json.NewDecoder(strings.NewReader(s))
			d.UseNumber()
			var out any
			if err := d.Decode(&out); err != nil {
				return nil, err
			}
			return out, nil
		},
		"indent": indentText,
		"nindent": func(spaces int, s string) string {
			return "\n" + indentText(spaces, s)
		},
		"sha256sum": func(s string) string {
			h := sha256.Sum256([]byte(s))
			return hex.EncodeToString(h[:])
		},
		"include": func(name string, data any) (string, error) {
			var buf bytes.Buffer
			if err := root.ExecuteTemplate(&buf, name, data); err != nil {
				return "", err
			}
			return buf.String(), nil
		},
	}

	root = template.New("root").Funcs(funcs)
	entries, err := os.ReadDir(tplDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "readdir: %v\n", err)
		os.Exit(1)
	}
	var yamlFiles []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		full := filepath.Join(tplDir, e.Name())
		b, err := os.ReadFile(full)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", e.Name(), err)
			os.Exit(1)
		}
		if _, err := root.New(e.Name()).Parse(string(b)); err != nil {
			fmt.Fprintf(os.Stderr, "parse %s: %v\n", e.Name(), err)
			os.Exit(1)
		}
		if strings.HasSuffix(e.Name(), ".yaml") {
			yamlFiles = append(yamlFiles, e.Name())
		}
	}
	sort.Strings(yamlFiles)

	out := map[string]string{}
	for _, name := range yamlFiles {
		var buf bytes.Buffer
		if err := root.ExecuteTemplate(&buf, name, ctx); err != nil {
			fmt.Fprintf(os.Stderr, "execute %s: %v\n", name, err)
			os.Exit(1)
		}
		out[name] = buf.String()
	}
	var notes bytes.Buffer
	if err := root.ExecuteTemplate(&notes, "NOTES.txt", ctx); err != nil {
		fmt.Fprintf(os.Stderr, "execute NOTES.txt: %v\n", err)
		os.Exit(1)
	}
	out["NOTES.txt"] = notes.String()

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "encode output: %v\n", err)
		os.Exit(1)
	}
}
'''


def deep_merge(base: dict, override: dict) -> dict:
    merged = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = deep_merge(merged[k], v)
        else:
            merged[k] = copy.deepcopy(v)
    return merged


def parse_go_struct_json_fields(go_file: Path, struct_name: str) -> set[str]:
    """Extract JSON field names from a Go struct definition."""
    text = go_file.read_text(encoding="utf-8")
    pattern = re.compile(rf"type\s+{re.escape(struct_name)}\s+struct\s*\{{(.*?)\n\}}", re.S)
    match = pattern.search(text)
    if not match:
        raise AssertionError(f"struct {struct_name} not found in {go_file}")
    body = match.group(1)
    fields: set[str] = set()
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        tag_match = re.search(r'`json:"([^"]+)"`', line)
        if tag_match:
            tag = tag_match.group(1).split(",")[0]
            if tag and tag != "-":
                fields.add(tag)
            continue
        # Exported Go fields without explicit json tags serialize under their Go names
        # (used by internal/checkpointstore/types.go Config).
        code_part = line.split("//", 1)[0].strip()
        if not code_part:
            continue
        tokens = code_part.split()
        if len(tokens) >= 2:
            # Handle grouped declarations like `Endpoint, Bucket, Region string`.
            names_part = code_part.rsplit(" ", 1)[0]
            for raw_name in names_part.split(","):
                name = raw_name.strip()
                if name and name[0].isupper() and re.match(r"^[A-Za-z0-9_]+$", name):
                    fields.add(name)
    return fields


class HelmChartValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.chart_meta = yaml.safe_load((CHART_DIR / "Chart.yaml").read_text(encoding="utf-8"))
        cls.default_values = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        cls.values_schema = json.loads((CHART_DIR / "values.schema.json").read_text(encoding="utf-8"))
        cls.tmp_dir = tempfile.TemporaryDirectory(prefix="cellglen-helm-test-")
        cls.renderer_bin: Path | None = None
        if shutil.which("go"):
            src = Path(cls.tmp_dir.name) / "render.go"
            bin_path = Path(cls.tmp_dir.name) / "render"
            src.write_text(GO_HELM_RENDERER, encoding="utf-8")
            proc = subprocess.run(
                ["go", "build", "-o", str(bin_path), str(src)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"failed to compile Go template renderer: {proc.stderr}")
            cls.renderer_bin = bin_path

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp_dir.cleanup()

    def render_chart(self, overrides: dict | None = None) -> tuple[list[dict], dict[str, str], str]:
        values = deep_merge(self.default_values, overrides or {})
        jsonschema.validate(instance=values, schema=self.values_schema)
        self.assertIsNotNone(self.renderer_bin, "go toolchain is required to render templates")

        ctx = {
            "Chart": {
                "Name": self.chart_meta["name"],
                "Version": self.chart_meta["version"],
                "AppVersion": self.chart_meta["appVersion"],
            },
            "Release": {
                "Name": "cellglen",
                "Namespace": "cellglen-system",
                "Service": "Helm",
            },
            "Values": values,
        }
        ctx_path = Path(self.tmp_dir.name) / "context.json"
        ctx_path.write_text(json.dumps(ctx), encoding="utf-8")
        proc = subprocess.run(
            [str(self.renderer_bin), str(TEMPLATES_DIR), str(ctx_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, f"template render failed:\n{proc.stderr}")
        rendered_files: dict[str, str] = json.loads(proc.stdout)
        notes = rendered_files.pop("NOTES.txt")

        docs: list[dict] = []
        for fname, content in sorted(rendered_files.items()):
            for doc in yaml.safe_load_all(content):
                if doc is not None:
                    self.assertIsInstance(doc, dict, f"non-object YAML document in {fname}")
                    docs.append(doc)
        return docs, rendered_files, notes

    def extract_configmap_json(self, docs: list[dict], suffix: str, key: str) -> dict:
        matches = [
            d for d in docs
            if d.get("kind") == "ConfigMap" and d.get("metadata", {}).get("name", "").endswith(suffix)
        ]
        self.assertEqual(len(matches), 1, f"expected 1 ConfigMap ending in {suffix}, got {len(matches)}")
        raw = matches[0]["data"][key]
        return json.loads(raw)

    def test_chart_metadata_and_layout(self) -> None:
        self.assertEqual(self.chart_meta["apiVersion"], "v2")
        self.assertEqual(self.chart_meta["name"], "cellglen")
        self.assertEqual(self.chart_meta["type"], "application")
        self.assertEqual(self.chart_meta["version"], "0.4.0-dev")
        self.assertEqual(self.chart_meta["appVersion"], "0.4.0-dev")
        self.assertTrue((CHART_DIR / ".helmignore").is_file())
        self.assertTrue((CHART_DIR / "README.md").is_file())

        actual_templates = {p.name for p in TEMPLATES_DIR.iterdir() if p.is_file()}
        self.assertEqual(actual_templates, EXPECTED_TEMPLATES)

    def test_values_schema_is_valid_and_rejects_bad_inputs(self) -> None:
        jsonschema.Draft7Validator.check_schema(self.values_schema)
        jsonschema.validate(instance=self.default_values, schema=self.values_schema)

        invalid_cases = [
            ("zero managementBodyTimeoutSeconds", {"controller": {"config": {"managementBodyTimeoutSeconds": 0}}}),
            ("invalid vmmHelper mode", {"nodeAgent": {"vmmHelper": {"mode": "sudo"}}}),
            ("invalid nftBackend", {"nodeAgent": {"vmmHelper": {"nftBackend": "iptables"}}}),
            ("invalid fcMemBackend", {"nodeAgent": {"fcMemBackend": "mmap"}}),
            ("envd port in publicAppPorts", {"cluster": {"publicAppPorts": [49983]}}),
            ("invalid postgres tlsPolicy", {"controller": {"postgres": {"tlsPolicy": "disable"}}}),
            ("short apiKeySha256", {"controller": {"apiKeySha256": "deadbeef"}}),
            ("invalid memoryPolicy", {"nodeAgent": {"nodeResources": {"memoryPolicy": "unlimited"}}}),
            ("invalid placementProfile", {"controller": {"config": {"placementProfile": "round-robin"}}}),
            ("replicated in-memory failover", {"controller": {"config": {"nodeFailover": {}}, "checkpointStore": {"enabled": True}}}),
            ("failover without checkpoints", {"controller": {"replicas": 1, "config": {"nodeFailover": {}}}}),
            ("nodeLeaseSeconds out of range", {"controller": {"config": {"nodeLeaseSeconds": 2}}}),
        ]
        for label, bad_override in invalid_cases:
            with self.subTest(case=label):
                candidate = deep_merge(self.default_values, bad_override)
                with self.assertRaises(jsonschema.ValidationError):
                    jsonschema.validate(instance=candidate, schema=self.values_schema)

    def test_zero_hardcoded_secrets_or_private_hosts(self) -> None:
        forbidden_patterns = [
            (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "embedded private key"),
            (r"postgres(?:ql)?://[^/\s'\"]+:[^@\s'\"]+@", "hardcoded PostgreSQL credential URI"),
            (r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", "private RFC1918 IP address"),
            (r"(?i)sk-[a-z0-9]{20,}", "hardcoded API token"),
        ]
        for path in sorted(CHART_DIR.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for pattern, desc in forbidden_patterns:
                with self.subTest(file=str(path.relative_to(CHART_DIR)), check=desc):
                    self.assertIsNone(re.search(pattern, text), f"found {desc} in {path}")

    def test_profile_default_ha_host_systemd(self) -> None:
        docs, _, notes = self.render_chart()
        kinds = {(d["kind"], d["metadata"]["name"]) for d in docs}
        self.assertIn(("ServiceAccount", "cellglen"), kinds)
        self.assertIn(("Deployment", "cellglen-controller"), kinds)
        self.assertIn(("Service", "cellglen-controller"), kinds)
        self.assertIn(("PodDisruptionBudget", "cellglen-controller"), kinds)
        self.assertIn(("ConfigMap", "cellglen-controller-config"), kinds)
        self.assertIn(("DaemonSet", "cellglen-node-agent"), kinds)
        self.assertIn(("Service", "cellglen-node-agent"), kinds)
        self.assertIn(("ConfigMap", "cellglen-node-agent-config"), kinds)
        # Optional resources disabled by default.
        self.assertFalse(any(name.endswith("-gateway") for _, name in kinds))
        self.assertFalse(any(kind == "Ingress" for kind, _ in kinds))
        self.assertFalse(any(kind == "ServiceMonitor" for kind, _ in kinds))
        self.assertFalse(any(kind == "NetworkPolicy" for kind, _ in kinds))

        controller = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        for field in ("nodeLabels", "burstPressure", "writeGuard", "nodeFailover", "phaseTrace"):
            self.assertNotIn(field, controller)

        # Controller probes, replicas, security context, CLI args, vault key env.
        ctrl_dep = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cellglen-controller")
        self.assertEqual(ctrl_dep["spec"]["replicas"], 2)
        ctrl_c = ctrl_dep["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(ctrl_c["args"], ["serve", "controller", "-config", "/var/run/cellglen/config/controller.json"])
        self.assertEqual(ctrl_c["livenessProbe"]["httpGet"]["path"], "/healthz")
        self.assertEqual(ctrl_c["livenessProbe"]["httpGet"]["scheme"], "HTTPS")
        self.assertEqual(ctrl_c["readinessProbe"]["httpGet"]["path"], "/readyz")
        self.assertEqual(ctrl_c["readinessProbe"]["httpGet"]["scheme"], "HTTPS")
        self.assertTrue(ctrl_dep["spec"]["template"]["spec"]["securityContext"]["runAsNonRoot"])
        env_map = {e["name"]: e["value"] for e in ctrl_c["env"]}
        self.assertEqual(env_map["CELLGLEN_SECRETS_KEY_FILE"], "/var/run/cellglen/private/secrets.key")

        # Node-agent DaemonSet in recommended unprivileged host-systemd mode.
        na_ds = next(d for d in docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "cellglen-node-agent")
        na_pod = na_ds["spec"]["template"]["spec"]
        self.assertEqual(na_pod["nodeSelector"], {"cellglen.io/kvm": "true"})
        self.assertEqual(na_pod["terminationGracePeriodSeconds"], 120)
        self.assertNotIn("hostPID", na_pod)
        self.assertNotIn("hostNetwork", na_pod)
        self.assertEqual(len(na_pod["containers"]), 1)
        na_c = na_pod["containers"][0]
        self.assertEqual(na_c["args"], ["serve", "node-agent", "-config", "/var/run/cellglen/config/node.json"])
        self.assertFalse(na_c["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(na_c["livenessProbe"]["tcpSocket"]["port"], "https")
        self.assertEqual(na_c["readinessProbe"]["tcpSocket"]["port"], "https")
        na_env = {e["name"]: e["value"] for e in na_c["env"]}
        self.assertEqual(na_env["CELLGLEN_VMM_HELPER_SOCKET"], "/run/cellglen/vmm-helper.sock")
        self.assertEqual(na_env["CELLGLEN_VMM_HELPER_NFT_BACKEND"], "netlink")
        self.assertEqual(na_env["CELLGLEN_FC_MEM_BACKEND"], "file")
        vols = {v["name"]: v for v in na_pod["volumes"]}
        self.assertEqual(vols["dev-kvm"]["hostPath"], {"path": "/dev/kvm", "type": "CharDevice"})
        self.assertEqual(vols["vmm-helper-socket"]["hostPath"], {"path": "/run/cellglen/vmm-helper.sock", "type": "Socket"})
        self.assertEqual(vols["vmm-state-dir"]["hostPath"]["path"], "/var/lib/cellglen-vmm")
        self.assertIn("WARNING: controller.apiKeySha256", notes)

    def test_profile_gateway_and_wildcard_ingress(self) -> None:
        docs, _, _ = self.render_chart({
            "cluster": {
                "sandboxDomain": "sandboxes.example.com",
                "publicAppPorts": [8080],
            },
            "gateway": {
                "enabled": True,
                "ingress": {
                    "enabled": True,
                    "className": "nginx",
                    "host": "sandbox.example.com",
                },
            },
            "nodeAgent": {
                "config": {
                    "httpPorts": [8080, 3000],
                },
            },
        })
        gw_dep = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cellglen-gateway")
        gw_c = gw_dep["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(gw_c["args"], ["serve", "gateway", "-config", "/var/run/cellglen/config/gateway.json"])
        self.assertEqual(gw_c["livenessProbe"]["httpGet"]["path"], "/healthz")
        self.assertEqual(gw_c["readinessProbe"]["httpGet"]["path"], "/healthz")

        gw_ing = next(d for d in docs if d["kind"] == "Ingress" and d["metadata"]["name"] == "cellglen-gateway")
        hosts = [r["host"] for r in gw_ing["spec"]["rules"]]
        self.assertEqual(hosts, ["sandbox.example.com", "*.sandboxes.example.com"])
        anns = gw_ing["metadata"]["annotations"]
        self.assertEqual(anns["nginx.ingress.kubernetes.io/backend-protocol"], "HTTPS")
        self.assertEqual(anns["nginx.ingress.kubernetes.io/proxy-http-version"], "1.1")
        self.assertEqual(anns["nginx.ingress.kubernetes.io/proxy-buffering"], "off")
        self.assertEqual(anns["nginx.ingress.kubernetes.io/upstream-vhost"], "$http_host")

        gw_cfg = self.extract_configmap_json(docs, "-gateway-config", "gateway.json")
        self.assertEqual(gw_cfg["sandboxDomain"], "sandboxes.example.com")
        self.assertEqual(gw_cfg["publicAppPorts"], [8080])
        na_cfg = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertEqual(na_cfg["dataGatewayIdentities"], ["data-gateway"])

    def test_profile_privileged_sidecar_vmm_helper(self) -> None:
        docs, _, notes = self.render_chart({
            "nodeAgent": {
                "fcMemBackend": "uffd",
                "vmmHelper": {
                    "mode": "sidecar",
                    "nftBackend": "netlink",
                    "warmPool": "16",
                },
            },
        })
        na_ds = next(d for d in docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "cellglen-node-agent")
        na_pod = na_ds["spec"]["template"]["spec"]
        self.assertTrue(na_pod["hostPID"])
        self.assertTrue(na_pod["hostNetwork"])
        self.assertEqual(na_pod["dnsPolicy"], "ClusterFirstWithHostNet")
        containers = {c["name"]: c for c in na_pod["containers"]}
        self.assertIn("vmm-helper", containers)
        helper_c = containers["vmm-helper"]
        self.assertTrue(helper_c["securityContext"]["privileged"])
        self.assertEqual(helper_c["args"], ["daemon", "--socket", "/run/cellglen/vmm-helper.sock"])
        helper_env = {e["name"]: e["value"] for e in helper_c["env"]}
        self.assertEqual(helper_env["CELLGLEN_VMM_HELPER_NFT_BACKEND"], "netlink")
        self.assertEqual(helper_env["CELLGLEN_VMM_HELPER_WARM_POOL"], "16")
        na_env = {e["name"]: e["value"] for e in containers["node-agent"]["env"]}
        self.assertEqual(na_env["CELLGLEN_FC_MEM_BACKEND"], "uffd")
        self.assertIn("SECURITY WARNING: nodeAgent.vmmHelper.mode is set to \"sidecar\"", notes)

    def test_profile_monitoring_and_networkpolicy(self) -> None:
        docs, _, notes = self.render_chart({
            "gateway": {"enabled": True},
            "controller": {
                "ingress": {"enabled": True, "className": "nginx", "host": "api.example.com"},
            },
            "monitoring": {
                "scrapeAnnotations": {"enabled": True},
                "serviceMonitor": {"enabled": True, "interval": "15s"},
            },
            "networkPolicy": {
                "enabled": True,
                "postgresCIDRs": ["192.0.2.10/32"],
            },
        })
        sm = next(d for d in docs if d["kind"] == "ServiceMonitor")
        self.assertEqual(sm["apiVersion"], "monitoring.coreos.com/v1")
        self.assertEqual(sm["spec"]["endpoints"][0]["path"], "/v1/diagnostics/nodes/node-a/metrics")
        self.assertEqual(sm["spec"]["endpoints"][0]["scheme"], "https")
        self.assertEqual(sm["spec"]["endpoints"][0]["interval"], "15s")

        ctrl_svc = next(d for d in docs if d["kind"] == "Service" and d["metadata"]["name"] == "cellglen-controller")
        self.assertEqual(ctrl_svc["metadata"]["annotations"]["prometheus.io/scrape"], "true")

        nps = {d["metadata"]["name"]: d for d in docs if d["kind"] == "NetworkPolicy"}
        self.assertEqual(set(nps.keys()), {"cellglen-controller", "cellglen-gateway", "cellglen-node-agent"})
        self.assertIn("OBSERVABILITY NOTE", notes)
        self.assertIn("Block /internal/*", notes)

    def test_profile_advanced_branches_disk_egress_directory_socket(self) -> None:
        docs, _, _ = self.render_chart({
            "controller": {
                "apiKeySha256": "b" * 64,
                "previousApiKeySha256": "c" * 64,
                "templateBuild": {
                    "enabled": True,
                    "backend": "firecracker",
                    "store": {
                        "s3": {
                            "enabled": True,
                            "endpoint": "https://s3.example.com",
                            "bucket": "cellglen-templates",
                            "region": "us-east-1",
                            "existingCredentialsSecret": "cellglen-tpl-s3",
                            "maxArchiveBytes": 2147483648,
                        },
                    },
                },
            },
            "nodeAgent": {
                "useKubeNodeNameAsId": True,
                "fcMemBackend": "auto",
                "tls": {
                    "hostTlsDir": "/etc/cellglen/node-tls",
                },
                "vmmHelper": {
                    "mode": "host-systemd",
                    "hostSocketType": "Directory",
                },
                "nodeResources": {
                    "disk": {
                        "enabled": True,
                        "root": "/var/lib/cellglen",
                        "poolBytes": 21474836480,
                        "headroomBytes": 4294967296,
                        "recoveryReserveBytes": 1073741824,
                        "inodePool": 500000,
                        "headroomInodes": 100000,
                        "recoveryReserveInodes": 50000,
                        "maxSandboxDiskBytes": 2147483648,
                        "maxSandboxInodes": 131072,
                        "perSandboxHostInodes": 64,
                        "cacheBudgetBytes": 4294967296,
                        "cacheBudgetInodes": 50000,
                    },
                },
                "egressBroker": {
                    "enabled": True,
                    "maxInFlightPerSlot": 32,
                    "upstreamTimeoutSeconds": 45,
                },
            },
        })
        na_ds = next(d for d in docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "cellglen-node-agent")
        na_pod = na_ds["spec"]["template"]["spec"]
        vols = {v["name"]: v for v in na_pod["volumes"]}
        self.assertEqual(vols["vmm-helper-socket"]["hostPath"], {"path": "/run/cellglen", "type": "Directory"})
        self.assertEqual(vols["node-tls-raw"]["hostPath"], {"path": "/etc/cellglen/node-tls", "type": "Directory"})
        init_env = {e["name"]: e["valueFrom"]["fieldRef"]["fieldPath"] for e in na_pod["initContainers"][0]["env"]}
        self.assertEqual(init_env["KUBE_NODE_NAME"], "spec.nodeName")

        ctrl_cfg = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        self.assertEqual(ctrl_cfg["previousApiKeySha256"], "c" * 64)
        self.assertEqual(ctrl_cfg["templateBuild"]["store"]["s3"]["Bucket"], "cellglen-templates")

        na_cfg = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        disk_fields = parse_go_struct_json_fields(ROOT / "internal/worker/disk_quota.go", "DiskQuotaConfig")
        eb_fields = parse_go_struct_json_fields(ROOT / "internal/egressbroker/config.go", "Config")
        self.assertTrue(set(na_cfg["nodeResources"]["disk"]).issubset(disk_fields))
        self.assertTrue(set(na_cfg["egressBroker"]).issubset(eb_fields))

    def test_config_json_go_struct_parity_and_real_config_check(self) -> None:
        # Verify rendered JSON keys against real Go structs across a rich profile.
        sha256_valid = "a" * 64
        rich_overrides = {
            "cluster": {
                "id": "prod-cluster",
                "sandboxDomain": "sandboxes.example.com",
                "publicAppPorts": [8080],
            },
            "controller": {
                "apiKeySha256": sha256_valid,
                "replicas": 1,
                "config": {
                    "placementProfile": "capacity-v1",
                    "nodeLabels": {"node-a": {"zone": "east"}},
                    "burstPressure": {},
                    "writeGuard": {"maxConcurrentWrites": 4},
                    "nodeFailover": {"maxConcurrentRelocations": 2},
                    "phaseTrace": True,
                },
                "checkpointStore": {
                    "enabled": True,
                    "endpoint": "https://s3.example.com",
                    "bucket": "cellglen-checkpoints",
                    "region": "us-east-1",
                    "prefix": "prod",
                    "existingCredentialsSecret": "cellglen-s3-creds",
                    "maxArchiveBytes": 1073741824,
                },
                "templateBuild": {
                    "enabled": True,
                    "backend": "firecracker",
                    "store": {
                        "localDir": "/var/lib/cellglen/template-bundles",
                    },
                },
            },
            "gateway": {
                "enabled": True,
                "nodes": [
                    {
                        "id": "node-a",
                        "identity": "node-a",
                        "incarnation": "inc-20261219-001",
                        "url": "https://node-a.cellglen.example.test:9443",
                    }
                ],
            },
            "nodeAgent": {
                "config": {
                    "httpPorts": [8080],
                },
                "nodeResources": {
                    "startupOverflow": {"enabled": True, "mode": "queue", "maxQueued": 64, "maxWaitSeconds": 20},
                    "runtimeCPU": {"enabled": True, "root": "/sys/fs/cgroup/cellglen-workload", "quotaUS": 100000, "periodUS": 100000, "weight": 100},
                },
                "checkpointStore": {
                    "enabled": True,
                    "endpoint": "https://s3.example.com",
                    "bucket": "cellglen-checkpoints",
                    "region": "us-east-1",
                    "prefix": "prod",
                    "existingCredentialsSecret": "cellglen-s3-creds",
                    "maxArchiveBytes": 1073741824,
                },
                "templateStore": {
                    "enabled": True,
                    "localDir": "/var/lib/cellglen/template-bundles",
                    "cacheDir": "/var/lib/cellglen/node/template-cache",
                },
            },
        }
        docs, _, _ = self.render_chart(rich_overrides)
        ctrl_cfg = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        gw_cfg = self.extract_configmap_json(docs, "-gateway-config", "gateway.json")
        na_cfg = self.extract_configmap_json(docs, "-node-agent-config", "node.json")

        for key, value in rich_overrides["controller"]["config"].items():
            self.assertEqual(ctrl_cfg[key], value)
        controller = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cellglen-controller")
        self.assertEqual(controller["spec"]["strategy"]["type"], "Recreate")

        server_fields = parse_go_struct_json_fields(ROOT / "internal/server/config.go", "Config")
        gateway_fields = parse_go_struct_json_fields(ROOT / "internal/datagateway/config.go", "Config")
        node_fields = parse_go_struct_json_fields(ROOT / "internal/nodeagent/config.go", "Config")
        worker_fields = parse_go_struct_json_fields(ROOT / "internal/worker/config.go", "Config")
        res_fields = parse_go_struct_json_fields(ROOT / "internal/worker/resources.go", "NodeResourceConfig")
        cs_fields = parse_go_struct_json_fields(ROOT / "internal/checkpointstore/types.go", "Config")
        tb_fields = parse_go_struct_json_fields(ROOT / "internal/templatebuild/types.go", "Config")
        tb_fc_fields = parse_go_struct_json_fields(ROOT / "internal/templatebuild/types.go", "FirecrackerBuildConfig")
        tb_store_fields = parse_go_struct_json_fields(ROOT / "internal/templatebuild/types.go", "StoreConfig")

        self.assertTrue(set(ctrl_cfg.keys()).issubset(server_fields), f"unknown controller keys: {set(ctrl_cfg) - server_fields}")
        self.assertTrue(set(gw_cfg.keys()).issubset(gateway_fields), f"unknown gateway keys: {set(gw_cfg) - gateway_fields}")
        self.assertTrue(set(na_cfg.keys()).issubset(node_fields), f"unknown node keys: {set(na_cfg) - node_fields}")
        self.assertTrue(set(ctrl_cfg["worker"]).issubset(worker_fields))
        self.assertTrue(set(na_cfg["worker"]).issubset(worker_fields))
        self.assertTrue(set(na_cfg["nodeResources"]).issubset(res_fields))
        self.assertTrue(set(ctrl_cfg["checkpointStore"]).issubset(cs_fields))
        self.assertTrue(set(na_cfg["checkpointStore"]).issubset(cs_fields))
        self.assertTrue(set(ctrl_cfg["templateBuild"]).issubset(tb_fields))
        self.assertTrue(set(ctrl_cfg["templateBuild"]["firecracker"]).issubset(tb_fc_fields))
        self.assertTrue(set(ctrl_cfg["templateBuild"]["store"]).issubset(tb_store_fields))
        self.assertTrue(set(na_cfg["templateStore"]).issubset(tb_store_fields))

        # Run CellGlen's real `cellglen config check` against the rendered JSONs.
        if shutil.which("go"):
            with tempfile.TemporaryDirectory(prefix="cellglen-cfgcheck-") as d:
                dpath = Path(d)
                os.chmod(dpath, 0o700)
                c_path = dpath / "controller.json"
                n_path = dpath / "node.json"
                g_path = dpath / "gateway.json"
                for p, payload in ((c_path, ctrl_cfg), (n_path, na_cfg), (g_path, gw_cfg)):
                    p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                    os.chmod(p, 0o600)
                proc = subprocess.run(
                    [
                        "go", "run", "./cmd/cellglen", "config", "check",
                        "--controller", str(c_path),
                        "--node", str(n_path),
                        "--gateway", str(g_path),
                        "-o", "json",
                    ],
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(proc.returncode, 0, f"cellglen config check failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
                result = json.loads(proc.stdout)
                self.assertTrue(result["data"]["ok"], f"config check reported problems: {result}")

            # Also verify default profile passes with --allow-example-placeholders.
            def_docs, _, _ = self.render_chart({"gateway": {"enabled": True}})
            with tempfile.TemporaryDirectory(prefix="cellglen-cfgcheck-default-") as d:
                dpath = Path(d)
                os.chmod(dpath, 0o700)
                c_path = dpath / "controller.json"
                n_path = dpath / "node.json"
                g_path = dpath / "gateway.json"
                for p, suffix, key in (
                    (c_path, "-controller-config", "controller.json"),
                    (n_path, "-node-agent-config", "node.json"),
                    (g_path, "-gateway-config", "gateway.json"),
                ):
                    p.write_text(json.dumps(self.extract_configmap_json(def_docs, suffix, key), indent=2), encoding="utf-8")
                    os.chmod(p, 0o600)
                proc = subprocess.run(
                    [
                        "go", "run", "./cmd/cellglen", "config", "check",
                        "--controller", str(c_path),
                        "--node", str(n_path),
                        "--gateway", str(g_path),
                        "--allow-example-placeholders",
                        "-o", "json",
                    ],
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(proc.returncode, 0, f"default config check failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
                result = json.loads(proc.stdout)
                self.assertTrue(result["data"]["ok"], f"default config check reported problems: {result}")

    def test_helm_cli_when_installed(self) -> None:
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm CLI not installed in environment; covered by Go text/template renderer")
        lint = subprocess.run([helm, "lint", str(CHART_DIR)], capture_output=True, text=True, timeout=60)
        self.assertEqual(lint.returncode, 0, f"helm lint failed:\n{lint.stdout}\n{lint.stderr}")
        tpl = subprocess.run([helm, "template", "cellglen", str(CHART_DIR)], capture_output=True, text=True, timeout=60)
        self.assertEqual(tpl.returncode, 0, f"helm template failed:\n{tpl.stderr}")
        docs = [d for d in yaml.safe_load_all(tpl.stdout) if d is not None]
        self.assertGreater(len(docs), 0)


if __name__ == "__main__":
    unittest.main()
