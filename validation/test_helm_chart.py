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

import base64
import copy
import gzip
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
PROFILES = ROOT / "internal" / "deploymentcheck" / "testdata" / "helm"
KUBE_VERSION = "1.29.0"
REMOTE_TEMPLATE_BUILDER = {
    "endpoints": ["https://builder-a.example.test", "https://builder-b.example.test:8443/"],
    "tls": {
        "caFile": "/run/cellglen-runtime/private/tls/ca.crt",
        "certFile": "/run/cellglen-runtime/private/tls/tls.crt",
        "keyFile": "/run/cellglen-runtime/private/tls/tls.key",
        "controllerIdentity": "controller",
        "builderIdentity": "builder",
    },
}


def deep_merge(base: dict, override: dict) -> dict:
    merged = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = deep_merge(merged[k], v)
        else:
            merged[k] = copy.deepcopy(v)
    return merged


def helm_profile(name: str) -> dict:
    profile = yaml.safe_load((PROFILES / name).read_text(encoding="utf-8"))
    # Supply the site's KVM address inventory alongside the runtime profile.
    if profile.get("networkPolicy", {}).get("enabled"):
        profile["networkPolicy"].setdefault("nodeCIDRs", ["192.0.2.7/32"])
    return profile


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


class HelmChartTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.chart_meta = yaml.safe_load((CHART_DIR / "Chart.yaml").read_text(encoding="utf-8"))
        cls.default_values = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        cls.values_schema = json.loads((CHART_DIR / "values.schema.json").read_text(encoding="utf-8"))

    def helm_template(
        self, overrides: dict | None = None, kube_version: str = KUBE_VERSION, *, chart_dir: Path = CHART_DIR,
    ) -> subprocess.CompletedProcess[str]:
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("Helm 3 required to render chart")
        # Exercise Helm's own merge rules, schema validation and Sprig functions.
        return subprocess.run(
            [helm, "template", "cellglen", str(chart_dir), "--namespace", "cellglen-system",
             "--kube-version", kube_version, "-f", "-"],
            input=json.dumps(overrides or {}),
            capture_output=True,
            text=True,
            timeout=30,
        )

    def render_chart(self, overrides: dict | None = None, *, chart_dir: Path = CHART_DIR) -> list[dict]:
        proc = self.helm_template(overrides, chart_dir=chart_dir)
        self.assertEqual(proc.returncode, 0, f"template render failed:\n{proc.stderr}")
        return [doc for doc in yaml.safe_load_all(proc.stdout) if doc is not None]

    def extract_configmap_json(self, docs: list[dict], suffix: str, key: str) -> dict:
        matches = [
            d for d in docs
            if d.get("kind") == "ConfigMap" and d.get("metadata", {}).get("name", "").endswith(suffix)
        ]
        self.assertEqual(len(matches), 1, f"expected 1 ConfigMap ending in {suffix}, got {len(matches)}")
        raw = matches[0]["data"][key]
        return json.loads(raw)


class HelmChartValidationTests(HelmChartTestCase):
    def test_chart_metadata_and_layout(self) -> None:
        self.assertEqual(self.chart_meta["apiVersion"], "v2")
        self.assertEqual(self.chart_meta["name"], "cellglen")
        self.assertEqual(self.chart_meta["type"], "application")
        self.assertEqual(self.chart_meta["version"], self.chart_meta["appVersion"])
        self.assertTrue((CHART_DIR / ".helmignore").is_file())
        self.assertTrue((CHART_DIR / "README.md").is_file())

    def test_values_schema_is_valid_and_rejects_bad_inputs(self) -> None:
        jsonschema.Draft7Validator.check_schema(self.values_schema)
        validator = jsonschema.Draft7Validator(self.values_schema)
        validator.validate(self.default_values)
        for path in sorted(PROFILES.glob("*.yaml")):
            with self.subTest(profile=path.name):
                validator.validate(deep_merge(self.default_values, helm_profile(path.name)))

        invalid_cases = [
            ("zero managementBodyTimeoutSeconds", {"controller": {"config": {"managementBodyTimeoutSeconds": 0}}}),
            ("invalid vmmHelper mode", {"nodeAgent": {"vmmHelper": {"mode": "sudo"}}}),
            ("node address without prefix", {"networkPolicy": {"nodeCIDRs": ["192.0.2.1"]}}),
            ("invalid node prefix", {"networkPolicy": {"nodeCIDRs": ["192.0.2.1/33"]}}),
            ("empty host peer", {"networkPolicy": {"enabled": True, "nodeCIDRs": [""]}}),
            ("invalid node address", {"networkPolicy": {"nodeCIDRs": ["256.0.2.1/32"]}}),
            ("invalid IPv6 prefix", {"networkPolicy": {"nodeCIDRs": ["2001:db8::/129"]}}),
            ("privileged agent", {"nodeAgent": {"securityContext": {"privileged": True}}}),
            ("root agent", {"nodeAgent": {"podSecurityContext": {"runAsUser": 0}}}),
            ("noncanonical socket", {"nodeAgent": {"vmmHelper": {"socketPath": "/run/../helper.sock"}}}),
            ("relative netns path", {"nodeAgent": {"hostPaths": {"netnsDir": "run/netns"}}}),
            ("misspelled tmp limit", {"nodeAgent": {"tmpDir": {"size": "2Gi"}}}),
            ("invalid metrics digest", {"controller": {"config": {"metricsApiKeySha256": "bad"}}}),
            ("noncanonical metrics file", {"controller": {"config": {"metricsTokenFile": "/run/../metrics"}}}),
            ("invalid compressed IPv6", {"networkPolicy": {"nodeCIDRs": ["2001:::db8/64"]}}),
            ("multiple IPv6 prefixes", {"networkPolicy": {"nodeCIDRs": ["2001:db8::/64/64"]}}),
            ("invalid netBackend", {"nodeAgent": {"vmmHelper": {"netBackend": "auto"}}}),
            ("string broker switch", {"nodeAgent": {"vmmHelper": {"allowCredentialBroker": "false"}}}),
            ("string KSM switch", {"nodeAgent": {"vmmHelper": {"jailerMemoryMerge": "true"}}}),
            ("negative warm pool", {"nodeAgent": {"vmmHelper": {"warmPool": -1}}}),
            ("invalid warm pool", {"nodeAgent": {"vmmHelper": {"warmPool": "many"}}}),
            ("misspelled helper key", {"nodeAgent": {"vmmHelper": {"jailPath": "/opt/jailer"}}}),
            ("KSM on worker", {"nodeAgent": {"worker": {"jailerMemoryMerge": True}}}),
            ("invalid sharedMemfd", {"nodeAgent": {"worker": {"sharedMemfd": True}}}),
            ("invalid controller sharedMemfd", {"controller": {"workerProfile": {"sharedMemfd": "always"}}}),
            ("string uffdHotset", {"nodeAgent": {"worker": {"uffdHotset": "off"}}}),
            ("invalid nftBackend", {"nodeAgent": {"vmmHelper": {"nftBackend": "iptables"}}}),
            ("string node phaseTrace", {"nodeAgent": {"config": {"phaseTrace": "false"}}}),
            ("negative template cache limit", {"nodeAgent": {"config": {"templateCacheMaxBytes": -1}}}),
            ("fractional template cache limit", {"nodeAgent": {"config": {"templateCacheMaxBytes": 1.5}}}),
            ("string template cache limit", {"nodeAgent": {"config": {"templateCacheMaxBytes": "1024"}}}),
            ("empty Firecracker workDir", {"controller": {"templateBuild": {"backend": "firecracker", "workDir": ""}}}),
            ("non-object helper egress", {"nodeAgent": {"vmmHelper": {"egress": []}}}),
            ("truncated egress port range", {"nodeAgent": {"vmmHelper": {"egress": {
                "version": 1, "mode": "allowlist", "rules": [
                    {"cidr": "198.51.100.0/24", "protocol": "tcp", "ports": [[443]]},
                ],
            }}}}),
            ("non-boolean egress IPv6", {"nodeAgent": {"vmmHelper": {
                "egress": {"version": 1, "mode": "deny", "ipv6": {"enabled": 1}},
            }}}),
            ("helper egress allowCredentialBroker must stay top-level", {"nodeAgent": {"vmmHelper": {
                "egress": {"version": 1, "mode": "deny", "allowCredentialBroker": True},
            }}}),
            ("non-boolean controller broker authority", {"controller": {"config": {
                "egress": {"version": 1, "mode": "deny", "allowCredentialBroker": 1},
            }}}),
            ("relative spawn capability key path", {"controller": {"config": {"spawnCapabilityKeyFile": "key"}}}),
            ("invalid previous spawn Secret key", {"controller": {"spawnCapabilityKey": {"previousKey": "key/old"}}}),
            ("non-string routed IPv6 prefix", {"nodeAgent": {"vmmHelper": {
                "networkIPv6": {"guestPrefix": 48, "uplinkPrefix": "2001:db8:200::/112"},
            }}}),
            ("zero domain set capacity", {"nodeAgent": {"vmmHelper": {"maxDomainSetElements": 0}}}),
            ("oversized domain set", {"nodeAgent": {"vmmHelper": {"maxDomainSetElements": 1025}}}),
            ("incomplete egress audit", {"nodeAgent": {"vmmHelper": {"egressAudit": {"group": 43}}}}),
            ("string egress audit rate", {"nodeAgent": {"vmmHelper": {
                "egressAudit": {"group": 43, "deniedEventsPerSecond": "50"},
            }}}),
            ("non-object helper sidecar", {"nodeAgent": {"vmmHelper": {"sidecar": True}}}),
            ("numeric helper image tag", {"nodeAgent": {"vmmHelper": {"sidecar": {"image": {"tag": 8}}}}}),
            ("boolean helper resource quantity", {"nodeAgent": {"vmmHelper": {
                "sidecar": {"resources": {"requests": {"cpu": True}}},
            }}}),
            ("non-list controller peers", {"networkPolicy": {"controllerIngressFrom": {"podSelector": {}}}}),
            ("empty metrics peer", {"networkPolicy": {"metricsIngressFrom": [{}]}}),
            ("invalid metrics CIDR", {"networkPolicy": {"metricsIngressFrom": [{"ipBlock": {"cidr": "bad"}}]}}),
            ("misspelled policy key", {"networkPolicy": {"metricIngressFrom": []}}),
            ("numeric controller selector label", {"networkPolicy": {
                "controllerIngressFrom": [{"podSelector": {"matchLabels": {"app": 123}}}],
            }}),
            ("empty gateway peer", {"networkPolicy": {"gatewayIngressFrom": [{}]}}),
            ("conflicting gateway peer selectors", {"networkPolicy": {"gatewayIngressFrom": [
                {"ipBlock": {"cidr": "203.0.113.0/24"}, "namespaceSelector": {}},
            ]}}),
            ("non-list gateway CIDR exclusions", {"networkPolicy": {"gatewayIngressFrom": [
                {"ipBlock": {"cidr": "203.0.113.0/24", "except": "203.0.113.7/32"}},
            ]}}),
            ("invalid memBackend", {"nodeAgent": {"worker": {"memBackend": "mmap"}}}),
            ("envd port in publicAppPorts", {"cluster": {"publicAppPorts": [49983]}}),
            ("invalid postgres tlsPolicy", {"controller": {"postgres": {"tlsPolicy": "disable"}}}),
            ("short apiKeySha256", {"controller": {"apiKeySha256": "deadbeef"}}),
            ("invalid memoryPolicy", {"nodeAgent": {"nodeResources": {"memoryPolicy": "unlimited"}}}),
            ("invalid placementProfile", {"controller": {"config": {"placementProfile": "round-robin"}}}),
            ("replicated SQLite", {"controller": {"postgres": {"enabled": False}, "nodes": [], "replicas": 2}}),
            ("failover without checkpoints", {"controller": {"replicas": 1, "config": {"nodeFailover": {}}}}),
            ("nodeLeaseSeconds out of range", {"controller": {"config": {"nodeLeaseSeconds": 2}}}),
            ("scheduled GC without checkpoint store", {"controller": {"config": {"checkpointGC": {"enabled": True}}}}),
            ("out-of-range GC concurrency", {"controller": {"config": {"checkpointGC": {"concurrency": 65}}}}),
            ("zero GC concurrency", {"controller": {"config": {"checkpointGC": {"concurrency": 0}}}}),
            ("misspelled GC option", {"controller": {"config": {"checkpointGC": {"leaseDurtion": "5m"}}}}),
            ("invalid GC duration", {"controller": {"config": {"checkpointGC": {"interval": "every hour"}}}}),
            ("negative demotion duration", {"nodeAgent": {"config": {"tieredDemotion": {"sweepInterval": "-1s"}}}}),
            ("invalid balloon duration", {"nodeAgent": {"config": {"balloonReclaim": {"cooldown": "soon"}}}}),
            ("duration for integer seconds", {"nodeAgent": {"config": {"balloonReclaim": {"sweepIntervalSeconds": "15s"}}}}),
            ("direct PostgreSQL volume catalog", {"nodeAgent": {"config": {"volumes": {"backend": "object", "catalogMode": "postgres"}}}}),
            ("invalid gateway directory mode", {"gateway": {"nodeRegistry": {"mode": "redis"}}}),
            ("typo outside extraConfig", {"gateway": {"nodeRegstry": {"mode": "static"}}}),
            ("non-object extraConfig", {"nodeAgent": {"extraConfig": []}}),
            ("malformed stream public key", {"gateway": {"config": {"streamVerifyKeys": {"e1": "not-a-key"}}}}),
            ("invalid metrics identity shape", {"controller": {"config": {"metricsIdentity": "metrics"}}}),
            ("invalid advertised TCP port", {"controller": {"config": {"tcpPublicPort": 65536}}}),
            ("inline OTLP authorization", {"controller": {"config": {"otlp": {"headers": {"Authorization": "inline"}}}}}),
        ]
        for path in ("jailer", "/", "/opt/../jailer", "/opt//jailer", "/opt/jailer/"):
            invalid_cases.append((f"jailerPath={path}", {"nodeAgent": {"vmmHelper": {"jailerPath": path}}}))
        for port in (0, 53, 65536, "443", True):
            invalid_cases.append((f"broker port={port}", {"nodeAgent": {"vmmHelper": {"credentialBrokerPorts": [port]}}}))
        for key, minimum in (("postgresMaxOpenConns", 4), ("postgresMaxIdleConns", 1)):
            for bad in (minimum - 1, 257, minimum + 0.5, str(minimum), True, None):
                invalid_cases.append((f"{key}={bad!r}", {"controller": {"config": {key: bad}}}))
        destination = [{"ipBlock": {"cidr": "198.51.100.12/32"}}]
        for rule in (
            {"ports": [{"port": 9000}]}, {"to": destination}, {"to": [], "ports": [{"port": 9000}]},
            {"to": destination, "ports": []}, {"to": destination, "ports": [{"protocol": "TCP"}]},
            {"to": destination, "ports": [{"port": 9000, "protocol": "http"}]},
            {"to": [{"ipBlock": {"cidr": "not-a-cidr"}}], "ports": [{"port": 9000}]},
            *({"to": destination, "ports": [{"port": p}]} for p in (0, 65536, 1.5, "9000", True)),
        ):
            invalid_cases.append((f"egress rule={rule}", {"networkPolicy": {"extraEgressRules": [rule]}}))
        for role in ("controller", "gateway"):
            for key in ("preStopSleepSeconds", "shutdownDrainDelaySeconds"):
                for bad in (-1, 31, 1.5, "5s"):
                    invalid_cases.append((f"{role}.{key}={bad}", {role: {key: bad}}))
        invalid_helper_probes = [False, None, {"initialDelaySeconds": 1}, {"timeoutSeconds": 31}]
        invalid_helper_probes += [{"enabled": bad} for bad in ("true", 1, None)]
        invalid_helper_probes += [
            {key: bad}
            for key in ("periodSeconds", "timeoutSeconds", "failureThreshold")
            for bad in (0, -1, 1.5, "2", True, None)
        ]
        for probe in invalid_helper_probes:
            invalid_cases.append((f"invalid helper sidecar livenessProbe: {probe!r}", {
                "nodeAgent": {"vmmHelper": {"sidecar": {"livenessProbe": probe}}},
            }))
        for label, bad_override in invalid_cases:
            with self.subTest(case=label):
                candidate = deep_merge(self.default_values, bad_override)
                with self.assertRaises(jsonschema.ValidationError):
                    validator.validate(candidate)

    def test_workload_pids_max_schema(self) -> None:
        validator = jsonschema.Draft7Validator(self.values_schema)
        paths = (
            ("nodeAgent", "worker"),
            ("nodeAgent", "extraConfig", "worker"),
            ("controller", "workerProfile"),
            ("controller", "extraConfig", "worker"),
        )

        def values(path: tuple[str, ...], limit: object) -> dict:
            override = {"workloadPidsMax": limit}
            for key in reversed(path):
                override = {key: override}
            return deep_merge(self.default_values, override)

        for path in paths:
            for limit in (0, 32, 1048576):
                with self.subTest(path=path, limit=limit):
                    validator.validate(values(path, limit))
            for limit in (-1, *range(1, 32), 1048577, 32.5, "32", "invalid", False, None):
                with self.subTest(path=path, limit=limit):
                    with self.assertRaises(jsonschema.ValidationError) as err:
                        validator.validate(values(path, limit))
                    self.assertEqual(tuple(err.exception.absolute_path), (*path, "workloadPidsMax"))

    def _workload_pids_max_topologies(self) -> tuple[tuple[str, str, str, dict], ...]:
        local = {"controller": {"postgres": {"enabled": False}, "nodes": [], "replicas": 1},
                 "nodeAgent": {"enabled": False}}
        return (
            ("nodeAgent", "nodeAgent", "worker", {}),
            ("controller", "controller", "workerProfile", {}),
            ("controller", "nodeAgent", "worker", local),
        )

    def test_workload_pids_max_render(self) -> None:
        key = "workloadPidsMax"
        for role, base_role, base_worker, topology in self._workload_pids_max_topologies():
            suffix, config = (("-controller-config", "controller.json") if role == "controller"
                              else ("-node-agent-config", "node.json"))
            for base, extra, expected in ((0, None, 0), (32, None, 32), (1048576, 0, 0), (0, 1048576, 1048576)):
                with self.subTest(role=role, base_role=base_role, base=base, extra=extra):
                    values = deep_merge(topology, {base_role: {base_worker: {key: base}}})
                    if extra is not None:
                        values.setdefault(role, {})["extraConfig"] = {"worker": {key: extra}}
                    worker = self.extract_configmap_json(self.render_chart(values), suffix, config)["worker"]
                    if expected == 0:
                        self.assertNotIn(key, worker)
                    else:
                        self.assertIs(type(worker[key]), int)
                        self.assertEqual(worker[key], expected)

    def test_workload_pids_max_template_rejects_invalid_effective_limits(self) -> None:
        key = "workloadPidsMax"
        # Bypass JSON Schema so failures must come from the template, even on older Helm 3.
        with tempfile.TemporaryDirectory(prefix="cellglen-helm-pids-") as d:
            chart = Path(d) / "cellglen"
            shutil.copytree(CHART_DIR, chart, ignore=shutil.ignore_patterns("tests", "values.schema.json"))
            for role, base_role, base_worker, topology in self._workload_pids_max_topologies():
                message = f"{role}: worker.{key} must be an integer (0 or 32..1048576)"
                direct = deep_merge(topology, {base_role: {base_worker: {key: 1}}})
                with self.subTest(role=role, base_role=base_role, source="base"):
                    proc = self.helm_template(direct, chart_dir=chart)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(message, proc.stderr)

                base = deep_merge(topology, {base_role: {base_worker: {key: 32}}})
                for limit in (-1, 1, 31, 1048577, 32.5, "32", "invalid", False, None):
                    with self.subTest(role=role, base_role=base_role, extra=limit):
                        extra = {"worker": {key: limit}}
                        values = deep_merge(base, {role: {"extraConfig": extra}})
                        proc = self.helm_template(values, chart_dir=chart)
                        self.assertNotEqual(proc.returncode, 0)
                        self.assertIn(message, proc.stderr)

    def test_standby_pool_schema(self) -> None:
        validator = jsonschema.Draft7Validator(self.values_schema)
        managed = "tpl-" + "a" * 64
        valid = {
            "enabled": True, "maxTotalStandbys": 2, "maxMemoryBytes": 2**63 - 1,
            "idleTTLSeconds": 9223372036,
            "templates": [{"templateId": "base.v1", "targetCount": 1}, {"templateId": managed, "targetCount": 1}],
        }

        def values(pool: object) -> dict:
            return deep_merge(self.default_values, {"nodeAgent": {"config": {"standbyPool": pool}}})

        for pool in (valid, None, {"enabled": False}, {"enabled": False, "maxMemoryBytes": -1}):
            validator.validate(values(pool))

        for field in ("maxTotalStandbys", "maxMemoryBytes", "idleTTLSeconds", "templates"):
            with self.subTest(missing=field), self.assertRaises(jsonschema.ValidationError):
                validator.validate(values({k: v for k, v in valid.items() if k != field}))

        for patch in (
            {"enabled": "true"}, {"unknown": 1},
            {"maxTotalStandbys": 0}, {"maxTotalStandbys": 32768},
            {"maxMemoryBytes": 0}, {"maxMemoryBytes": 2**63},
            {"idleTTLSeconds": 0}, {"idleTTLSeconds": 9223372037},
            {"templates": []}, {"templates": None},
            {"templates": [{"templateId": "base", "targetCount": 1, "unknown": 1}]},
            {"templates": [{"templateId": "base"}]}, {"templates": [{"targetCount": 1}]},
            *({"templates": [{"templateId": bad, "targetCount": 1}]}
              for bad in ("../base", "base\n", "paaaaaaa-" + "a" * 26, "tpl-" + "A" * 64)),
            *({"templates": [{"templateId": "base", "targetCount": bad}]}
              for bad in (0, -1, 1.5, 32768, "1", True)),
        ):
            with self.subTest(patch=patch), self.assertRaises(jsonschema.ValidationError):
                validator.validate(values({**valid, **patch}))

    def test_standby_pool_helm_rejects_invalid_values(self) -> None:
        def render(pool: dict) -> subprocess.CompletedProcess[str]:
            return self.helm_template({"nodeAgent": {"config": {"standbyPool": pool}}})

        rejected = render({"enabled": True})
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("standbyPool", rejected.stderr)
        self.assertIn("maxTotalStandbys", rejected.stderr)

        pool = {"enabled": True, "maxTotalStandbys": 4, "maxMemoryBytes": 1 << 30, "idleTTLSeconds": 30}
        for second, want in (
            ({"templateId": "base", "targetCount": 2}, "duplicate templateId"),
            ({"templateId": "next", "targetCount": 4}, "total targetCount exceeds maxTotalStandbys"),
        ):
            with self.subTest(second=second):
                rejected = render({**pool, "templates": [{"templateId": "base", "targetCount": 1}, second]})
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn("standbyPool", rejected.stderr)
                self.assertIn(want, rejected.stderr)

    def test_remote_template_build_schema_rejects_bad_inputs(self) -> None:
        remote = REMOTE_TEMPLATE_BUILDER
        invalid_builds = [
            {},
            {"remote": remote, "workDir": "relative"},
            {"remote": {**remote, "endpoints": []}},
            {"remote": {**remote, "endpoints": ["http://builder.example.test"]}},
            {"remote": {**remote, "endpoints": ["https://builder.example.test/builds"]}},
            {"remote": {**remote, "endpoints": ["https://user@builder.example.test"]}},
            {"remote": {**remote, "tls": {"caFile": remote["tls"]["caFile"]}}},
            {"remote": {**remote, "tls": {**remote["tls"], "keyFile": "relative.key"}}},
        ]
        for override in invalid_builds:
            with self.subTest(override=override):
                build = {"enabled": True, "backend": "remote", "workDir": "", **override}
                values = deep_merge(self.default_values, {"controller": {"templateBuild": build}})
                with self.assertRaises(jsonschema.ValidationError):
                    jsonschema.validate(instance=values, schema=self.values_schema)

    def test_zero_hardcoded_secrets_or_private_hosts(self) -> None:
        forbidden_patterns = [
            (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "embedded private key"),
            (r"postgres(?:ql)?://[^/\s'\"]+:[^@\s'\"]+@", "hardcoded PostgreSQL credential URI"),
            (r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", "private RFC1918 IP address"),
            (r"(?i)sk-[a-z0-9]{20,}", "hardcoded API token"),
        ]
        for path in sorted(CHART_DIR.rglob("*")):
            if not path.is_file() or {"tests", ".pytest_cache"}.intersection(path.relative_to(CHART_DIR).parts):
                continue
            text = path.read_text(encoding="utf-8")
            for pattern, desc in forbidden_patterns:
                with self.subTest(file=str(path.relative_to(CHART_DIR)), check=desc):
                    self.assertIsNone(re.search(pattern, text), f"found {desc} in {path}")

    def test_pdbs_require_multiple_replicas(self) -> None:
        for replicas in (1, 2):
            with self.subTest(replicas=replicas):
                docs = self.render_chart({"controller": {"replicas": replicas},
                                          "gateway": {"enabled": True, "replicas": replicas}})
                budgets = {d["metadata"]["name"]: d["spec"] for d in docs if d["kind"] == "PodDisruptionBudget"}
                roles = {"cellglen-controller", "cellglen-gateway"}
                self.assertEqual(set(budgets), roles if replicas > 1 else set())
                for role, spec in budgets.items():
                    workload = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == role)
                    self.assertEqual(spec["selector"], workload["spec"]["selector"])
                    self.assertEqual(spec["minAvailable"], 1)

    def test_profile_default_ha_host_systemd(self) -> None:
        docs = self.render_chart()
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
        for field in ("nodeLabels", "burstPressure", "writeGuard", "nodeFailover", "checkpointGC", "phaseTrace"):
            self.assertNotIn(field, controller)

        # Controller probes, replicas, security context, CLI args, vault key env.
        ctrl_dep = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cellglen-controller")
        self.assertEqual(ctrl_dep["spec"]["replicas"], 2)
        ctrl_pod = ctrl_dep["spec"]["template"]["spec"]
        self.assertIs(ctrl_pod["hostPID"], False)
        self.assertIs(ctrl_pod["hostNetwork"], False)
        self.assertNotEqual(ctrl_pod.get("dnsPolicy"), "ClusterFirstWithHostNet")
        ctrl_c = ctrl_pod["containers"][0]
        self.assertEqual(ctrl_c["args"], ["serve", "controller", "-config",
                                         "/run/cellglen-runtime/config/controller.json", "-shutdown-drain-delay=3s"])
        self.assertEqual(ctrl_c["lifecycle"]["preStop"]["exec"]["command"], ["cellglen", "drain-wait", "--duration=5s"])
        self.assertEqual(ctrl_c["livenessProbe"]["httpGet"]["path"], "/healthz")
        self.assertEqual(ctrl_c["livenessProbe"]["httpGet"]["scheme"], "HTTPS")
        self.assertEqual(ctrl_c["readinessProbe"]["httpGet"]["path"], "/readyz")
        self.assertEqual(ctrl_c["readinessProbe"]["httpGet"]["scheme"], "HTTPS")
        self.assertTrue(ctrl_dep["spec"]["template"]["spec"]["securityContext"]["runAsNonRoot"])
        env_map = {e["name"]: e["value"] for e in ctrl_c["env"]}
        self.assertEqual(env_map["CELLGLEN_SECRETS_KEY_FILE"], "/run/cellglen-runtime/private/secrets.key")

        node = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertNotIn("phaseTrace", node)
        self.assertNotIn("templateCacheMaxBytes", node)

        # Node-agent DaemonSet in recommended unprivileged host-systemd mode.
        na_ds = next(d for d in docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "cellglen-node-agent")
        na_pod = na_ds["spec"]["template"]["spec"]
        self.assertEqual(na_pod["nodeSelector"], {"cellglen.io/kvm": "true"})
        self.assertEqual(na_pod["terminationGracePeriodSeconds"], 120)
        self.assertIs(na_pod["hostPID"], True)
        self.assertIs(na_pod["hostNetwork"], True)
        self.assertEqual(na_pod["dnsPolicy"], "ClusterFirstWithHostNet")
        for container in na_pod["initContainers"] + na_pod["containers"]:
            security = {**na_pod["securityContext"], **container["securityContext"]}
            self.assertIs(security["runAsNonRoot"], True)
            self.assertEqual(security["runAsUser"], 10001)
            self.assertIs(security["privileged"], False)
            self.assertEqual(security["capabilities"]["drop"], ["ALL"])
        self.assertNotIn("vmm-helper", {c["name"] for c in na_pod["containers"]})
        self.assertNotIn("vmm-helper", {c["name"] for c in na_pod["initContainers"]})
        na_c = na_pod["containers"][0]
        self.assertEqual(na_c["args"], ["serve", "node-agent", "-config", "/run/cellglen-runtime/config/node.json"])
        self.assertFalse(na_c["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(na_c["livenessProbe"]["tcpSocket"]["port"], "https")
        self.assertEqual(na_c["readinessProbe"]["tcpSocket"]["port"], "https")
        na_env = {e["name"]: e["value"] for e in na_c["env"]}
        self.assertEqual(na_env["CELLGLEN_VMM_HELPER_SOCKET"], "/run/cellglen/vmm-helper.sock")
        self.assertEqual(node["worker"]["helperSocket"], na_env["CELLGLEN_VMM_HELPER_SOCKET"])
        self.assertNotIn("uffdHotset", node["worker"])
        self.assertNotIn("workloadPidsMax", node["worker"])
        self.assertNotIn("CELLGLEN_VMM_HELPER_NFT_BACKEND", na_env)
        self.assertNotIn("CELLGLEN_FC_MEM_BACKEND", na_env)
        vols = {v["name"]: v for v in na_pod["volumes"]}
        tmp = next(m for m in na_c["volumeMounts"] if m["mountPath"] == "/tmp")
        self.assertEqual(vols[tmp["name"]]["emptyDir"], {"sizeLimit": "2Gi"})
        self.assertFalse(tmp.get("readOnly", False))
        self.assertNotIn("run-netns", vols)
        self.assertNotIn("/tmp", {m["mountPath"] for m in ctrl_c["volumeMounts"]})
        self.assertEqual(vols["dev-kvm"]["hostPath"], {"path": "/dev/kvm", "type": "CharDevice"})
        self.assertEqual(vols["vmm-helper-socket"]["hostPath"], {"path": "/run/cellglen", "type": "Directory"})
        self.assertIn({"name": "vmm-helper-socket", "mountPath": "/run/cellglen", "readOnly": True}, na_c["volumeMounts"])
        self.assertEqual(vols["vmm-state-dir"]["hostPath"]["path"], "/var/lib/cellglen-vmm")
        self.assertEqual(vols["vmm-helper-policy"]["hostPath"]["type"], "File")
        self.assertNotIn("cgroup-root", vols)

    def test_controller_postgres_pool_renders_only_nondefaults(self) -> None:
        open_key, idle_key = "postgresMaxOpenConns", "postgresMaxIdleConns"
        gateway = {"enabled": True, "nodeRegistry": {"mode": "postgres"}}
        cases = [
            ({}, {}, {}),
            ({open_key: 16, idle_key: 4}, {}, {}),
            ({open_key: 64, idle_key: 8}, {open_key: 16, idle_key: 4}, {}),
            ({}, {open_key: 32, idle_key: 8}, {open_key: 32, idle_key: 8}),
            ({idle_key: 1}, {}, {idle_key: 1}),
            ({idle_key: 16}, {}, {idle_key: 16}),
            ({open_key: 256, idle_key: 256}, {}, {open_key: 256, idle_key: 256}),
            ({open_key: 16, idle_key: 24}, {open_key: 32}, {open_key: 32, idle_key: 24}),
            ({open_key: 4}, {idle_key: 4}, {open_key: 4}),
        ]
        cases.extend(({open_key: size}, {}, {open_key: size}) for size in (4, 5, 8, 32, 64, 256))
        for config, extra, expected in cases:
            with self.subTest(config=config, extraConfig=extra):
                docs = self.render_chart({"controller": {"config": config, "extraConfig": extra}, "gateway": gateway})
                controller = self.extract_configmap_json(docs, "-controller-config", "controller.json")
                self.assertEqual({k: controller[k] for k in (open_key, idle_key) if k in controller}, expected)
                reader = self.extract_configmap_json(docs, "-gateway-config", "gateway.json")
                self.assertIn("postgresDsnFile", reader)
                node = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
                for key in (open_key, idle_key):
                    self.assertNotIn(key, reader)
                    self.assertNotIn(key, node)

    def test_postgres_pool_connection_settings(self) -> None:
        pg = {"maxOpenConns": 32, "maxIdleConns": 12}
        docs = self.render_chart({"controller": {"postgres": pg}, "gateway": {"enabled": True, "nodeRegistry": {"mode": "postgres"}}})
        controller = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        gateway = self.extract_configmap_json(docs, "-gateway-config", "gateway.json")
        for key, size in (("postgresMaxOpenConns", 32), ("postgresMaxIdleConns", 12)):
            self.assertEqual(controller[key], size)
            self.assertNotIn(key, gateway)
        for override in ({"config": {"postgresMaxOpenConns": 8}}, {"extraConfig": {"postgresMaxIdleConns": 33}}):
            with self.subTest(override=override):
                proc = self.helm_template({"controller": {"postgres": pg, **override}})
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("postgresMax", proc.stderr)

    def test_controller_postgres_pool_requires_effective_dsn(self) -> None:
        local = {"postgres": {"enabled": False}, "nodes": [], "replicas": 1}
        overrides = {"controller": local, "nodeAgent": {"enabled": False}}
        docs = self.render_chart(overrides)
        controller = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        self.assertNotIn("postgresDsnFile", controller)
        for key, default in (("postgresMaxOpenConns", 16), ("postgresMaxIdleConns", 4)):
            self.assertNotIn(key, controller)
            for source in ("config", "extraConfig"):
                with self.subTest(key=key, source=source):
                    proc = self.helm_template(deep_merge(overrides, {"controller": {source: {key: default}}}))
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(f"{key} requires postgresDsnFile", proc.stderr)
        proc = self.helm_template({"controller": {
            "config": {"postgresMaxOpenConns": 16}, "extraConfig": {"postgresDsnFile": ""},
        }})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("postgresMaxOpenConns requires postgresDsnFile", proc.stderr)

    def test_controller_postgres_pool_rejects_invalid_merged_sizes(self) -> None:
        open_key, idle_key = "postgresMaxOpenConns", "postgresMaxIdleConns"
        cases = [
            ({idle_key: 17}, {}, idle_key, "1..16"),
            ({open_key: 4, idle_key: 5}, {}, idle_key, "1..4"),
            ({open_key: 64, idle_key: 32}, {open_key: 16}, idle_key, "1..16"),
            ({open_key: 4, idle_key: 4}, {idle_key: 5}, idle_key, "1..4"),
            ({idle_key: 4}, {idle_key: 0}, idle_key, "1..16"),
        ]
        cases.extend(
            ({open_key: 16}, {open_key: bad}, open_key, "4..256")
            for bad in (3, 257, 4.5, "16", True, None)
        )
        for config, extra, key, bounds in cases:
            with self.subTest(config=config, extraConfig=extra):
                proc = self.helm_template({"controller": {"config": config, "extraConfig": extra}})
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(f"{key} must be an integer in {bounds}", proc.stderr)

    def test_postgres_pool_rejects_noncanonical_extra_config_keys(self) -> None:
        for role in ("controller", "gateway", "nodeAgent"):
            for key, value in (
                ("PostgresMaxOpenConns", 16), ("postgresMAXidleCONNS", 4),
                ("postgresdsnfile", ""), ("PostgresDsnFile", ""),
            ):
                with self.subTest(role=role, key=key):
                    settings = {"enabled": True, "extraConfig": {key: value}}
                    if role == "controller":
                        settings["postgres"] = {"maxOpenConns": 32}
                    proc = self.helm_template({role: settings})
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(f"{role}.extraConfig.{key}", proc.stderr)

    def test_postgres_pool_rejects_non_controller_settings(self) -> None:
        for role, source in (("gateway", "config"), ("gateway", "extraConfig"), ("nodeAgent", "extraConfig")):
            for key, default in (("postgresMaxOpenConns", 16), ("postgresMaxIdleConns", 4)):
                with self.subTest(role=role, source=source, key=key):
                    proc = self.helm_template({role: {"enabled": True, source: {key: default}}})
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(key, proc.stderr)
                    if source == "extraConfig":
                        self.assertIn(f"{role}.extraConfig.{key} is controller-only", proc.stderr)

    def test_controller_spawn_capability_config_and_projection(self) -> None:
        ceiling = {
            "version": 1, "mode": "allowlist", "allowCredentialBroker": True,
            "domains": [{"domain": "example.com", "protocol": "tcp", "ports": [[443, 443]]}],
        }
        current = "spawnCapabilityKeyFile"
        previous = "previousSpawnCapabilityKeyFile"
        fields = (current, previous, "egress")
        runtime = "/run/cellglen-runtime"
        current_item = {"key": "active-key", "path": "private/spawn-capability.key"}
        previous_item = {"key": "retired-key", "path": "private/previous-spawn-capability.key"}
        secret = {"existingSecret": "spawn-signer", "key": current_item["key"]}
        for label, controller, expected, items in (
            ("disabled", {}, {}, []),
            ("direct", {"config": {current: "/keys/current", previous: "/keys/old", "egress": ceiling}},
             {current: "/keys/current", previous: "/keys/old", "egress": ceiling}, []),
            ("projected", {"spawnCapabilityKey": secret, "config": {"egress": ceiling}},
             {current: f"{runtime}/private/spawn-capability.key", "egress": ceiling}, [current_item]),
            ("rotation", {"spawnCapabilityKey": {**secret, "previousKey": previous_item["key"]}},
             {current: f"{runtime}/private/spawn-capability.key",
              previous: f"{runtime}/private/previous-spawn-capability.key"}, [current_item, previous_item]),
        ):
            with self.subTest(case=label):
                docs = self.render_chart({"controller": controller, "gateway": {"enabled": True}})
                for role, config in (("controller", "controller"), ("gateway", "gateway"), ("node-agent", "node")):
                    cfg = self.extract_configmap_json(docs, f"-{role}-config", f"{config}.json")
                    self.assertEqual({field: cfg[field] for field in fields if field in cfg},
                                     expected if role == "controller" else {})
                    app = next(d for d in docs if d["kind"] in ("StatefulSet", "Deployment", "DaemonSet")
                               and d["metadata"]["name"] == f"cellglen-{role}")
                    pod = app["spec"]["template"]["spec"]
                    projected = next(v["projected"] for v in pod["volumes"] if v["name"] == "projected")
                    spawn_sources = [
                        source["secret"] for source in projected["sources"] if "secret" in source
                        and (source["secret"]["name"] == secret["existingSecret"] or any(
                            item["path"] in (current_item["path"], previous_item["path"])
                            for item in source["secret"]["items"]
                        ))
                    ]
                    self.assertCountEqual(spawn_sources, [
                        {"name": secret["existingSecret"], "items": [item]} for item in items
                    ] if role == "controller" else [])

    def test_controller_spawn_capability_rejects_orphan_and_conflicting_keys(self) -> None:
        secret = {"existingSecret": "spawn-signer"}
        current = "spawnCapabilityKeyFile"
        previous = "previousSpawnCapabilityKeyFile"
        for override, message in (
            ({"config": {previous: "/keys/old"}}, "previousSpawnCapabilityKeyFile requires spawnCapabilityKeyFile"),
            ({"extraConfig": {previous: "/keys/old"}}, "previousSpawnCapabilityKeyFile requires spawnCapabilityKeyFile"),
            ({"spawnCapabilityKey": {"previousKey": "retired-key"}}, "previousKey requires controller.spawnCapabilityKey.existingSecret"),
            ({"spawnCapabilityKey": secret, "config": {current: "/keys/current"}}, "cannot be combined with direct spawn capability key paths"),
            ({"spawnCapabilityKey": secret, "config": {previous: "/keys/old"}}, "cannot be combined with direct spawn capability key paths"),
            ({"spawnCapabilityKey": secret, "extraConfig": {current: "/keys/current"}}, "cannot be combined with direct spawn capability key paths"),
            ({"config": {current: "/keys/current"}, "extraConfig": {current: "/keys/other"}}, "in only one of controller.config or controller.extraConfig"),
        ):
            with self.subTest(override=override):
                proc = self.helm_template({"controller": override})
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(message, proc.stderr)

    def test_node_headless_service_and_probes_follow_host_listener(self) -> None:
        docs = self.render_chart({"nodeAgent": {"port": 19443}})
        ds = next(d for d in docs if d["kind"] == "DaemonSet")
        service = next(d["spec"] for d in docs if d["kind"] == "Service" and d["metadata"]["name"].endswith("-node-agent"))
        self.assertEqual(service["clusterIP"], "None")
        self.assertEqual(service["selector"], ds["spec"]["selector"]["matchLabels"])
        agent = next(c for c in ds["spec"]["template"]["spec"]["containers"] if c["name"] == "node-agent")
        port = next(p for p in agent["ports"] if p["name"] == "https")
        self.assertEqual(port["containerPort"], 19443)
        self.assertEqual(port.get("hostPort", port["containerPort"]), 19443)
        self.assertEqual(service["ports"][0]["port"], 19443)
        self.assertEqual(service["ports"][0].get("targetPort", 19443), 19443)
        for probe in ("livenessProbe", "readinessProbe"):
            self.assertEqual(agent[probe]["tcpSocket"], {"port": port["name"]})
        self.assertEqual(self.extract_configmap_json(docs, "-node-agent-config", "node.json")["listen"], "0.0.0.0:19443")
        mismatch = self.helm_template({"nodeAgent": {"service": {"port": 19443}}})
        self.assertNotEqual(mismatch.returncode, 0)
        self.assertIn("nodeAgent.service.port", mismatch.stderr)

    def test_execution_policies_follow_the_execution_role(self) -> None:
        pool = {"enabled": True, "maxTotalStandbys": 1, "maxMemoryBytes": 1 << 30,
                "idleTTLSeconds": 30, "templates": [{"templateId": "base", "targetCount": 1}]}
        policies = {"standbyPool": pool, "enableRangeUffdRestore": True,
                    "tieredDemotion": {"maxConcurrentDemotions": 3, "sweepInterval": "15s",
                                       "tier1MaxIdleDuration": "1h", "tier2MaxIdleDuration": "2h30m",
                                       "minIdleBeforeDemote": "10s", "failureCooldown": "1m",
                                       "demotionTimeout": "2m"},
                    "balloonReclaim": {"maxReclaimRatio": 0.4, "idleDwellTime": "1h",
                                       "cooldown": "15s", "perVMTimeout": "500ms", "sweepIntervalSeconds": 10}}
        local = {"controller": {"postgres": {"enabled": False}, "replicas": 1, "nodes": []},
                 "nodeAgent": {"enabled": False}}
        config = deep_merge(policies, {"balloonReclaim": {"enableFreePageReporting": False}})
        override = {"nodeAgent": {"config": config}}
        remote = self.render_chart(override)
        controller = self.extract_configmap_json(remote, "-controller-config", "controller.json")
        node = self.extract_configmap_json(remote, "-node-agent-config", "node.json")
        embedded = self.extract_configmap_json(self.render_chart(deep_merge(local, override)),
                                               "-controller-config", "controller.json")
        defaults = self.extract_configmap_json(self.render_chart(local), "-controller-config", "controller.json")
        for key, value in policies.items():
            self.assertNotIn(key, controller)
            self.assertNotIn(key, defaults)
            self.assertEqual(embedded[key], node[key])
            self.assertEqual(embedded[key], value)

        config["standbyPool"]["templates"][0]["targetCount"] = 2
        rejected = self.helm_template(deep_merge(local, override))
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("total targetCount exceeds maxTotalStandbys", rejected.stderr)

    def test_controller_host_namespaces_only_for_kvm(self) -> None:
        local = {"controller": {"postgres": {"enabled": False}, "replicas": 1, "nodes": []},
                 "nodeAgent": {"enabled": False, "worker": {"uffdHotset": False}}}
        for mode in ("embedded", "firecracker", "remote"):
            with self.subTest(mode=mode):
                values = local if mode == "embedded" else {"controller": {
                    "persistence": {"enabled": True},
                    "templateBuild": {"enabled": True, "backend": mode, "remote": REMOTE_TEMPLATE_BUILDER,
                                      "store": {"localDir": "/srv/bundles"}},
                }}
                if mode == "firecracker":
                    values["controller"]["templateBuild"]["workDir"] = "/tmp"
                docs = self.render_chart(deep_merge(values, {"nodeAgent": {"tmpDir": {"sizeLimit": "3Gi"}}}))
                app = next(d for d in docs if d["kind"] in ("Deployment", "StatefulSet"))
                pod = app["spec"]["template"]["spec"]
                self.assertIs(pod["hostPID"], mode != "remote")
                self.assertIs(pod["hostNetwork"], mode != "remote")
                self.assertEqual(pod.get("dnsPolicy", "ClusterFirst"),
                                 "ClusterFirst" if mode == "remote" else "ClusterFirstWithHostNet")
                controller = next(c for c in pod["containers"] if c["name"] == "controller")
                scratch = [m for m in controller["volumeMounts"] if m["mountPath"] == "/tmp"]
                if mode == "remote":
                    self.assertEqual(scratch, [])
                else:
                    self.assertEqual(len(scratch), 1)
                    self.assertFalse(scratch[0].get("readOnly", False))
                    tmp = next(v for v in pod["volumes"] if v["name"] == scratch[0]["name"])
                    self.assertEqual(tmp["emptyDir"], {"sizeLimit": "3Gi"})
                if mode == "embedded":
                    worker = self.extract_configmap_json(docs, "-controller-config", "controller.json")["worker"]
                    self.assertIs(worker["uffdHotset"], False)
                    self.assertEqual(worker["helperSocket"], "/run/cellglen/vmm-helper.sock")

    def test_controller_scratch_reuses_normalized_mount_paths(self) -> None:
        builder = {
            "persistence": {"enabled": True},
            "templateBuild": {"enabled": True, "workDir": "/var/../tmp//.",
                              "store": {"localDir": "/srv/bundles"}},
        }
        for expected, overrides in (
            ("kvm-tmp", {}),
            ("kvm-tmp", {"controller": {"templateBuild": {"workDir": "/srv/bundles/."}}}),
            ("controller-data", {"controller": {"config": {"dataDir": "/tmp/."}}}),
            ("template-store", {"controller": {"templateBuild": {"store": {"localDir": "/tmp//"}}}}),
            ("node-data-dir", {"nodeAgent": {"hostPaths": {"nodeDataDir": "/tmp/."}}}),
        ):
            with self.subTest(existing=expected, overrides=overrides):
                docs = self.render_chart(deep_merge({
                    "controller": builder,
                    "nodeAgent": {"tmpDir": {"sizeLimit": "3Gi"}},
                }, overrides))
                controller = next(d["spec"] for d in docs if d["kind"] == "StatefulSet")
                pod = controller["template"]["spec"]
                main = next(c for c in pod["containers"] if c["name"] == "controller")
                mount, = [m for m in main["volumeMounts"] if m["mountPath"] == "/tmp"]
                self.assertEqual(mount["name"], expected)
                self.assertFalse(mount.get("readOnly", False))
                volumes = {v["name"]: v for v in pod["volumes"]}
                self.assertNotIn("template-build-work", volumes)
                self.assertNotIn("template-build-work", {m["name"] for m in main["volumeMounts"]})
                if expected == "kvm-tmp":
                    self.assertEqual(volumes[expected]["emptyDir"], {"sizeLimit": "3Gi"})
                else:
                    self.assertNotIn("kvm-tmp", volumes)
                    if expected == "controller-data":
                        self.assertEqual(mount["subPath"], "data")
                        self.assertIn(expected, {v["metadata"]["name"] for v in controller["volumeClaimTemplates"]})
                    else:
                        self.assertEqual(volumes[expected]["hostPath"]["type"], "Directory")

    def test_node_scratch_reuses_writable_host_mounts(self) -> None:
        for expected, node in (
            ("node-data-dir", {"hostPaths": {"nodeDataDir": "/tmp/."}}),
            ("vmm-state-dir", {"hostPaths": {"vmmStateDir": "/tmp//"}}),
            ("cgroup-root", {"hostPaths": {"cgroupRoot": "/tmp/."},
                             "nodeResources": {"runtimeCPU": {"enabled": True}}}),
            ("shared-fs-0", {"worker": {"sharedFS": {"enabled": True, "exports": [
                {"name": "scratch", "hostPath": "/tmp/.", "readOnly": False},
            ]}}}),
        ):
            with self.subTest(existing=expected):
                docs = self.render_chart({"nodeAgent": node})
                pod = next(d["spec"]["template"]["spec"] for d in docs if d["kind"] == "DaemonSet")
                main = next(c for c in pod["containers"] if c["name"] == "node-agent")
                mount, = [m for m in main["volumeMounts"] if m["mountPath"] == "/tmp"]
                self.assertEqual(mount["name"], expected)
                self.assertFalse(mount.get("readOnly", False))
                volumes = {v["name"]: v for v in pod["volumes"]}
                self.assertNotIn("kvm-tmp", volumes)
                self.assertEqual(volumes[expected]["hostPath"]["type"], "Directory")

    def test_node_scratch_rejects_read_only_and_conflicting_mounts(self) -> None:
        for node, message in (
            ({"templateStore": {"enabled": True, "localDir": "/tmp/."}}, "needs writable storage at /tmp"),
            ({"hostPaths": {"vmmStateDir": "/tmp/", "nodeDataDir": "/tmp/."}}, "at the same path /tmp"),
        ):
            with self.subTest(node=node):
                invalid = self.helm_template({"nodeAgent": node})
                self.assertNotEqual(invalid.returncode, 0)
                self.assertIn(message, invalid.stderr)

    def test_reused_retired_defaults_are_not_rendered(self) -> None:
        # Helm upgrade --reuse-values substitutes the previous release's coalesced
        # values for the new chart's defaults. Recreate that input offline.
        # Fixture: the full values.yaml at df0e9a41, serialized as compressed JSON.
        fixture = PROFILES / "v0.9.1-default-values.json.gz.b64"
        historical_defaults = gzip.decompress(base64.b64decode(fixture.read_bytes()))
        with tempfile.TemporaryDirectory(prefix="cellglen-helm-reuse-") as d:
            chart = Path(d) / "cellglen"
            shutil.copytree(CHART_DIR, chart, ignore=shutil.ignore_patterns("tests"))
            (chart / "values.yaml").write_bytes(historical_defaults)
            docs = self.render_chart({
                "controller": {
                    "workerProfile": {"sharedMemfd": ""},
                    "persistence": {"enabled": True},
                    "templateBuild": {
                        "enabled": True,
                        "store": {"localDir": "/srv/bundles"},
                        "firecracker": {"baseStoreDir": "/srv/base-cache"},
                    },
                },
                "nodeAgent": {
                    "worker": {"balloon": {"free_page_reporting": True}},
                    "config": {"balloonReclaim": {"enableFreePageReporting": False, "statsPollingIntervalS": 3}},
                },
            }, chart_dir=chart)
        controller = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        node = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertNotIn("sharedMemfd", controller["worker"])
        self.assertNotIn("sharedMemfd", node["worker"])
        self.assertEqual(node["worker"]["balloon"], {"free_page_reporting": True})
        self.assertEqual(node["balloonReclaim"], {"statsPollingIntervalS": 3})
        firecracker = controller["templateBuild"]["firecracker"]
        self.assertNotIn("baseRootfsDir", firecracker)
        self.assertEqual(firecracker["baseStoreDir"], "/srv/base-cache")

    def test_reused_defaults_supply_kvm_scratch_and_netns(self) -> None:
        # Simulate --reuse-values by rendering with the pre-upgrade default set.
        old_values = copy.deepcopy(self.default_values)
        del old_values["controller"]["config"]["metricsApiKeySha256"]
        del old_values["controller"]["config"]["metricsTokenFile"]
        del old_values["nodeAgent"]["tmpDir"]
        del old_values["nodeAgent"]["hostPaths"]["netnsDir"]
        del old_values["monitoring"]["serviceMonitor"]["nodeAgent"]
        del old_values["monitoring"]["serviceMonitor"]["controllerTokenSecret"]
        with tempfile.TemporaryDirectory(prefix="cellglen-helm-kvm-reuse-") as d:
            chart = Path(d) / "cellglen"
            shutil.copytree(CHART_DIR, chart, ignore=shutil.ignore_patterns("tests"))
            (chart / "values.yaml").write_text(json.dumps(old_values), encoding="utf-8")
            docs = self.render_chart(deep_merge(helm_profile("sidecar.yaml"), {
                "monitoring": {"serviceMonitor": {"enabled": True}},
                "networkPolicy": {"enabled": True, "nodeCIDRs": ["192.0.2.7/32"]},
            }), chart_dir=chart)
        pod = next(d["spec"]["template"]["spec"] for d in docs if d["kind"] == "DaemonSet")
        agent = next(c for c in pod["containers"] if c["name"] == "node-agent")
        tmp = next(m["name"] for m in agent["volumeMounts"] if m["mountPath"] == "/tmp")
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(volumes[tmp]["emptyDir"], {"sizeLimit": "2Gi"})
        self.assertEqual(volumes["run-netns"]["hostPath"], {"path": "/run/netns", "type": "DirectoryOrCreate"})
        self.assertEqual([d["metadata"]["name"] for d in docs if d["kind"] == "ServiceMonitor"],
                         ["cellglen-controller"])
        cfg = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        self.assertNotIn("metricsTokenFile", cfg)

    def test_reused_active_retired_values_explain_failed_upgrade(self) -> None:
        cases = [
            ("nodeAgent.worker.sharedMemfd", {"nodeAgent": {"worker": {"sharedMemfd": value}}})
            for value in ("auto", "on")
        ] + [
            ("controller.workerProfile.sharedMemfd", {"controller": {"workerProfile": {"sharedMemfd": value}}})
            for value in ("auto", "on")
        ] + [
            ("controller.templateBuild.firecracker.baseRootfsDir", {
                "controller": {"templateBuild": {"firecracker": {"baseRootfsDir": "/srv/old-rootfs"}}},
            }),
            ("controller.templateBuild.firecracker.baseRootfsDir", {
                "controller": {"templateBuild": {"firecracker": {"containerRuntime": "oci",
                                                                  "baseRootfsDir": "/srv/old-rootfs"}}},
            }),
            ("nodeAgent.config.balloonReclaim.enableFreePageReporting", {
                "nodeAgent": {"config": {"balloonReclaim": {"enableFreePageReporting": True}}},
            }),
            ("controller.templateBuild.backend=fake", {
                "controller": {"templateBuild": {"backend": "fake", "workDir": ""}},
            }),
        ]
        # Upgrade errors also need to surface for values retained on disabled roles.
        for disabled in (False, True):
            for setting, override in cases:
                with self.subTest(disabled=disabled, setting=setting, value=override):
                    if disabled:
                        override = deep_merge(override, {"controller": {"enabled": False}, "nodeAgent": {"enabled": False}})
                    proc = self.helm_template(override)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(f"{setting} was removed in v0.9.2", proc.stderr)

    def test_extra_config_omits_inactive_retired_settings_after_merge(self) -> None:
        docs = self.render_chart({
            "controller": {
                "persistence": {"enabled": True},
                "templateBuild": {"enabled": True, "store": {"localDir": "/srv/bundles"}},
                "extraConfig": {
                    "worker": {"sharedMemfd": "off", "cpuCount": 2},
                    "templateBuild": {"firecracker": {"baseRootfsDir": "", "baseStoreDir": "/srv/base-cache"}},
                },
            },
            "nodeAgent": {
                "config": {"balloonReclaim": {"statsPollingIntervalS": 3}},
                "extraConfig": {
                    "worker": {"sharedMemfd": "", "uffdHotset": False},
                    "balloonReclaim": {"enableFreePageReporting": False, "minStepMiB": 128},
                },
            },
        })
        controller = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        node = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertNotIn("sharedMemfd", controller["worker"])
        self.assertEqual(controller["worker"]["cpuCount"], 2)
        self.assertNotIn("sharedMemfd", node["worker"])
        self.assertIs(node["worker"]["uffdHotset"], False)
        self.assertEqual(node["balloonReclaim"], {"statsPollingIntervalS": 3, "minStepMiB": 128})
        self.assertEqual(controller["templateBuild"]["store"]["localDir"], "/srv/bundles")
        firecracker = controller["templateBuild"]["firecracker"]
        self.assertNotIn("baseRootfsDir", firecracker)
        self.assertEqual(firecracker["baseStoreDir"], "/srv/base-cache")

    def test_extra_config_rejects_active_retired_settings(self) -> None:
        cases = (
            ("controller", "worker.sharedMemfd", {"worker": {"sharedMemfd": "on"}}),
            ("nodeAgent", "worker.sharedMemfd", {"worker": {"sharedMemfd": "auto"}}),
            ("controller", "templateBuild.firecracker.baseRootfsDir",
             {"templateBuild": {"firecracker": {"baseRootfsDir": "/srv/old-rootfs"}}}),
            ("controller", "templateBuild.backend=fake", {"templateBuild": {"backend": "fake"}}),
            ("controller", "balloonReclaim.enableFreePageReporting",
             {"balloonReclaim": {"enableFreePageReporting": True}}),
            ("nodeAgent", "balloonReclaim.enableFreePageReporting",
             {"balloonReclaim": {"enableFreePageReporting": True}}),
        )
        for enabled in (True, False):
            for role, setting, extra in cases:
                with self.subTest(enabled=enabled, role=role, setting=setting):
                    proc = self.helm_template({role: {"enabled": enabled, "extraConfig": extra}})
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(f"{role}.extraConfig.{setting} was removed in v0.9.2", proc.stderr)

    def test_projected_runtime_and_private_owner_volumes(self) -> None:
        profile = helm_profile("ha-pg-registry.yaml")
        docs = self.render_chart(profile)
        apps = {d["metadata"]["labels"]["app.kubernetes.io/component"]: d for d in docs
                if d["kind"] in ("StatefulSet", "DaemonSet", "Deployment")}
        self.assertEqual(set(apps), {"node-agent", "controller", "gateway"})
        for role, app in apps.items():
            with self.subTest(role=role):
                pod = app["spec"]["template"]["spec"]
                containers = {c["name"]: c for c in pod["containers"]}
                volumes = {v["name"]: v for v in pod["volumes"]}
                self.assertEqual(volumes["runtime-private"]["emptyDir"]["medium"], "Memory")
                raw = volumes["projected"]["projected"]
                inputs = {item["path"]: s["secret"]["name"] for s in raw["sources"] if "secret" in s
                          for item in s["secret"]["items"]}
                for c in (pod["initContainers"][0], containers["secret-sync"]):
                    self.assertEqual(c["image"], containers[role]["image"])
                    self.assertEqual(c["args"][0], "secret-sync")
                    self.assertEqual("--once" in c["args"], c is pod["initContainers"][0])
                    self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
                    mounts = {m["name"]: m for m in c["volumeMounts"]}
                    self.assertTrue(mounts["projected"]["readOnly"])
                    self.assertNotIn("subPath", mounts["projected"])
                    self.assertFalse(mounts["runtime-private"].get("readOnly", False))
                mounts = {m["name"]: m for m in containers[role]["volumeMounts"]}
                self.assertNotIn("projected", mounts)
                self.assertTrue(mounts["runtime-private"]["readOnly"])
                if role == "controller":
                    self.assertEqual(app["kind"], "StatefulSet")
                    self.assertEqual(app["spec"]["replicas"], 3)
                    self.assertEqual(app["spec"]["updateStrategy"]["type"], "RollingUpdate")
                    self.assertEqual(app["spec"]["volumeClaimTemplates"][0]["metadata"]["name"], "controller-data")
                    self.assertNotIn("controller-data", volumes)
                    self.assertEqual(mounts["controller-data"]["mountPath"], "/srv/controller")
                    self.assertEqual(mounts["controller-data"]["subPath"], "data")
                    self.assertIn("--data-dir=/mnt/controller-data/data", pod["initContainers"][0]["args"])
                    self.assertEqual(inputs["api-key-sha256"], "cellglen-api-keys")
                    self.assertEqual(inputs["previous-api-key-sha256"], inputs["api-key-sha256"])
                    keys = [s["secret"] for s in raw["sources"] if s.get("secret", {}).get("name") == inputs["api-key-sha256"]]
                    self.assertCountEqual(keys, [
                        {"name": "cellglen-api-keys", "items": [{"key": "apiKeySha256", "path": "api-key-sha256"}]},
                        {"name": "cellglen-api-keys", "optional": True,
                         "items": [{"key": "previousApiKeySha256", "path": "previous-api-key-sha256"}]},
                    ])
                    self.assertEqual(inputs["private/postgres.dsn"], "ha-writer")
                if role == "node-agent":
                    self.assertNotIn("private/postgres.dsn", inputs)
                if role == "gateway":
                    self.assertEqual(inputs["private/postgres.dsn"], "registry-reader")
                    self.assertIn("private/role-tls/tls.key", inputs)
                    self.assertIn("private/public-tls/tls.key", inputs)
                else:
                    self.assertIn("private/tls/tls.key", inputs)
                    self.assertEqual(inputs["private/template-store-credentials.json"], "template-access")
                    self.assertEqual(inputs["private/checkpoint-store-credentials.json"], "checkpoint-access")
                if role != "node-agent":
                    self.assertEqual(inputs["private/tcp-tls/tls.key"], role + "-tcp")
                    service = next(d for d in docs if d["kind"] == "Service" and d["metadata"]["name"] == "cellglen-" + role)
                    port = next(p for p in service["spec"]["ports"] if p["name"] == "tcp-sni")
                    self.assertEqual(port["port"], 9444)
                    self.assertIn({"containerPort": 9444, "name": port["targetPort"], "protocol": "TCP"}, containers[role]["ports"])

    def test_storage_and_memory_profiles(self) -> None:
        docs = self.render_chart(helm_profile("host-systemd.yaml"))
        node = next(d for d in docs if d["kind"] == "DaemonSet")["spec"]["template"]["spec"]
        agent = next(c for c in node["containers"] if c["name"] == "node-agent")
        self.assertNotIn("memory", agent["resources"]["limits"])
        policy = next(v for v in node["volumes"] if v["name"] == "vmm-helper-policy")
        self.assertEqual(policy["hostPath"], {"path": "/etc/kvm/policy.json", "type": "File"})
        self.assertIn({"name": policy["name"], "mountPath": "/etc/cellglen/vmm-helper.json", "readOnly": True},
                      agent["volumeMounts"])
        controller = next(d for d in docs if d["kind"] == "StatefulSet")
        data = next(v for v in controller["spec"]["template"]["spec"]["volumes"] if v["name"] == "controller-data")
        self.assertEqual(data["persistentVolumeClaim"]["claimName"], "prior-owner")

        docs = self.render_chart({"controller": {"postgres": {"enabled": False}, "nodes": [], "replicas": 1,
                                                  "persistence": {"enabled": True}}, "nodeAgent": {"enabled": False}})
        local = next(d for d in docs if d["kind"] == "Deployment")
        self.assertEqual(local["spec"]["strategy"]["type"], "Recreate")
        pvc = next(d for d in docs if d["kind"] == "PersistentVolumeClaim")
        data = next(v for v in local["spec"]["template"]["spec"]["volumes"] if v["name"] == "controller-data")
        self.assertEqual(data["persistentVolumeClaim"]["claimName"], pvc["metadata"]["name"])

    def test_sharedfs_quota_modes(self) -> None:
        export = {"name": "scratch", "hostPath": "/srv/scratch", "readOnly": False, "maxInodes": 1_000_001}
        overrides = {"nodeAgent": {"worker": {"sharedFS": {"enabled": True, "exports": [export]}}}}
        validator = jsonschema.Draft7Validator(self.values_schema)
        for mode in (None, "", "local"):
            with self.subTest(quotaMode=mode):
                if mode is not None:
                    export["quotaMode"] = mode
                with self.assertRaises(jsonschema.ValidationError):
                    validator.validate(deep_merge(self.default_values, overrides))
                export["maxInodes"] = 1_000_000
                validator.validate(deep_merge(self.default_values, overrides))
                export["maxInodes"] = 1_000_001
        export["quotaMode"] = "external"
        validator.validate(deep_merge(self.default_values, overrides))
        docs = self.render_chart(overrides)
        cfg = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertEqual(cfg["worker"]["sharedFS"]["exports"], [export])

    def test_psi_only_mounts_host_cgroups_read_only(self) -> None:
        docs = self.render_chart(helm_profile("volumes-sharedfs.yaml"))
        pod = next(d for d in docs if d["kind"] == "DaemonSet")["spec"]["template"]["spec"]
        agent = next(c for c in pod["containers"] if c["name"] == "node-agent")
        volume = next(v for v in pod["volumes"] if v["name"] == "cgroup-root")
        self.assertEqual(volume["hostPath"], {"path": "/sys/fs/cgroup", "type": "Directory"})
        self.assertIn({"name": "cgroup-root", "mountPath": "/sys/fs/cgroup", "readOnly": True},
                      agent["volumeMounts"])
        raw = next(v["projected"] for v in pod["volumes"] if v["name"] == "projected")
        paths = {i["path"] for s in raw["sources"] if "secret" in s for i in s["secret"]["items"]}
        self.assertNotIn("private/postgres.dsn", paths)
        node_cfg = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertEqual(node_cfg["volumes"]["catalogMode"], "controller")
        self.assertNotIn("postgresDsnFile", node_cfg["volumes"])
        controller_cfg = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        self.assertEqual(controller_cfg["checkpointGC"], {
            "enabled": True, "interval": "15m", "gracePeriod": 172800000000000,
            "leaseDuration": "6m", "concurrency": 8,
        })
        egress = {d["metadata"]["labels"]["app.kubernetes.io/component"]: d["spec"]["egress"]
                  for d in docs if d["kind"] == "NetworkPolicy"}
        pg = {"ports": [{"protocol": "TCP", "port": 15432}], "to": [{"ipBlock": {"cidr": "192.0.2.9/32"}}]}
        self.assertIn(pg, egress["controller"])
        self.assertEqual({(p["protocol"], p["port"]) for rule in egress["node-agent"] for p in rule["ports"]},
                         {("UDP", 53), ("TCP", 53), ("TCP", 443), ("TCP", 8443)})

    def test_http_event_outboxes_render_per_role(self) -> None:
        controller = {"httpEndpoint": "https://events.example.test/controller",
                      "outboxDir": "/var/lib/cellglen/controller/outbox",
                      "headersFile": "/var/lib/cellglen/controller/events-headers.json",
                      "caFile": "/var/lib/cellglen/controller/events-ca.pem"}
        node = {"httpEndpoint": "https://events.example.test/node",
                "outboxDir": "/var/lib/cellglen/node/outbox", "batchSize": 32,
                "headersFile": "/var/lib/cellglen/node/events-headers.json",
                "caFile": "/var/lib/cellglen/node/events-ca.pem"}
        docs = self.render_chart({
            "controller": {"config": {"eventSink": controller}},
            "nodeAgent": {"config": {"eventSink": node}},
        })
        self.assertEqual(self.extract_configmap_json(docs, "-controller-config", "controller.json")["eventSink"],
                         controller)
        self.assertEqual(self.extract_configmap_json(docs, "-node-agent-config", "node.json")["eventSink"], node)
        for field, value in (("outboxDir", 7), ("headersFile", "headers.json"), ("caFile", True)):
            with self.subTest(field=field):
                invalid = self.helm_template({"nodeAgent": {"config": {"eventSink": {**node, field: value}}}})
                self.assertNotEqual(invalid.returncode, 0)
                self.assertIn(field, invalid.stderr)

    def test_event_sink_http_files_require_an_appropriate_endpoint(self) -> None:
        for role in ("controller", "nodeAgent"):
            for sink in (
                {"headersFile": "/etc/headers.json"},
                {"caFile": "/etc/ca.pem"},
                {"jsonlPath": "/var/lib/events.jsonl", "headersFile": "/etc/headers.json"},
                {"jsonlPath": "/var/lib/events.jsonl", "caFile": "/etc/ca.pem"},
                {"httpEndpoint": "http://127.0.0.1/events", "caFile": "/etc/ca.pem"},
                {"httpEndpoint": "https://events.example.test", "jsonlPath": "/var/lib/events.jsonl",
                 "headersFile": "/etc/headers.json"},
            ):
                with self.subTest(role=role, sink=sink):
                    invalid = self.helm_template({role: {"config": {"eventSink": sink}}})
                    self.assertNotEqual(invalid.returncode, 0)
                    self.assertIn(f"{role}.config.eventSink", invalid.stderr.replace("/", "."))

        jsonl = {"jsonlPath": "/var/lib/events.jsonl"}
        loopback = {"httpEndpoint": "http://127.0.0.1/events", "headersFile": "/etc/headers.json"}
        docs = self.render_chart({"controller": {"config": {"eventSink": jsonl}},
                                  "nodeAgent": {"config": {"eventSink": loopback}}})
        self.assertEqual(self.extract_configmap_json(docs, "-controller-config", "controller.json")["eventSink"], jsonl)
        self.assertEqual(self.extract_configmap_json(docs, "-node-agent-config", "node.json")["eventSink"], loopback)

    def test_node_volume_limits_are_scoped_to_local_backend(self) -> None:
        validator = jsonschema.Draft7Validator(self.values_schema)
        profile = helm_profile("volumes-sharedfs.yaml")
        for invalid in ({"maxTotalBytes": 8 << 30}, {"catalogMode": "local-sqlite"}):
            field = next(iter(invalid))
            with self.subTest(field=field):
                overrides = deep_merge(profile, {"nodeAgent": {"config": {"volumes": invalid}}})
                with self.assertRaises(jsonschema.ValidationError):
                    validator.validate(deep_merge(self.default_values, overrides))
                proc = self.helm_template(overrides)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(field, proc.stderr)
                bypass = self.helm_template(deep_merge(profile, {"nodeAgent": {"extraConfig": {"volumes": invalid}}}))
                self.assertNotEqual(bypass.returncode, 0)
                self.assertIn(field, bypass.stderr)

        docs = self.render_chart(deep_merge(profile, {"nodeAgent": {
            "config": {"volumes": {"maxTotalBytes": 0, "catalogMode": "controller"}},
        }}))
        volumes = self.extract_configmap_json(docs, "-node-agent-config", "node.json")["volumes"]
        self.assertEqual(volumes["catalogMode"], "controller")
        self.assertEqual(volumes["maxTotalBytes"], 0)

        for backend in ({}, {"backend": "local"}):
            local = {**backend, "catalogMode": "local-sqlite", "maxTotalBytes": 8 << 30}
            with self.subTest(local=local):
                docs = self.render_chart({"nodeAgent": {"config": {"volumes": local}}})
                self.assertEqual(self.extract_configmap_json(docs, "-node-agent-config", "node.json")["volumes"], local)

    def test_node_volume_profile_host_socket_override(self) -> None:
        profile = helm_profile("volumes-sharedfs.yaml")
        docs = self.render_chart(deep_merge(profile, {"nodeAgent": {"vmmHelper": {"hostSocketType": "Socket"}}}))
        pod = next(d for d in docs if d["kind"] == "DaemonSet")["spec"]["template"]["spec"]
        vol = next(v for v in pod["volumes"] if v["name"] == "vmm-helper-socket")
        self.assertEqual(vol["hostPath"], {"path": "/run/cellglen/vmm-helper.sock", "type": "Socket"})

    def test_rollout_delay_bounds_and_disable(self) -> None:
        for delay in (0, 30):
            with self.subTest(delay=delay):
                config = {"preStopSleepSeconds": delay, "shutdownDrainDelaySeconds": delay,
                          "terminationGracePeriodSeconds": 61}
                docs = self.render_chart({
                    "controller": {**config, "config": {"checkpointGC": {"enabled": False}}},
                    "gateway": {**config, "enabled": True},
                })
                cfg = self.extract_configmap_json(docs, "-controller-config", "controller.json")
                self.assertEqual(cfg["checkpointGC"], {"enabled": False})
                for role in ("controller", "gateway"):
                    app = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cellglen-" + role)
                    pod = app["spec"]["template"]["spec"]
                    main = next(c for c in pod["containers"] if c["name"] == role)
                    if delay == 0:
                        self.assertNotIn("lifecycle", main)
                        self.assertFalse(any(a.startswith("-shutdown-drain-delay") for a in main["args"]))
                    else:
                        self.assertIn("-shutdown-drain-delay=30s", main["args"])
                        self.assertEqual(main["lifecycle"]["preStop"]["exec"]["command"],
                                         ["cellglen", "drain-wait", "--duration=30s"])
        for role in ("controller", "gateway"):
            with self.subTest(role=role):
                proc = self.helm_template({role: {"enabled": True, "preStopSleepSeconds": 30,
                                                  "shutdownDrainDelaySeconds": 15, "terminationGracePeriodSeconds": 45}})
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(f"must be less than {role}.terminationGracePeriodSeconds", proc.stderr)

    def test_monitor_secret_selectors_and_failover_endpoints(self) -> None:
        profile = helm_profile("servicemonitor.yaml")
        docs = self.render_chart(profile)
        ingress = next(d["spec"]["ingress"] for d in docs
                       if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cellglen-controller")
        self.assertNotIn("prometheus-operator", json.dumps(ingress))
        self.assertTrue(any(peer in rule["from"] and {"port": 8443, "protocol": "TCP"} in rule["ports"]
                            for rule in ingress for peer in profile["networkPolicy"]["controllerIngressFrom"]))
        controller = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cellglen-controller")
        self.assertEqual(controller["spec"]["strategy"]["type"], "RollingUpdate")
        endpoints = {e["path"]: e for d in docs if d["kind"] == "ServiceMonitor" for e in d["spec"]["endpoints"]}
        self.assertEqual(set(endpoints), {"/v1/diagnostics/red/metrics", "/v1/diagnostics/failover/metrics",
                                          "/v1/diagnostics/nodes/node-a/metrics", "/v1/diagnostics/nodes/node-b/metrics", "/metrics"})
        for path, endpoint in endpoints.items():
            secret = ({"name": "gateway-scrape", "key": "gateway-token"} if path == "/metrics"
                      else {"name": "controller-scrape", "key": "raw"})
            self.assertEqual(endpoint["authorization"], {"type": "Bearer", "credentials": secret})
            self.assertFalse(endpoint["followRedirects"])
        gateway = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cellglen-gateway")
        projected = next(v["projected"] for v in gateway["spec"]["template"]["spec"]["volumes"] if v["name"] == "projected")
        self.assertIn({"secret": {"name": "gateway-scrape", "items": [{"key": "gateway-token", "path": "private/metrics-token"}]}},
                      projected["sources"])
        self.assertNotIn("controller-scrape", str(projected))

    def test_controller_monitor_uses_projected_read_only_token(self) -> None:
        secret = {"name": "controller-read-only-scrape", "key": "token"}
        docs = self.render_chart({
            "gateway": {"enabled": True},
            "monitoring": {"serviceMonitor": {"enabled": True, "controllerTokenSecret": secret}},
        })
        cfg = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        self.assertEqual(cfg["metricsTokenFile"], "/run/cellglen-runtime/private/metrics-token")
        self.assertNotIn("metricsApiKeySha256", cfg)
        controller = "cellglen-controller"
        monitor = next(d["spec"] for d in docs if d["kind"] == "ServiceMonitor" and d["metadata"]["name"] == controller)
        for endpoint in monitor["endpoints"]:
            self.assertEqual(endpoint["authorization"], {"type": "Bearer", "credentials": secret})
        projections = {}
        for d in docs:
            if d["kind"] in ("DaemonSet", "Deployment", "StatefulSet"):
                pod = d["spec"]["template"]["spec"]
                projections[d["metadata"]["name"]] = next(
                    v["projected"]["sources"] for v in pod["volumes"] if v["name"] == "projected")
        self.assertIn({"secret": {"name": secret["name"], "items": [
            {"key": secret["key"], "path": "private/metrics-token"},
        ]}}, projections[controller])
        self.assertIn("cellglen-api-keys", {s["secret"]["name"] for s in projections[controller] if "secret" in s})
        for role in ("cellglen-gateway", "cellglen-node-agent"):
            self.assertNotIn(secret["name"], {s["secret"]["name"] for s in projections[role] if "secret" in s})
        conflict = self.helm_template({
            "monitoring": {"serviceMonitor": {"enabled": True, "controllerTokenSecret": secret}},
            "controller": {"config": {"metricsApiKeySha256": "a" * 64}},
        })
        self.assertNotEqual(conflict.returncode, 0)
        self.assertIn("controllerTokenSecret cannot be combined", conflict.stderr)

    def test_controller_metrics_config_modes_are_exclusive(self) -> None:
        digest = {"metricsApiKeySha256": "a" * 64}
        token = {"metricsTokenFile": "/var/lib/cellglen/controller/metrics-token"}
        for settings in (digest, token):
            with self.subTest(settings=settings):
                docs = self.render_chart({"controller": {"config": settings}})
                cfg = self.extract_configmap_json(docs, "-controller-config", "controller.json")
                self.assertEqual({k: cfg[k] for k in digest.keys() | token.keys() if k in cfg}, settings)
        conflict = self.helm_template({"controller": {"config": {**digest, **token}}})
        self.assertNotEqual(conflict.returncode, 0)
        self.assertIn("only one of controller metricsApiKeySha256 or metricsTokenFile", conflict.stderr)

    def test_gateway_directory_modes_preserve_legacy_postgres(self) -> None:
        for mode, legacy in (("static", False), ("postgres", False), ("", True)):
            with self.subTest(mode=mode, legacy=legacy):
                docs = self.render_chart({
                    "gateway": {
                        "enabled": True,
                        "nodeRegistry": {"mode": mode},
                        "config": {"nodeRegistry": {"enabled": legacy, "pollIntervalSeconds": 19}},
                        "postgres": {"existingSecret": "registry-reader", "dsnKey": "readonly.dsn"},
                    }
                })
                cfg = self.extract_configmap_json(docs, "-gateway-config", "gateway.json")
                gateway = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cellglen-gateway")
                projected = next(v["projected"] for v in gateway["spec"]["template"]["spec"]["volumes"] if v["name"] == "projected")
                self.assertEqual(cfg.get("directoryMode", ""), mode)
                reader = {"secret": {"name": "registry-reader", "items": [{"key": "readonly.dsn", "path": "private/postgres.dsn"}]}}
                if mode == "static":
                    self.assertTrue(cfg["nodes"])
                    self.assertNotIn("nodeRegistry", cfg)
                    self.assertNotIn("postgresDsnFile", cfg)
                    self.assertNotIn(reader, projected["sources"])
                else:
                    self.assertEqual(cfg["nodeRegistry"], {"enabled": True, "pollIntervalSeconds": 19})
                    self.assertEqual(cfg["postgresDsnFile"], "/run/cellglen-runtime/private/postgres.dsn")
                    self.assertIn(reader, projected["sources"])

    def test_controller_directory_aggregate_monitor_and_strict_configs(self) -> None:
        public_keys = {"e1": "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="}
        urls = ["https://cellglen-controller.cellglen-system.svc.cluster.local:8443", "https://standby.example.test"]
        controllers = [{"commonName": "controller"}, {"commonName": "controller-next"}]
        tiers = {"enabled": False, "intervalSeconds": 12}
        overrides = {
            "controller": {
                "nodes": [],
                "streamSigningKey": {"existingSecret": "directory-signer", "key": "seed"},
                "otlpHeaders": {"existingSecret": "controller-otlp", "key": "headers.json"},
                "config": {
                    "nodeRegistry": {"enabled": True},
                    "controlPlaneUrls": urls,
                    "controllerIdentities": controllers,
                    "dataGatewayIdentities": [{"commonName": "data-gateway"}],
                    "metricsIdentity": {"commonName": "collector"},
                    "streamSigningKeyId": "e1",
                    "sandboxMetrics": tiers,
                    "otlp": {"enabled": False, "queueSize": 20},
                    "tcpDomain": "tcp.example.test",
                    "tcpPublicPort": 9445,
                },
                "extraConfig": {"otlp": {"queueSize": 32}},
            },
            "gateway": {
                "enabled": True,
                "nodeRegistry": {"mode": "controller"},
                "postgres": {"existingSecret": "do-not-mount"},
                "config": {"nodeRegistry": {"enabled": True}, "streamVerifyKeys": public_keys},
                "extraConfig": {"managementBodyTimeoutSeconds": 22},
            },
            "nodeAgent": {
                "config": {"metricsIdentity": "collector", "streamVerifyKeys": public_keys, "sandboxMetrics": tiers},
                "extraConfig": {"nodeResources": {"memoryPoolBytes": 1073741824}},
            },
            "monitoring": {"serviceMonitor": {"enabled": True}},
            "networkPolicy": {"enabled": True, "nodeCIDRs": ["192.0.2.7/32"], "postgresCIDRs": ["192.0.2.1/32"]},
        }
        forbidden = self.helm_template(deep_merge(overrides, {"gateway": {"extraConfig": {"postgresDsnFile": "/mounted/secret"}}}))
        self.assertNotEqual(forbidden.returncode, 0)
        self.assertIn("controller-backed gateway cannot render", forbidden.stderr)
        conflicting = self.helm_template(deep_merge(overrides, {"gateway": {"extraConfig": {"directoryMode": "postgres"}}}))
        self.assertNotEqual(conflicting.returncode, 0)
        self.assertIn("controller-backed gateway", conflicting.stderr)
        for volume in ({"catalogMode": "postgres"}, {"postgresDsnFile": "/mounted/secret"}):
            with self.subTest(extra_volume=volume):
                direct = self.helm_template(deep_merge(overrides, {"nodeAgent": {"extraConfig": {"volumes": volume}}}))
                self.assertNotEqual(direct.returncode, 0)
                self.assertIn("node-agent volumes cannot use direct PostgreSQL", direct.stderr)
        docs = self.render_chart(overrides)
        c = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        g = self.extract_configmap_json(docs, "-gateway-config", "gateway.json")
        n = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertEqual(g["directoryMode"], "controller")
        self.assertEqual(g["nodes"], [])
        self.assertFalse({"postgresDsnFile", "postgresSchema", "postgresTlsPolicy", "nodeRegistry"} & g.keys())
        self.assertEqual(c["controlPlaneUrls"], urls)
        self.assertEqual(c["controllerIdentities"], controllers)
        self.assertEqual(c["dataGatewayIdentities"], [{"commonName": "data-gateway"}])
        self.assertEqual(c["metricsIdentity"], {"commonName": "collector"})
        self.assertEqual(c["streamSigningKeyFile"], "/run/cellglen-runtime/private/stream-signing.key")
        self.assertEqual(c["streamSigningKeyId"], "e1")
        self.assertEqual(c["otlp"], {"enabled": False, "queueSize": 32, "headersFile": "/run/cellglen-runtime/private/otlp-headers.json"})
        self.assertEqual(c["sandboxMetrics"], tiers)
        self.assertEqual(c["tcpPublicPort"], 9445)
        self.assertNotIn("tcpTlsListen", c)
        self.assertEqual(g["managementBodyTimeoutSeconds"], 22)
        self.assertEqual(n["controlPlaneUrl"], urls[0])
        self.assertEqual(n["metricsIdentity"], "collector")
        self.assertEqual(n["sandboxMetrics"], tiers)
        self.assertEqual(n["nodeResources"]["memoryPoolBytes"], 1073741824)
        for cfg in (g, n):
            self.assertEqual(cfg["controlPlaneUrls"], urls)
            self.assertEqual(cfg["controllerIdentities"], controllers)
            self.assertEqual(cfg["streamVerifyKeys"], public_keys)
        for d in docs:
            if d["kind"] not in ("Deployment", "StatefulSet", "DaemonSet"):
                continue
            pod = d["spec"]["template"]["spec"]
            projected = next(v["projected"] for v in pod["volumes"] if v["name"] == "projected")
            sources = {s["secret"]["name"] for s in projected["sources"] if "secret" in s}
            name = d["metadata"]["name"]
            self.assertEqual("directory-signer" in sources, name == "cellglen-controller")
            self.assertEqual("controller-otlp" in sources, name == "cellglen-controller")
            if name in {"cellglen-gateway", "cellglen-node-agent"}:
                self.assertNotIn("do-not-mount", sources)
                self.assertNotIn("cellglen-postgres-dsn", sources)
                self.assertNotIn("postgres.dsn", json.dumps(projected))
        monitor = next(d for d in docs if d["kind"] == "ServiceMonitor" and d["metadata"]["name"] == "cellglen-controller")
        paths = {e["path"] for e in monitor["spec"]["endpoints"]}
        self.assertEqual(paths, {"/v1/diagnostics/red/metrics", "/v1/diagnostics/nodes/metrics"})
        self.assertNotIn("http_sd_configs", json.dumps(monitor))
        pinned = self.render_chart(deep_merge(overrides, {"monitoring": {"serviceMonitor": {"nodeIds": ["node-b"]}}}))
        monitor = next(d for d in pinned if d["kind"] == "ServiceMonitor" and d["metadata"]["name"] == "cellglen-controller")
        self.assertEqual({e["path"] for e in monitor["spec"]["endpoints"]},
                         {"/v1/diagnostics/red/metrics", "/v1/diagnostics/nodes/node-b/metrics"})
        policies = {d["metadata"]["name"]: d["spec"] for d in docs if d["kind"] == "NetworkPolicy"}
        for direction, field, source, peer in (("ingress", "from", "controller", "gateway"),
                                                ("egress", "to", "gateway", "controller")):
            rules = policies[f"cellglen-{source}"][direction]
            self.assertTrue(any(
                rule["ports"] == [{"protocol": "TCP", "port": 8443}]
                and any(sel.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component") == peer
                        for sel in rule.get(field, []))
                for rule in rules
            ), f"controller directory blocked by {source} {direction}")
        for role in ("gateway", "node-agent"):
            self.assertFalse(any(p["port"] == 5432 for rule in policies[f"cellglen-{role}"]["egress"] for p in rule["ports"]))

        # A directory served by a Firecracker builder has host-IP endpoints.
        builder = self.render_chart(deep_merge(overrides, {"controller": {
            "persistence": {"enabled": True},
            "templateBuild": {"enabled": True, "store": {"localDir": "/srv/bundles"}},
        }}))
        for rendered, expected in ((docs, False), (builder, True)):
            gateway = next(d["spec"] for d in rendered
                           if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cellglen-gateway")
            directory = next(rule for rule in gateway["egress"] if rule["ports"] == [{"protocol": "TCP", "port": 8443}])
            self.assertEqual({"ipBlock": {"cidr": "192.0.2.7/32"}} in directory["to"], expected)

        if shutil.which("go"):
            with tempfile.TemporaryDirectory(prefix="cellglen-cfgcheck-directory-") as d:
                cmd = ["go", "run", "./cmd/cellglen", "config", "check", "-o", "json"]
                for role, payload in (("controller", c), ("node", n), ("gateway", g)):
                    path = Path(d) / f"{role}.json"
                    path.write_text(json.dumps(payload), encoding="utf-8")
                    path.chmod(0o600)
                    cmd += [f"--{role}", str(path)]
                proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
                self.assertEqual(proc.returncode, 0, f"config check failed:\n{proc.stdout}\n{proc.stderr}")
                self.assertTrue(json.loads(proc.stdout)["data"]["ok"])

    def test_cert_manager_credentials_are_role_separated(self) -> None:
        public_ca = {"ca": {"configMap": {"name": "cellglen-public-ca", "key": "ca.crt"}}}
        docs = self.render_chart({
            "certManager": {"enabled": True, "nodeName": "kvm-worker-1",
                            "controllerSANs": {"dnsNames": ["api.example.test"]}},
            "gateway": {"enabled": True},
            "nodeAgent": {"config": {"metricsIdentity": "prometheus"}},
            "monitoring": {"serviceMonitor": {
                "enabled": True, "tlsConfig": public_ca, "gatewayTlsConfig": public_ca,
            }},
        })
        certs = {d["spec"]["secretName"]: d["spec"] for d in docs if d["kind"] == "Certificate"}
        ca = next(secret for secret, spec in certs.items() if spec.get("isCA"))
        self.assertEqual(set(certs[ca]["usages"]), {"cert sign", "crl sign"})
        self.assertEqual({(spec.get("commonName"), tuple(sorted(set(spec.get("usages", [])) - {"digital signature"})))
                          for spec in certs.values() if not spec.get("isCA")}, {
            ("controller", ("client auth", "server auth")),
            ("data-gateway", ("client auth",)),
            (None, ("server auth",)),
            ("node-a", ("client auth", "server auth")),
            ("prometheus", ("client auth",)),
        })
        issuers = {d["metadata"]["name"]: d["spec"] for d in docs if d["kind"] == "Issuer"}
        for spec in certs.values():
            if not spec.get("isCA"):
                self.assertEqual(issuers[spec["issuerRef"]["name"]], {"ca": {"secretName": ca}})
        self.assertIn("api.example.test", certs["cellglen-controller-cert"]["dnsNames"])
        self.assertIn("node-a.cellglen.example.test", certs["cellglen-node-agent-cert"]["dnsNames"])
        roles = {
            "cellglen-controller": {"cellglen-controller-cert"},
            "cellglen-gateway": {"cellglen-gateway-role-cert", "cellglen-gateway-public-cert"},
            "cellglen-node-agent": {"cellglen-node-agent-cert"},
        }
        for d in docs:
            if d["kind"] not in ("Deployment", "DaemonSet", "StatefulSet"):
                continue
            pod = d["spec"]["template"]["spec"]
            sources = next(v["projected"]["sources"] for v in pod["volumes"] if v["name"] == "projected")
            projected = {s["secret"]["name"] for s in sources if "secret" in s}
            self.assertEqual(projected & certs.keys(), roles[d["metadata"]["name"]])
            if d["kind"] == "DaemonSet":
                required = pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
                self.assertEqual(required["nodeSelectorTerms"], [{"matchFields": [
                    {"key": "metadata.name", "operator": "In", "values": ["kvm-worker-1"]}
                ]}])
        for d in docs:
            if d["kind"] == "ServiceMonitor":
                role = ("cellglen-controller-cert" if d["metadata"]["name"].endswith("controller")
                        else "cellglen-gateway-public-cert")
                for endpoint in d["spec"]["endpoints"]:
                    tls = endpoint["tlsConfig"]
                    self.assertEqual(tls["ca"], public_ca["ca"])
                    self.assertIn(tls["serverName"], certs[role]["dnsNames"])
        c = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        n = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertEqual(c["metricsIdentity"], {"commonName": "prometheus"})
        self.assertEqual(n["metricsIdentity"], "prometheus")

    def test_node_agent_monitor_uses_cert_manager_metrics_leaf(self) -> None:
        docs = self.render_chart({
            "certManager": {"enabled": True},
            "monitoring": {"serviceMonitor": {"nodeAgent": {"enabled": True}}},
            "nodeAgent": {"port": 19443},
            "networkPolicy": {"enabled": True, "nodeCIDRs": ["192.0.2.7/32"],
                              "controllerIngressFrom": [{"ipBlock": {"cidr": "198.51.100.7/32"}}]},
        })
        monitors = {d["metadata"]["name"]: d["spec"] for d in docs if d["kind"] == "ServiceMonitor"}
        self.assertEqual(set(monitors), {"cellglen-node-agent"})
        monitor = monitors["cellglen-node-agent"]
        service = next(d for d in docs if d["kind"] == "Service" and d["metadata"]["name"] == "cellglen-node-agent")
        for key, value in monitor["selector"]["matchLabels"].items():
            self.assertEqual(service["metadata"]["labels"][key], value)
        self.assertEqual(monitor["namespaceSelector"], {"matchNames": ["cellglen-system"]})
        endpoint, = monitor["endpoints"]
        self.assertEqual(endpoint["path"], "/metrics")
        self.assertEqual(endpoint["port"], service["spec"]["ports"][0]["name"])
        self.assertEqual(endpoint["scheme"], "https")
        self.assertFalse(endpoint["followRedirects"])
        self.assertNotIn("authorization", endpoint)
        tls = endpoint["tlsConfig"]
        certs = {d["spec"]["secretName"]: d["spec"] for d in docs if d["kind"] == "Certificate"}
        metrics_secret = "cellglen-metrics-cert"
        self.assertEqual(set(certs[metrics_secret]["usages"]), {"digital signature", "client auth"})
        self.assertEqual(tls["ca"], {"secret": {"name": metrics_secret, "key": "ca.crt"}})
        self.assertEqual(tls["cert"], {"secret": {"name": metrics_secret, "key": "tls.crt"}})
        self.assertEqual(tls["keySecret"], {"name": metrics_secret, "key": "tls.key"})
        self.assertIn(tls["serverName"], certs["cellglen-node-agent-cert"]["dnsNames"])
        node_cfg = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertEqual(node_cfg["metricsIdentity"], certs[metrics_secret]["commonName"])
        node_ingress = next(d["spec"]["ingress"] for d in docs if
                            d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cellglen-node-agent")
        self.assertIn({
            "from": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {
                "app.kubernetes.io/name": "prometheus", "app.kubernetes.io/managed-by": "prometheus-operator",
            }}}],
            "ports": [{"protocol": "TCP", "port": 19443}],
        }, node_ingress)

    def test_node_agent_monitor_merges_managed_tls_by_field(self) -> None:
        ca = {"configMap": {"name": "scrape-ca", "key": "ca.pem"}}
        for override in ({"serverName": "host-tls.example.test"}, {"ca": ca}):
            with self.subTest(tlsConfig=override):
                docs = self.render_chart({
                    "certManager": {"enabled": True},
                    "monitoring": {"serviceMonitor": {"nodeAgent": {"enabled": True, "tlsConfig": override}}},
                })
                monitor, = [d for d in docs if d["kind"] == "ServiceMonitor"]
                tls = monitor["spec"]["endpoints"][0]["tlsConfig"]
                self.assertEqual(tls, {
                    "ca": override.get("ca", {"secret": {"name": "cellglen-metrics-cert", "key": "ca.crt"}}),
                    "cert": {"secret": {"name": "cellglen-metrics-cert", "key": "tls.crt"}},
                    "keySecret": {"name": "cellglen-metrics-cert", "key": "tls.key"},
                    "serverName": override.get("serverName", "cellglen-node-agent.cellglen-system.svc.cluster.local"),
                })

    def test_node_agent_monitor_requires_complete_explicit_client_credentials(self) -> None:
        cert = {"secret": {"name": "client", "key": "tls.crt"}}
        key = {"name": "client", "key": "tls.key"}
        for namespace, tls, missing in (
            ("", {}, "cert"),
            ("", {"serverName": "node.example.test"}, "cert"),
            ("", {"cert": {"secret": {"name": "client"}}, "keySecret": key}, "cert"),
            ("", {"cert": cert}, "keySecret"),
            ("", {"cert": cert, "keySecret": {"key": "tls.key"}}, "keySecret"),
            ("monitoring", {"serverName": "node.example.test"}, "cert"),
            ("monitoring", {"cert": cert}, "keySecret"),
        ):
            with self.subTest(namespace=namespace, tls=tls):
                invalid = self.helm_template({
                    "certManager": {"enabled": bool(namespace)},
                    "monitoring": {"serviceMonitor": {
                        "namespace": namespace, "nodeAgent": {"enabled": True, "tlsConfig": tls},
                    }},
                })
                self.assertNotEqual(invalid.returncode, 0)
                self.assertIn(f"complete {missing} selector", invalid.stderr)
                if namespace:
                    self.assertIn("outside the release namespace", invalid.stderr)

    def test_node_agent_monitor_tls_override_and_service_gates(self) -> None:
        tls = {"ca": {"configMap": {"name": "scrape-ca", "key": "ca.pem"}},
               "cert": {"secret": {"name": "external-scrape-tls", "key": "tls.crt"}},
               "keySecret": {"name": "external-scrape-tls", "key": "tls.key"},
               "serverName": "node-agent.example.test"}
        settings = {"monitoring": {"serviceMonitor": {
            "namespace": "monitoring", "nodeAgent": {"enabled": True, "tlsConfig": tls},
        }}}
        for managed in (False, True):
            with self.subTest(managed=managed):
                docs = self.render_chart(deep_merge(settings, {"certManager": {"enabled": managed}}))
                monitor, = [d for d in docs if d["kind"] == "ServiceMonitor"]
                self.assertEqual(monitor["metadata"]["namespace"], "monitoring")
                self.assertEqual(monitor["spec"]["endpoints"][0]["tlsConfig"], tls)
                self.assertNotIn("authorization", monitor["spec"]["endpoints"][0])
        for node in ({"enabled": False}, {"service": {"enabled": False}}):
            with self.subTest(node=node):
                docs = self.render_chart({
                    "nodeAgent": node,
                    "monitoring": {"serviceMonitor": {"nodeAgent": {"enabled": True}}},
                })
                self.assertFalse(any(d["kind"] == "ServiceMonitor" for d in docs))

    def test_cert_manager_preserves_host_scoped_node_keys(self) -> None:
        docs = self.render_chart({
            "certManager": {"enabled": True, "existingCASecret": "existing-ca", "manageGatewayPublicTLS": False},
            "nodeAgent": {"tls": {"hostTlsDir": "/etc/cellglen/pki"}, "useKubeNodeNameAsId": True},
            "gateway": {"enabled": True},
        })
        cert_specs = [d["spec"] for d in docs if d["kind"] == "Certificate"]
        self.assertFalse(any(c.get("isCA") or c.get("commonName") == "node-a" or not c.get("commonName") for c in cert_specs))
        self.assertEqual([d["spec"] for d in docs if d["kind"] == "Issuer"], [{"ca": {"secretName": "existing-ca"}}])
        node = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
        self.assertEqual(node["tls"]["keyFile"], "/mnt/node-tls/tls.key")
        pods = {d["metadata"]["name"]: d["spec"]["template"]["spec"] for d in docs
                if d["kind"] in ("Deployment", "DaemonSet", "StatefulSet")}
        self.assertNotIn("affinity", pods["cellglen-node-agent"])
        gateway_sources = next(v["projected"]["sources"] for v in pods["cellglen-gateway"]["volumes"] if v["name"] == "projected")
        self.assertIn("cellglen-gateway-public-tls", {s["secret"]["name"] for s in gateway_sources if "secret" in s})

    def test_profile_gateway_and_wildcard_ingress(self) -> None:
        docs = self.render_chart({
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
        self.assertEqual(gw_c["args"], ["serve", "gateway", "-config",
                                       "/run/cellglen-runtime/config/gateway.json", "-shutdown-drain-delay=3s"])
        self.assertEqual(gw_c["lifecycle"]["preStop"]["exec"]["command"], ["cellglen", "drain-wait", "--duration=5s"])
        self.assertEqual(gw_c["livenessProbe"]["httpGet"]["path"], "/healthz")
        self.assertEqual(gw_c["readinessProbe"]["httpGet"]["path"], "/readyz")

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

    def test_node_phase_trace_override(self) -> None:
        for config, extra, expected in (
            ({"phaseTrace": True}, {}, True),
            ({"phaseTrace": False}, {}, False),
            ({"phaseTrace": True}, {"phaseTrace": False}, False),
        ):
            with self.subTest(config=config, extra=extra):
                docs = self.render_chart({"nodeAgent": {"config": config, "extraConfig": extra}})
                node = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
                self.assertIs(node["phaseTrace"], expected)

    def test_profile_privileged_sidecar_vmm_helper(self) -> None:
        ceiling = {
            "version": 1, "mode": "allowlist", "ipv6": {"enabled": True},
            "rules": [{"cidr": "198.51.100.0/24", "protocol": "tcp", "ports": [[443, 443]]}],
            "domains": [{"domain": "*.example.test", "protocol": "tcp", "ports": [[443, 443]]}],
            "dnsServers": ["192.0.2.53"],
        }
        ipv6 = {"guestPrefix": "2001:db8:100::/48", "uplinkPrefix": "2001:db8:200::/112"}
        audit = {"group": 43, "deniedEventsPerSecond": 50}
        docs = self.render_chart({
            "nodeAgent": {
                "worker": {"memBackend": "uffd", "uffdHotset": False},
                "hostPaths": {"netnsDir": "/srv/netns"},
                "vmmHelper": {
                    "mode": "sidecar",
                    "allowCredentialBroker": False,
                    "credentialBrokerPorts": [443, 19443],
                    "netBackend": "cli",
                    "nftBackend": "netlink",
                    "jailerPath": "/opt/cellglen/vmm-jailer",
                    "jailerMemoryMerge": True,
                    "warmPool": "16",
                    "egress": ceiling,
                    "maxDomainSetElements": 1024,
                    "networkIPv6": ipv6,
                    "egressAudit": audit,
                    "sidecar": {
                        "image": {"repository": "registry.example.test/helper", "tag": "custom", "pullPolicy": "Never"},
                        "resources": {"requests": {"cpu": "250m"}, "limits": {"cpu": 2, "memory": "768Mi"}},
                    },
                },
            },
        })
        na_ds = next(d for d in docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "cellglen-node-agent")
        na_pod = na_ds["spec"]["template"]["spec"]
        self.assertTrue(na_pod["hostPID"])
        self.assertTrue(na_pod["hostNetwork"])
        self.assertEqual(na_pod["dnsPolicy"], "ClusterFirstWithHostNet")
        containers = {c["name"]: c for c in na_pod["containers"]}
        self.assertNotIn("vmm-helper", containers)
        init = na_pod["initContainers"]
        names = [c["name"] for c in init]
        stage_i = names.index("stage-helper-policy")
        self.assertEqual(names[stage_i + 1], "vmm-helper")
        helper_c = init[stage_i + 1]
        self.assertEqual(helper_c["restartPolicy"], "Always")
        self.assertEqual(helper_c["startupProbe"], {
            "exec": {"command": [helper_c["command"][0], "socket-check", "--socket=/run/cellglen/vmm-helper.sock"]},
            "periodSeconds": 1, "timeoutSeconds": 2, "failureThreshold": 30,
        })
        self.assertEqual(helper_c["livenessProbe"], {
            "exec": {"command": [
                "/opt/cellglen/vmm-helper", "socket-check", "--socket=/run/cellglen/vmm-helper.sock", "--ping", "--timeout=2s",
            ]},
            "periodSeconds": 10, "timeoutSeconds": 2, "failureThreshold": 3,
        })
        self.assertEqual(helper_c["image"], "registry.example.test/helper:custom")
        self.assertEqual(helper_c["imagePullPolicy"], "Never")
        self.assertEqual(helper_c["resources"], {
            "requests": {"cpu": "250m", "memory": "128Mi"},
            "limits": {"cpu": 2, "memory": "768Mi"},
        })
        self.assertTrue(helper_c["securityContext"]["privileged"])
        self.assertEqual([c["name"] for c in init + na_pod["containers"] if c["securityContext"].get("privileged")],
                         ["vmm-helper"])
        self.assertTrue(helper_c["securityContext"]["readOnlyRootFilesystem"])
        helper_mount = next(m for m in helper_c["volumeMounts"] if m["mountPath"] == "/etc/cellglen")
        self.assertFalse(helper_mount.get("readOnly", False))
        volumes = {v["name"]: v for v in na_pod["volumes"]}
        self.assertEqual(volumes["run-netns"]["hostPath"], {"path": "/srv/netns", "type": "DirectoryOrCreate"})
        for container in init + na_pod["containers"]:
            mounts = [m for m in container["volumeMounts"] if m["name"] == "run-netns" or m["mountPath"] == "/run/netns"]
            self.assertEqual(mounts, [{
                "name": "run-netns", "mountPath": "/run/netns", "mountPropagation": "Bidirectional",
            }] if container["name"] == "vmm-helper" else [])
        self.assertIn("emptyDir", volumes[helper_mount["name"]])
        stage = init[stage_i]
        self.assertIn(helper_mount, stage["volumeMounts"])
        self.assertEqual(stage["securityContext"]["runAsUser"], 0)
        agent_mount = next(m for m in containers["node-agent"]["volumeMounts"] if m["mountPath"] == "/etc/cellglen/vmm-helper.json")
        self.assertTrue(agent_mount["readOnly"])
        policy = next(d for d in docs if "vmm-helper.json" in d.get("data", {}))
        self.assertTrue(policy["immutable"])
        self.assertEqual(volumes[agent_mount["name"]]["configMap"]["name"], policy["metadata"]["name"])
        helper_config = json.loads(policy["data"]["vmm-helper.json"])
        jail_fields = parse_go_struct_json_fields(ROOT / "internal/vmm/firecracker/jail_config.go", "JailConfig")
        self.assertFalse(helper_config.keys() - jail_fields)
        self.assertIs(helper_config["allowCredentialBroker"], False)
        self.assertEqual(helper_config["credentialBrokerPorts"], [443, 19443])
        self.assertEqual(helper_config["netBackend"], "cli")
        self.assertEqual(helper_config["nftBackend"], "netlink")
        self.assertEqual(helper_config["warmPool"], 16)
        self.assertEqual(helper_config["jailerPath"], "/opt/cellglen/vmm-jailer")
        self.assertIs(helper_config["jailerMemoryMerge"], True)
        self.assertEqual(helper_config["egress"], ceiling)
        self.assertEqual(helper_config["maxDomainSetElements"], 1024)
        self.assertEqual(helper_config["networkIPv6"], ipv6)
        self.assertEqual(helper_config["egressAudit"], audit)
        self.assertEqual(helper_c["args"], ["daemon", "--socket", "/run/cellglen/vmm-helper.sock"])
        helper_env = {e["name"]: e["value"] for e in helper_c["env"]}
        self.assertEqual(helper_env["CELLGLEN_VMM_HELPER_NFT_BACKEND"], "netlink")
        self.assertEqual(helper_env["CELLGLEN_VMM_HELPER_WARM_POOL"], "16")
        na_env = {e["name"]: e["value"] for e in containers["node-agent"]["env"]}
        self.assertNotIn("CELLGLEN_FC_MEM_BACKEND", na_env)
        self.assertNotIn("CELLGLEN_VMM_HELPER_NFT_BACKEND", na_env)
        worker = self.extract_configmap_json(docs, "-node-agent-config", "node.json")["worker"]
        self.assertEqual(worker["memBackend"], "uffd")
        self.assertIs(worker["uffdHotset"], False)
        self.assertNotIn("jailerMemoryMerge", worker)

    def test_sidecar_liveness_probe_overrides_and_disable(self) -> None:
        startup = ["/opt/cellglen/custom-helper", "socket-check", "--socket=/run/custom-helper/helper.sock"]
        defaults = {"periodSeconds": 10, "timeoutSeconds": 2, "failureThreshold": 3}
        overrides = {"periodSeconds": 7, "timeoutSeconds": 3, "failureThreshold": 1}
        # Helm removes defaulted keys set to null before schema validation and rendering.
        unset = dict.fromkeys(("enabled", *defaults))
        for name, probe, timing in (
            ("omitted", None, defaults),
            ("partial", {**unset, "periodSeconds": 7}, {**defaults, "periodSeconds": 7}),
            ("overrides", {"enabled": True, **overrides}, overrides),
            ("maximum timeout", {"timeoutSeconds": 30}, {**defaults, "timeoutSeconds": 30}),
            ("disabled", {**unset, "enabled": False}, None),
        ):
            with self.subTest(case=name):
                docs = self.render_chart({"nodeAgent": {
                    "worker": {"helper": "/opt/cellglen/custom-helper"},
                    "vmmHelper": {
                        "mode": "sidecar",
                        "socketPath": "/run/custom-helper/helper.sock",
                        "sidecar": {"livenessProbe": probe},
                    },
                }})
                ds = next(d for d in docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "cellglen-node-agent")
                helper = next(c for c in ds["spec"]["template"]["spec"]["initContainers"] if c["name"] == "vmm-helper")
                self.assertEqual(helper["startupProbe"]["exec"]["command"], startup)
                if timing is None:
                    self.assertNotIn("livenessProbe", helper)
                else:
                    command = [*startup, "--ping", f"--timeout={timing['timeoutSeconds']}s"]
                    self.assertEqual(helper["livenessProbe"], {"exec": {"command": command}, **timing})

    def test_sidecar_liveness_probe_rejects_timeout_above_helper_limit(self) -> None:
        proc = self.helm_template({"nodeAgent": {"vmmHelper": {
            "mode": "sidecar",
            "sidecar": {"livenessProbe": {"timeoutSeconds": 31}},
        }}})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("nodeAgent.vmmHelper.sidecar.livenessProbe.timeoutSeconds", proc.stderr.replace("/", "."))
        self.assertIn("30", proc.stderr)

    def test_sidecar_omitted_defaults_and_explicit_zero(self) -> None:
        profile = helm_profile("sidecar.yaml")
        docs = self.render_chart(profile)
        policy = json.loads(next(d["data"]["vmm-helper.json"] for d in docs if "vmm-helper.json" in d.get("data", {})))
        self.assertNotIn("allowCredentialBroker", policy)
        self.assertNotIn("warmPool", policy)
        docs = self.render_chart(deep_merge(profile, {"nodeAgent": {"vmmHelper": {
            "allowCredentialBroker": True, "warmPool": 0,
        }}}))
        updated = json.loads(next(d["data"]["vmm-helper.json"] for d in docs if "vmm-helper.json" in d.get("data", {})))
        self.assertIs(updated["allowCredentialBroker"], True)
        self.assertEqual(updated["warmPool"], 0)
        self.assertEqual(updated["nodeUID"], 12001)

    def test_profile_monitoring_and_networkpolicy(self) -> None:
        docs = self.render_chart({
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
                "nodeCIDRs": ["192.0.2.7/32"],
                "postgresCIDRs": ["192.0.2.10/32"],
            },
        })
        monitors = {d["metadata"]["name"]: d for d in docs if d["kind"] == "ServiceMonitor"}
        endpoints = monitors["cellglen-controller"]["spec"]["endpoints"]
        self.assertEqual({e["path"] for e in endpoints}, {"/v1/diagnostics/nodes/node-a/metrics", "/v1/diagnostics/red/metrics"})
        for endpoint in endpoints:
            self.assertEqual(endpoint["scheme"], "https")
            self.assertEqual(endpoint["interval"], "15s")
            self.assertEqual(endpoint["authorization"]["type"], "Bearer")
        gateway = monitors["cellglen-gateway"]["spec"]["endpoints"][0]
        self.assertEqual(gateway["path"], "/metrics")
        self.assertNotEqual(gateway["authorization"]["credentials"], endpoints[0]["authorization"]["credentials"])

        ctrl_svc = next(d for d in docs if d["kind"] == "Service" and d["metadata"]["name"] == "cellglen-controller")
        self.assertEqual(ctrl_svc["metadata"]["annotations"]["prometheus.io/scrape"], "true")

        nps = {d["metadata"]["name"]: d for d in docs if d["kind"] == "NetworkPolicy"}
        self.assertEqual(set(nps.keys()), {"cellglen-controller", "cellglen-gateway", "cellglen-node-agent"})
        self.assertNotIn("from", nps["cellglen-gateway"]["spec"]["ingress"][0])
        prometheus = {"namespaceSelector": {}, "podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "prometheus", "app.kubernetes.io/managed-by": "prometheus-operator",
        }}}
        self.assertIn({"from": [prometheus], "ports": [{"protocol": "TCP", "port": 8443}]},
                      nps["cellglen-controller"]["spec"]["ingress"])

    def test_network_policy_metrics_and_external_egress(self) -> None:
        metrics = [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
                    "podSelector": {"matchLabels": {"app": "collector"}}}]
        rules = [
            {"to": [{"ipBlock": {"cidr": "198.51.100.12/32"}}], "ports": [{"protocol": "TCP", "port": 9000}]},
            {"to": [{"podSelector": {"matchLabels": {"app": "otel"}}}],
             "ports": [{"protocol": "TCP", "port": p} for p in (4317, 4318)]},
        ]
        for monitor in (False, True):
            with self.subTest(monitor=monitor):
                docs = self.render_chart({
                    "monitoring": {"serviceMonitor": {"enabled": monitor}},
                    "controller": {"port": 18443, "config": {"tcpListenAddr": "0.0.0.0:9444", "tcpDomain": "tcp.example.test"}},
                    "gateway": {"enabled": True},
                    "networkPolicy": {
                        "enabled": True, "nodeCIDRs": ["192.0.2.7/32"], "metricsIngressFrom": metrics,
                        "gatewayIngressFrom": [{"podSelector": {"matchLabels": {"app": "edge"}}}],
                        "allowExternalHTTPS": False, "extraEgressRules": rules,
                    },
                })
                policies = {d["metadata"]["labels"]["app.kubernetes.io/component"]: d["spec"]
                            for d in docs if d["kind"] == "NetworkPolicy"}
                for role, port in (("controller", 18443), ("gateway", 8444)):
                    scrape = [rule for rule in policies[role]["ingress"] if any(p in metrics for p in rule.get("from", []))]
                    expected = [{"from": metrics, "ports": [{"protocol": "TCP", "port": port}]}]
                    self.assertEqual(scrape, expected if monitor or role == "controller" else [])
                self.assertNotIn("prometheus-operator", json.dumps(policies))
                for role, policy in policies.items():
                    external = [rule for rule in policy["egress"] if any(
                        p["port"] in (443, 9000, 4317, 4318) for p in rule["ports"])]
                    self.assertEqual(external, [] if role == "gateway" else rules)

    def test_node_agent_metrics_ingress_accepts_explicit_peers_without_monitor(self) -> None:
        peers = [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
                  "podSelector": {"matchLabels": {"app": "collector"}}}]
        docs = self.render_chart({"networkPolicy": {
            "enabled": True, "nodeCIDRs": ["192.0.2.7/32"], "metricsIngressFrom": peers,
        }})
        self.assertFalse(any(d["kind"] == "ServiceMonitor" for d in docs))
        ingress = next(d["spec"]["ingress"] for d in docs if
                       d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cellglen-node-agent")
        self.assertIn({"from": peers, "ports": [{"protocol": "TCP", "port": 9443}]}, ingress)
        self.assertNotIn("prometheus-operator", json.dumps(ingress))

    def test_node_agent_default_metrics_ingress_requires_service(self) -> None:
        explicit = [{"podSelector": {"matchLabels": {"app": "collector"}}}]
        for peers in ([], explicit):
            with self.subTest(metricsIngressFrom=peers):
                docs = self.render_chart({
                    "nodeAgent": {"service": {"enabled": False}},
                    "monitoring": {"serviceMonitor": {"nodeAgent": {"enabled": True}}},
                    "networkPolicy": {"enabled": True, "nodeCIDRs": ["192.0.2.7/32"], "metricsIngressFrom": peers},
                })
                self.assertFalse(any(d["kind"] == "ServiceMonitor" for d in docs))
                ingress = next(d["spec"]["ingress"] for d in docs if
                               d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cellglen-node-agent")
                self.assertNotIn("prometheus-operator", json.dumps(ingress))
                if peers:
                    self.assertIn({"from": peers, "ports": [{"protocol": "TCP", "port": 9443}]}, ingress)

    def test_network_policy_custom_ingress_peers(self) -> None:
        controller_peers = [
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}}},
            {"namespaceSelector": {}, "podSelector": {
                "matchExpressions": [{"key": "app", "operator": "In", "values": ["scraper"]}],
            }},
        ]
        gateway_peers = [
            {"podSelector": {"matchExpressions": [{"key": "gateway-client", "operator": "Exists"}]}},
            {"ipBlock": {"cidr": "2001:db8:300::/48", "except": ["2001:db8:300:1::/64"]}},
        ]
        docs = self.render_chart({
            "gateway": {"enabled": True},
            "networkPolicy": {
                "enabled": True,
                "nodeCIDRs": ["192.0.2.7/32"],
                "controllerIngressFrom": controller_peers,
                "gatewayIngressFrom": gateway_peers,
            },
        })
        ingress = {d["metadata"]["labels"]["app.kubernetes.io/component"]: d["spec"]["ingress"][0]
                   for d in docs if d["kind"] == "NetworkPolicy"}
        controller = ingress["controller"]
        self.assertEqual(controller["ports"], [{"protocol": "TCP", "port": 8443}])
        node_peer, *operator_peers = controller["from"]
        self.assertEqual(node_peer["podSelector"]["matchLabels"]["app.kubernetes.io/component"], "node-agent")
        self.assertEqual(operator_peers, controller_peers)
        self.assertEqual(ingress["gateway"], {"ports": [{"protocol": "TCP", "port": 8444}], "from": gateway_peers})

    def test_network_policy_requires_host_inventory(self) -> None:
        for node in ({}, {"vmmHelper": {"mode": "sidecar"}}, {"enabled": False}):
            with self.subTest(node=node):
                proc = self.helm_template({"nodeAgent": node, "networkPolicy": {"enabled": True}})
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("networkPolicy.nodeCIDRs", proc.stderr)

    def test_network_policy_node_cidrs_are_limited_to_management_ports(self) -> None:
        cidrs = ["192.0.2.7/32", "2001:db8:1::/64"]
        for node in ({"vmmHelper": {"mode": "sidecar"}}, {"enabled": False}, {}):
            with self.subTest(node=node):
                docs = self.render_chart({
                    "nodeAgent": node,
                    "gateway": {"enabled": True},
                    "controller": {"config": {"tcpListenAddr": "0.0.0.0:9444", "tcpDomain": "tcp.example.test"}},
                    "networkPolicy": {"enabled": True, "nodeCIDRs": cidrs},
                })
                policies = {d["metadata"]["labels"]["app.kubernetes.io/component"]: d["spec"]
                            for d in docs if d["kind"] == "NetworkPolicy"}

                def cidr_ports(role, direction, peers):
                    return {(peer["ipBlock"]["cidr"], port["protocol"], port["port"])
                            for rule in policies[role][direction] for peer in rule.get(peers, [])
                            if "ipBlock" in peer for port in rule["ports"]}

                for role in ("controller", "gateway"):
                    self.assertEqual(cidr_ports(role, "egress", "to"), {(cidr, "TCP", 9443) for cidr in cidrs})
                self.assertEqual(cidr_ports("controller", "ingress", "from"), {(cidr, "TCP", 8443) for cidr in cidrs})
                self.assertFalse(cidr_ports("gateway", "ingress", "from"))

    def test_stateless_remote_template_build(self) -> None:
        docs = self.render_chart({
            "controller": {
                "persistence": {"enabled": False},
                "templateBuild": {
                    "enabled": True,
                    "backend": "remote",
                    "workDir": "",
                    "remote": REMOTE_TEMPLATE_BUILDER,
                    "store": {
                        "s3": {
                            "enabled": True,
                            "endpoint": "https://s3.example.test",
                            "bucket": "cellglen-templates",
                            "region": "us-east-1",
                            "existingCredentialsSecret": "template-credentials",
                        },
                    },
                },
            },
            "nodeAgent": {"vmmHelper": {"mode": "sidecar"}},
        })
        config = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        build = config["templateBuild"]
        self.assertIn("postgresDsnFile", config)
        self.assertEqual(build["backend"], "remote")
        self.assertEqual(build["remote"], REMOTE_TEMPLATE_BUILDER)
        self.assertEqual(build["store"]["s3"]["Bucket"], "cellglen-templates")
        self.assertNotIn("firecracker", build)
        self.assertNotIn("workDir", build)

        controller = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "cellglen-controller")
        self.assertFalse(any(d["kind"] == "PersistentVolumeClaim" for d in docs))
        pod = controller["spec"]["template"]["spec"]
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(volumes["controller-data"], {"name": "controller-data", "emptyDir": {}})
        self.assertFalse(any("hostPath" in v for v in volumes.values()))
        self.assertNotIn("template-build-work", volumes)
        self.assertNotIn("nodeSelector", pod)
        container = next(c for c in pod["containers"] if c["name"] == "controller")
        self.assertNotIn("template-build-work", {m["name"] for m in container["volumeMounts"]})
        self.assertNotIn("CELLGLEN_VMM_HELPER_SOCKET", {e["name"] for e in container.get("env", [])})

    def test_template_build_backend_specific_config(self) -> None:
        for backend in ("firecracker", "remote"):
            with self.subTest(backend=backend):
                work_dir = "/var/lib/cellglen/build-work"
                docs = self.render_chart({
                    "controller": {
                        "persistence": {"enabled": True},
                        "templateBuild": {
                            "enabled": True,
                            "backend": backend,
                            "workDir": work_dir,
                            "remote": REMOTE_TEMPLATE_BUILDER,
                            "store": {"localDir": "/var/lib/cellglen/template-bundles"},
                        },
                    },
                })
                build = self.extract_configmap_json(docs, "-controller-config", "controller.json")["templateBuild"]
                self.assertEqual(build["workDir"], work_dir)
                self.assertEqual("remote" in build, backend == "remote")
                self.assertEqual("firecracker" in build, backend == "firecracker")

                controller = next(d for d in docs if d["kind"] == "StatefulSet" and d["metadata"]["name"] == "cellglen-controller")
                pod = controller["spec"]["template"]["spec"]
                volumes = {v["name"]: v for v in pod["volumes"]}
                self.assertEqual(volumes["template-build-work"], {"name": "template-build-work", "emptyDir": {}})
                container = next(c for c in pod["containers"] if c["name"] == "controller")
                mounts = {m["name"]: m["mountPath"] for m in container["volumeMounts"]}
                self.assertEqual(mounts["template-build-work"], work_dir)

    def test_local_template_build_keeps_controller_requirements(self) -> None:
        proc = self.helm_template({
            "controller": {"templateBuild": {
                "enabled": True,
                "backend": "firecracker",
                "store": {"localDir": "/var/lib/cellglen/template-bundles"},
            }},
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("templateBuild requires controller.persistence.enabled", proc.stderr)

        proc = self.helm_template({
            "controller": {
                "persistence": {"enabled": True},
                "templateBuild": {
                    "enabled": True,
                    "backend": "firecracker",
                    "store": {"localDir": "/var/lib/cellglen/template-bundles"},
                },
            },
            "nodeAgent": {"vmmHelper": {"mode": "sidecar"}},
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Firecracker templateBuild requires nodeAgent.vmmHelper.mode=host-systemd", proc.stderr)

    def test_node_agent_template_cache_max_bytes(self) -> None:
        for limit in (0, 4 << 30):
            with self.subTest(limit=limit):
                docs = self.render_chart({"nodeAgent": {"config": {"templateCacheMaxBytes": limit}}})
                node = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
                self.assertIs(type(node["templateCacheMaxBytes"]), int)
                self.assertEqual(node["templateCacheMaxBytes"], limit)

    def test_profile_advanced_branches_disk_egress_directory_socket(self) -> None:
        docs = self.render_chart({
            "controller": {
                "apiKeySha256": "b" * 64,
                "previousApiKeySha256": "c" * 64,
                "persistence": {"enabled": True},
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
                "worker": {"memBackend": "auto"},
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
                "workerProfile": {"uffdHotset": False},
                "replicas": 2,
                "persistence": {"enabled": True},
                "config": {
                    "placementProfile": "capacity-v1",
                    "nodeLabels": {"node-a": {"zone": "east"}},
                    "burstPressure": {},
                    "writeGuard": {"maxConcurrentWrites": 4},
                    "nodeFailover": {"maxConcurrentRelocations": 2, "nodeListTimeout": "12s"},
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
                "worker": {"uffdHotset": True},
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
        docs = self.render_chart(rich_overrides)
        pod = next(d for d in docs if d["kind"] == "DaemonSet")["spec"]["template"]["spec"]
        agent = next(c for c in pod["containers"] if c["name"] == "node-agent")
        cgroup = next(m for m in agent["volumeMounts"] if m["name"] == "cgroup-root")
        self.assertFalse(cgroup.get("readOnly", False))
        ctrl_cfg = self.extract_configmap_json(docs, "-controller-config", "controller.json")
        gw_cfg = self.extract_configmap_json(docs, "-gateway-config", "gateway.json")
        na_cfg = self.extract_configmap_json(docs, "-node-agent-config", "node.json")

        for key, value in rich_overrides["controller"]["config"].items():
            self.assertEqual(ctrl_cfg[key], value)
        controller = next(d for d in docs if d["kind"] == "StatefulSet" and d["metadata"]["name"] == "cellglen-controller")
        self.assertEqual(controller["spec"]["updateStrategy"]["type"], "RollingUpdate")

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
        for worker, profile in ((ctrl_cfg["worker"], rich_overrides["controller"]["workerProfile"]),
                                (na_cfg["worker"], rich_overrides["nodeAgent"]["worker"])):
            self.assertIs(worker["uffdHotset"], profile["uffdHotset"])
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
            def_docs = self.render_chart({"gateway": {"enabled": True}})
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
            self.skipTest("Helm 3 required to lint chart")
        lint = subprocess.run([helm, "lint", str(CHART_DIR)], capture_output=True, text=True, timeout=60)
        self.assertEqual(lint.returncode, 0, f"helm lint failed:\n{lint.stdout}\n{lint.stderr}")
        default = self.helm_template()
        self.assertEqual(default.returncode, 0, f"helm template failed:\n{default.stderr}")
        tpl = subprocess.run(
            [helm, "template", "cellglen", str(CHART_DIR), "--kube-version", KUBE_VERSION,
             "--set", "monitoring.serviceMonitor.enabled=true",
             "--set", "certManager.enabled=true",
             "--set", "gateway.nodeRegistry.mode=controller"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(tpl.returncode, 0, f"helm template failed:\n{tpl.stderr}")
        docs = [d for d in yaml.safe_load_all(tpl.stdout) if d is not None]
        self.assertGreater(len(docs), 0)
        unsupported = self.helm_template(kube_version="1.28.0")
        self.assertNotEqual(unsupported.returncode, 0)
        self.assertIn("kubeVersion", unsupported.stderr)


def load_tests(loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None) -> unittest.TestSuite:
    # The merge gate uses unittest discovery under validation/; the chart also
    # exposes its OCI cases directly to pytest without collecting them twice.
    from runpy import run_path

    chart_tests = run_path(str(CHART_DIR / "tests" / "test_helm_chart.py"))
    tests.addTests(loader.loadTestsFromTestCase(chart_tests["OCIHelmChartTests"]))
    return tests


if __name__ == "__main__":
    unittest.main()
