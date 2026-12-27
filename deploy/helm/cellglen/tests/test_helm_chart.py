"""Helm cases also discovered by the legacy validation unittest suite."""

import json
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
import tarfile
import tempfile

import jsonschema

CHART_DIR = Path(__file__).resolve().parents[1]
_common = run_path(str(CHART_DIR.parents[2] / "validation" / "test_helm_chart.py"))
HelmChartTestCase = _common["HelmChartTestCase"]
deep_merge = _common["deep_merge"]
REMOTE_TEMPLATE_BUILDER = _common["REMOTE_TEMPLATE_BUILDER"]

SECRET_FILES = {
    "caFile": {"existingSecret": "registry-trust", "key": "roots.pem"},
    "credentialsFile": {"existingSecret": "registry-custody", "key": "login.json"},
}
PRIVATE_FILES = {"caFile": "oci-registry-ca.pem", "credentialsFile": "oci-registry-credentials.json"}


def registry_projections(pod: dict) -> list[tuple[str, str, str]]:
    return [
        (source["secret"]["name"], item["key"], item["path"])
        for volume in pod["volumes"] if volume["name"] == "projected"
        for source in volume["projected"]["sources"] if "secret" in source
        for item in source["secret"]["items"] if item["path"].startswith("private/oci-registry-")
    ]


class OCIHelmChartTests(HelmChartTestCase):
    def test_oci_values_schema_enforces_registry_policy_shape(self) -> None:
        validator = jsonschema.Draft7Validator(self.values_schema)
        valid = {
            **SECRET_FILES,
            "caHosts": ["registry.example.test:8443"],
            "allowPrivateNetworks": True,
            "allowedCIDRs": ["198.51.100.0/24", "2001:db8::/64"],
            "maxLayerBytes": 1024,
            "maxTotalBytes": 4096,
            "maxFiles": 12,
        }
        invalid = (
            {"caFile": "relative/ca.pem"},
            {"caFile": "/etc/../roots.pem"},
            {"credentialsFile": "/etc//login.json"},
            {"credentialsFile": {"existingSecret": "registry-custody"}},
            {"credentialsFile": {"existingSecret": "", "key": "login.json"}},
            {"credentialsFile": {"existingSecret": "registry-custody", "key": "raw/login.json"}},
            {"credentialsFile": {"existingSecret": "registry-custody", "key": "login.json", "password": "inline"}},
            {"caHosts": [""]},
            {"caHosts": [" \t"]},
            {"caFile": ""},
            {"allowedCIDRs": ["not-a-network"]},
            {"allowedCIDRs": "198.51.100.0/24"},
            {"allowPrivateNetworks": "false"},
            {"maxLayerBytes": -1},
            {"maxTotalBytes": -1},
            {"maxFiles": -1},
            {"maxFiles": 1.5},
            {"unknownPolicy": True},
        )
        for nested in (False, True):
            with self.subTest(nested=nested):
                for patch in ({}, *invalid):
                    with self.subTest(patch=patch):
                        policy = {**valid, **patch}
                        build = {"firecracker": {"oci": policy}} if nested else {"oci": policy}
                        values = deep_merge(self.default_values, {"controller": {"templateBuild": build}})
                        if patch:
                            with self.assertRaises(jsonschema.ValidationError):
                                validator.validate(values)
                        else:
                            validator.validate(values)

        for build in (
            {"oci": {}, "firecracker": {"oci": {}}},
            {"oci": {"caHosts": ["registry.example.test"]}},
            {"firecracker": {"containerRuntime": "oci", "baseRootfsDir": "/base"}},
            {"backend": "remote", "remote": REMOTE_TEMPLATE_BUILDER, "firecracker": {"oci": {}}},
            {"backend": "fake", "firecracker": {"oci": {}}},
        ):
            with self.subTest(build=build), self.assertRaises(jsonschema.ValidationError):
                validator.validate(deep_merge(self.default_values, {"controller": {"templateBuild": build}}))

    def test_firecracker_runtime_controls_source_requirement(self) -> None:
        validator = jsonschema.Draft7Validator(self.values_schema)
        for runtime in (None, "", "docker", "podman", "buildah", "oci", "containerd"):
            for source in (None, "", "/opt/recipes"):
                with self.subTest(runtime=runtime, source=source):
                    values = deep_merge(self.default_values, {})
                    fc = values["controller"]["templateBuild"]["firecracker"]
                    for key, value in (("containerRuntime", runtime), ("source", source)):
                        if value is None:
                            del fc[key]
                        else:
                            fc[key] = value
                    if (runtime == "oci" or source) and runtime != "containerd":
                        validator.validate(values)
                    else:
                        with self.assertRaises(jsonschema.ValidationError):
                            validator.validate(values)
        failed = self.helm_template({"controller": {"templateBuild": {"firecracker": {
            "containerRuntime": "docker", "source": "",
        }}}})
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("source", failed.stderr)

    def test_oci_secrets_only_reach_controller_through_private_staging(self) -> None:
        for backend, nested, source in (("firecracker", False, ""), ("firecracker", True, None), ("remote", False, None)):
            with self.subTest(backend=backend, nested=nested):
                policy = {
                    **SECRET_FILES,
                    "caHosts": ["registry.example.test:8443"],
                    "allowPrivateNetworks": True,
                    "allowedCIDRs": ["198.51.100.0/24"],
                    "maxLayerBytes": 1024,
                    "maxTotalBytes": 4096,
                    "maxFiles": 12,
                }
                build = {"enabled": True, "backend": backend, "store": {"localDir": "/srv/templates"}}
                if backend == "firecracker":
                    build["firecracker"] = {"containerRuntime": "oci", "source": source}
                else:
                    build["remote"] = REMOTE_TEMPLATE_BUILDER
                (build["firecracker"] if nested else build)["oci"] = policy
                docs = self.render_chart({
                    "controller": {"persistence": {"enabled": True}, "templateBuild": build},
                    "gateway": {"enabled": True},
                })
                rendered = self.extract_configmap_json(docs, "-controller-config", "controller.json")["templateBuild"]
                self.assertEqual("oci" in rendered, not nested)
                if backend == "firecracker":
                    self.assertEqual(rendered["firecracker"]["containerRuntime"], "oci")
                    self.assertEqual(rendered["firecracker"].get("source"), source)
                    self.assertEqual("oci" in rendered["firecracker"], nested)
                else:
                    self.assertNotIn("firecracker", rendered)
                self.assertEqual((rendered["firecracker"] if nested else rendered)["oci"], {
                    **policy, **{field: f"/run/cellglen-runtime/private/{file}" for field, file in PRIVATE_FILES.items()},
                })

                for workload in (doc for doc in docs if doc["kind"] in ("StatefulSet", "Deployment", "DaemonSet")):
                    pod = workload["spec"]["template"]["spec"]
                    if workload["metadata"]["name"] != "cellglen-controller":
                        self.assertEqual(registry_projections(pod), [])
                        continue
                    self.assertCountEqual(registry_projections(pod), [
                        (ref["existingSecret"], ref["key"], f"private/{PRIVATE_FILES[field]}")
                        for field, ref in SECRET_FILES.items()
                    ])
                    volumes = {v["name"]: v for v in pod["volumes"]}
                    self.assertEqual(volumes["runtime-private"]["emptyDir"]["medium"], "Memory")
                    containers = {c["name"]: c for c in pod["initContainers"] + pod["containers"]}
                    controller_mounts = {m["name"]: m for m in containers["controller"]["volumeMounts"]}
                    self.assertNotIn("projected", controller_mounts)
                    self.assertEqual(controller_mounts["runtime-private"], {
                        "name": "runtime-private", "mountPath": "/run/cellglen-runtime", "readOnly": True,
                    })
                    for name in ("stage-runtime-files", "secret-sync"):
                        sync = containers[name]
                        self.assertEqual(sync["args"][0], "secret-sync")
                        self.assertEqual("--once" in sync["args"], name == "stage-runtime-files")
                        mounts = {m["name"]: m for m in sync["volumeMounts"]}
                        self.assertEqual(mounts["projected"]["mountPath"], "/mnt/projected")
                        self.assertTrue(mounts["projected"]["readOnly"])
                        self.assertEqual(mounts["runtime-private"]["mountPath"], "/run/cellglen-runtime")

    def test_direct_paths_and_disabled_build_do_not_project_unused_registry_files(self) -> None:
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                build = {
                    "enabled": enabled,
                    "store": {"localDir": "/srv/templates"},
                    "oci": {"caFile": "/etc/registry/roots.pem", "credentialsFile": SECRET_FILES["credentialsFile"]},
                }
                docs = self.render_chart({"controller": {"persistence": {"enabled": True}, "templateBuild": build}})
                config = self.extract_configmap_json(docs, "-controller-config", "controller.json")
                controller = next(d for d in docs if d["kind"] == "StatefulSet" and d["metadata"]["name"] == "cellglen-controller")
                projected = registry_projections(controller["spec"]["template"]["spec"])
                if enabled:
                    self.assertEqual(config["templateBuild"]["oci"]["caFile"], build["oci"]["caFile"])
                    self.assertEqual(projected, [("registry-custody", "login.json", "private/oci-registry-credentials.json")])
                else:
                    self.assertNotIn("templateBuild", config)
                    self.assertEqual(projected, [])

    def test_chart_package_excludes_validation_suite(self) -> None:
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("Helm 3 required to package chart")
        with tempfile.TemporaryDirectory(prefix="cellglen-helm-package-") as dest:
            proc = subprocess.run([helm, "package", str(CHART_DIR), "--destination", dest],
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            (package,) = Path(dest).glob("*.tgz")
            with tarfile.open(package, "r:gz") as archive:
                files = archive.getnames()
            self.assertIn("cellglen/values.schema.json", files)
            self.assertFalse(any(path.startswith("cellglen/tests/") for path in files), files)

    def test_host_survival_schema_rejects_invalid_limits(self) -> None:
        validator = jsonschema.Draft7Validator(self.values_schema)
        invalid_helper = {
            "vmmOOMScoreAdj": [-1, 1001, "0", None],
            "networkRateLimit": [
                None, {}, {"rx": None}, {"tx": {}},
                {"ingress": {"opsPerSec": 10}},
                {"rx": {"opsPerSec": 10, "extra": 1}},
                {"rx": {"opsPerSec": 10}, "tx": {"bytesPerSec": 0}},
            ],
            "networkConnLimit": [
                None, {}, {"maxConcurrentConns": 0, "newConnsPerSecond": 0},
                {"maxConcurrentConns": 15}, {"maxConcurrentConns": 65536},
                {"newConnsPerSecond": 10001}, {"newConnsPerSecond": 1, "newConnsBurst": 20001},
                {"maxConcurrentConns": 16, "newConnsBurst": 1},
                {"maxConcurrentConns": 16, "extra": 1},
            ],
            "driveRateLimit": [
                None, {}, {"bytesPerSec": 1048575}, {"bytesPerSec": 107374182401},
                {"opsPerSec": 9}, {"opsPerSec": 10000001}, {"opsPerSec": 10.5},
                {"opsPerSec": 10, "burstBytes": 1}, {"bytesPerSec": 1048576, "opsBurst": 1},
                {"bytesPerSec": 1048576, "burstBytes": 1073741825},
                {"opsPerSec": 10, "opsBurst": 1000001},
            ],
        }
        for key, values in invalid_helper.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(jsonschema.ValidationError):
                    validator.validate(deep_merge(self.default_values, {"nodeAgent": {"vmmHelper": {key: value}}}))
        for value in (0, -2, 301, "5", None):
            with self.subTest(unexpectedExitSweepSeconds=value), self.assertRaises(jsonschema.ValidationError):
                validator.validate(deep_merge(self.default_values, {"nodeAgent": {"config": {
                    "unexpectedExitSweepSeconds": value,
                }}}))
        for value in (-1, 10001, "100", None):
            with self.subTest(startupWeight=value), self.assertRaises(jsonschema.ValidationError):
                validator.validate(deep_merge(self.default_values, {"nodeAgent": {"nodeResources": {
                    "runtimeCPU": {"startupWeight": value},
                }}}))

    def test_host_survival_render_omits_defaults_and_keeps_explicit_oom_zero(self) -> None:
        base = {"nodeAgent": {
            "vmmHelper": {"mode": "sidecar"},
            "nodeResources": {"runtimeCPU": {"enabled": True}},
        }}
        helper_fields = {
            "vmmOOMScoreAdj": 0,
            "networkRateLimit": {"rx": {"bytesPerSec": 107374182400}, "tx": {"opsPerSec": 10}},
            "networkConnLimit": {"maxConcurrentConns": 16, "newConnsPerSecond": 1, "newConnsBurst": 0},
            "driveRateLimit": {"bytesPerSec": 1048576, "burstBytes": 1, "opsPerSec": 0},
        }
        cases = (
            ({}, {}, {}, None),
            ({}, {"startupWeight": 0}, {}, None),
            (helper_fields, {"weight": 10000, "startupWeight": 10000}, {"unexpectedExitSweepSeconds": -1}, 10000),
        )
        for helper, runtime_cpu, config, expected_weight in cases:
            with self.subTest(helper=helper, runtime_cpu=runtime_cpu, config=config):
                docs = self.render_chart(deep_merge(base, {"nodeAgent": {
                    "vmmHelper": helper, "config": config,
                    "nodeResources": {"runtimeCPU": runtime_cpu},
                }}))
                raw_policy = next(d["data"]["vmm-helper.json"] for d in docs if "vmm-helper.json" in d.get("data", {}))
                policy = json.loads(raw_policy)
                self.assertEqual({key: policy[key] for key in helper_fields if key in policy}, helper)
                node = self.extract_configmap_json(docs, "-node-agent-config", "node.json")
                if config:
                    self.assertEqual(node["unexpectedExitSweepSeconds"], config["unexpectedExitSweepSeconds"])
                else:
                    self.assertNotIn("unexpectedExitSweepSeconds", node)
                runtime_config = node["nodeResources"]["runtimeCPU"]
                if expected_weight is None:
                    self.assertNotIn("startupWeight", runtime_config)
                else:
                    self.assertEqual(runtime_config["startupWeight"], expected_weight)

    def test_host_survival_rejects_startup_weight_below_steady_state(self) -> None:
        result = self.helm_template({"nodeAgent": {"nodeResources": {
            "runtimeCPU": {"enabled": True, "weight": 500, "startupWeight": 499},
        }}})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("startupWeight must be 0 or at least runtimeCPU.weight", result.stderr)
