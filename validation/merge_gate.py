#!/usr/bin/env python3
"""Fail-closed interpretation of the baseline's real `go test -json` stream."""
import argparse
import json
from pathlib import Path


# Exact exclusions are visible evidence gaps, not successful qualification.
EXCLUDED = {
    ("github.com/cwj2001/cellglen/internal/checkpointstore", "TestMaterializeAllocationSyscallDenialHelper"),
    ("github.com/cwj2001/cellglen/internal/worker", "TestNativeRunIdentityRejectsReuseForeignUIDAndExecutable"),
    # Root-owned helper fixtures use chown and a separate root test run.
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestAdoptMovesVMMOutputsToNodeIdempotently"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestAdoptRefusesLinkedOrForeignOutputs"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestAdoptRejectsDestinationSymlinks"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsUnsafeInputs"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperUsesPinnedInput"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRefusesExistingVMDirectory"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperSlotCustody"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperCleanDoesNotFollowSymlinks"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsUnsafeCgroups"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperAuthorityRejectsWritableAssets"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsLegacyPathFlags"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperDescriptorLookupsRejectMagiclinks"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperInternalRequiresRootSocketpair"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperReservesOneSlotPerID"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsUnsafeStateMount"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHelperRejectsDisabledProtectedHardlinks"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestCopyCaptureAcrossFilesystems"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestAdoptRejectsOversizeCapturePair"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestCaptureHugeSparseFileRemainsSparse"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestCaptureCopyBoundsMutationAndOwnership"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestNetworkSetupAndChildrenStayInPrivateNamespace"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestJailerExecve"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestRootOnlyAPISocketBecomesNodeAccessibleOnlyAtHandoff"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestVsockHandoff"),
    ("github.com/cwj2001/cellglen/internal/nodeagent", "TestWriteHelperMetricsDaemonScrape"),
    # trusted.overlay.opaque xattr requires CAP_SYS_ADMIN; exercised in root runs.
    ("github.com/cwj2001/cellglen/internal/fctemplate", "TestWhiteoutAndOpaqueNativeRoundTrip/.wh..wh..opq"),
    # Ubuntu 24.04 GitHub Actions AppArmor can deny the uid_map write for unshare -Ur or -Urn.
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestControlFilterLivePublicationKernel"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHostNATPrefixObservationIsolatedPerSlot"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestPartitionNamespaceRulesetKernelParity"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestNFTNetlinkKernel"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestNetlinkZeroSubprocessKernel"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestDaemonJailNamespaceView"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestJailDevTemplateClonesAndFallback"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHostIPCacheKernel"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestHostIPCacheDirtyDuringFill"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestCurrentBootPolicyUsesOnlyDaemonHeldGeneration"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestNetworkedStandbyUsesCurrentStandalonePolicy"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestJailUFFDSocketMount"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestLiveVolumeJailerMount"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestJailerProcess/root"),
    ("github.com/cwj2001/cellglen/cmd/vmm-helper", "TestAirGappedRestorePatchesBeforeVerificationAndSocketHandoff"),
    ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestLockTightensModeOnlyWhenNeeded"),
    ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestPlanChecksPolicyLockWithoutCreatingOrTighteningIt"),
    ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestPlanChecksLegacyAuditCustodyWithoutPinning"),
    ("github.com/cwj2001/cellglen/internal/cli", "TestSecretSyncOnceSecuresSeparateHelperSocketMount"),
    ("github.com/cwj2001/cellglen/internal/deploymentcheck", "TestHelmHelperStagingAndLock"),
    ("github.com/cwj2001/cellglen/internal/envd", "TestGuestVolumePinnedMountNamespace"),
    # Unprivileged Linux hosts default vm.unprivileged_userfaultfd=0; exercised in root/KVM runs.
    ("github.com/cwj2001/cellglen/internal/vmm/firecracker", "TestUFFDRealKernelPageIn"),
    ("github.com/cwj2001/cellglen/internal/worker", "TestFCUFFDZstdOverlay/kernel"),
    ("github.com/cwj2001/cellglen/internal/worker", "TestFCUFFDChunkParityAndRebase/32MiB/kernel"),
    ("github.com/cwj2001/cellglen/internal/worker", "TestFCUFFDChunkParityAndRebase/256MiB/kernel"),
    ("github.com/cwj2001/cellglen/internal/worker", "TestFCChunkHotFrontAndRestore/kernel"),
    ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestRootPolicyReplacementAndInitialBootstrap"),
    ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestMissingCurrentPolicyRetainsPredecessorCustody"),
    ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestPolicyReplacementWithSlotCustody"),
    ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestLiveReplacementStillRequiresProtectedState"),
    ("github.com/cwj2001/cellglen/internal/helperpolicy", "TestUpdateExcludesBootPrepareThroughPublication"),
}


def summarize(lines, exit_code):
    packages, tests, no_tests = {}, {}, set()
    problems = []
    if exit_code != 0:
        problems.append("go test returned a nonzero exit code")
    for number, line in enumerate(lines, 1):
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError("event is not an object")
            package, action = event.get("Package"), event.get("Action")
            if not isinstance(package, str) or not package or not isinstance(action, str):
                raise ValueError("event lacks package/action")
            test = event.get("Test")
            if test is not None and (not isinstance(test, str) or not test):
                raise ValueError("invalid test identity")
            if test:
                key = (package, test)
                if action == "run":
                    tests[key] = "running"
                elif action in ("pass", "fail", "skip"):
                    tests[key] = action
            else:
                if action in ("start", "pass", "fail", "skip"):
                    packages[package] = action
                if action == "output" and "[no test files]" in event.get("Output", ""):
                    no_tests.add(package)
            # Preserve failures even if a later event appears to overwrite them.
            if action == "fail":
                problems.append("failed: " + package + ("/" + test if test else ""))
        except (ValueError, TypeError):
            problems.append("invalid Go JSON event at line " + str(number))
    if not packages or not any(state == "pass" for state in tests.values()):
        problems.append("no completed package/test evidence")
    for package, state in sorted(packages.items()):
        if state != "pass" and not (state == "skip" and package in no_tests
                                    and not any(key[0] == package for key in tests)):
            problems.append("incomplete or failed package: " + package)
    exclusions = []
    for key, state in sorted(tests.items()):
        if key[0] not in packages:
            problems.append("test without package completion: " + "/".join(key))
        if state == "skip" and key in EXCLUDED:
            exclusions.append("/".join(key))
        elif state != "pass":
            problems.append(state + ": " + "/".join(key))
    return {"status": "fail" if problems else "pass", "packages": len(packages),
            "passedTests": sum(state == "pass" for state in tests.values()),
            "excludedTests": exclusions, "problems": problems}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("--exit-code", type=int, required=True)
    args = parser.parse_args()
    try:
        with args.events.open() as stream:
            report = summarize(stream, args.exit_code)
    except OSError:
        parser.exit(1, "Cannot read Go test evidence.\n")
    print(json.dumps(report, indent=2))
    return int(report["status"] != "pass")


if __name__ == "__main__":
    raise SystemExit(main())
