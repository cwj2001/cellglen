// Shared validation of the current official-SDK snapshot receipt and original state.
// File hashes and outer manifests bind data; they do not create execution or
// physical-cleanup authority. Each consumer retains its own outer proof checks.
import { createHash } from 'node:crypto';
import { posix } from 'node:path';

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const sha = value => createHash('sha256').update(value).digest('hex');

export function validateCoreSnapshot(result, expected, check) {
  const ids = expected.instanceIDs, snapshots = expected.snapshotIDs;
  check(typeof expected.runID === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(expected.runID), 'original_core_official_sdk_run_identity');
  check(Array.isArray(ids) && ids.length === 3 && new Set(ids).size === 3 && ids.every(id => /^s[a-z2-7]{7}-[a-z2-7]{26}$/.test(id)) && Array.isArray(snapshots) && snapshots.length === 1 && /^p[a-z2-7]{7}-[a-z2-7]{26}$/.test(snapshots[0]), 'original_core_exact_distinct_three_instance_one_snapshot_ids');
  check(result.ok === true && result.mode === 'snapshot' && result.runID === expected.runID && result.claims?.officialSDK === 'e2b@2.55.0' && result.claims.debug === false && result.claims.VMReuse === false && result.claims.verified === 'only_this_invocation', 'original_core_snapshot_belongs_to_exact_official_sdk_run');
  check(Array.isArray(result.observations) && result.observations.length === 4, 'original_core_complete_create_peer_restore_controls_observations');
  const [source, peer, restored, controls] = result.observations;
  const observedInstances = [source.sandboxID, peer.sandboxID, restored.restoredSandboxID];
  const recordedInstances = result.observations.flatMap(observation => ['sandboxID', 'restoredSandboxID'].filter(key => Object.hasOwn(observation, key)).map(key => observation[key]));
  const recordedSnapshots = result.observations.filter(observation => Object.hasOwn(observation, 'snapshotID')).map(observation => observation.snapshotID);
  check(same(recordedInstances, ids) && same(recordedSnapshots, snapshots), 'original_core_no_extra_duplicate_or_missing_observed_identity_fields');
  check(new Set(observedInstances).size === 3 && same(observedInstances, ids) && restored.snapshotID === snapshots[0] && observedInstances.every(id => id.slice(1, 8) === restored.snapshotID.slice(1, 8)), 'original_core_exact_source_peer_restored_and_snapshot_identity_correlation');
  // Callers authenticate this separately referenced original state before passing
  // it here. A digest copied out of the receipt is not an independent witness.
  const state = expected.originalState;
  check(state?.runID === expected.runID && Array.isArray(state.instances) && state.instances.length === 3 && same(state.instances.map(item => item.id), ids) && Array.isArray(state.snapshots) && state.snapshots.length === 1 && state.snapshots[0].id === snapshots[0], 'original_core_current_sdk_state_exact_run_and_ids_required');
  const [sourceState, peerState, restoredState] = state.instances;
  const privateFile = sourceState.privateFile;
  check(privateFile && same(Object.keys(privateFile).sort(), ['content', 'path']) && typeof privateFile.path === 'string' && privateFile.path.length <= 4096 && posix.isAbsolute(privateFile.path) && posix.normalize(privateFile.path) === privateFile.path && privateFile.path !== '/' && !/[\x00-\x1f\x7f]/.test(privateFile.path) && !['/dataset', '/proc', '/sys', '/dev'].some(root => privateFile.path === root || privateFile.path.startsWith(root + '/')) && typeof privateFile.content === 'string' && Buffer.byteLength(privateFile.content) > 0 && Buffer.byteLength(privateFile.content) <= 4096, 'original_core_unsupported_historical_or_invalid_private_file_state');
  check(restoredState.privateFile && same(Object.keys(restoredState.privateFile).sort(), ['content', 'path']) && restoredState.privateFile.path === privateFile.path && restoredState.privateFile.content === privateFile.content && !Object.hasOwn(peerState, 'privateFile') && sourceState.live === false && peerState.live === true && restoredState.live === true && sourceState.storageBindingID === source.storageBindingID && peerState.storageBindingID === peer.storageBindingID && restoredState.storageBindingID === source.storageBindingID, 'original_core_source_restored_private_file_and_peer_state_correlation');
  const privateBytes = Buffer.from(privateFile.content, 'utf8');
  check(privateBytes.toString('utf8') === privateFile.content && restored.privateFile?.sha256 === sha(privateBytes) && restored.privateFile.bytes === privateBytes.length, 'original_core_exact_original_state_private_file_bytes');
  const requiredPrivateChecks = [
    'private_rootfs_fixture_owned_uid1000',
    'private_file_public_sdk_written_bytes', 'private_file_public_sdk_written_bytes_guest_command_exact_bytes',
    'private_file_pre_capture_exact_bytes', 'private_file_pre_capture_exact_bytes_guest_command_exact_bytes',
    'private_file_after_source_deleted_restore_exact_bytes', 'private_file_after_source_deleted_restore_exact_bytes_guest_command_exact_bytes',
    'restore_private_file_bytes', 'independent_vm_filesystem', 'peer_cannot_read_restored_private_rootfs_file',
    ...['wrong_vm_token_denied', 'cross_vm_token_denied', 'old_data_token_rejected_after_restore'].flatMap(label => [label, label + '_no_private_content']),
  ];
  check(Array.isArray(result.assertions) && result.assertions.every(label => typeof label === 'string') && new Set(result.assertions).size === result.assertions.length && result.assertionsTruncated === false && result.assertionCount === result.assertions.length && requiredPrivateChecks.every(label => result.assertions.includes(label)), 'original_core_current_rootfs_guest_command_and_denial_checks_required');
  check(source.creationPath === 'official_SDK_create' && peer.creationPath === 'management_REST_binding_create_then_official_SDK_connect' && typeof source.storageBindingID === 'string' && source.storageBindingID.length > 0 && typeof peer.storageBindingID === 'string' && peer.storageBindingID.length > 0 && source.storageBindingID !== peer.storageBindingID, 'original_core_two_real_creation_and_distinct_storage_paths');
  for (const created of [source, peer]) {
    check(created.payload?.object === 'payload' && /^[0-9a-f]{64}$/.test(created.payload.sha256) && Number.isInteger(created.payload.bytes) && created.payload.bytes > 0 && ['createMs', 'readyMs', 'acceptanceMs'].every(key => Number.isFinite(created[key]) && created[key] > 0), 'original_core_real_create_readiness_and_storage_byte_evidence');
  }
  check(source.payload.sha256 !== peer.payload.sha256 && restored.payload?.object === 'recoveryPayload' && /^[0-9a-f]{64}$/.test(restored.payload.sha256) && Number.isInteger(restored.payload.bytes) && restored.payload.bytes > 0, 'original_core_distinct_storage_and_restored_payload_bytes');
  check(['captureMs', 'restoreAcceptanceMs', 'restoreAndFirstUnreadReadMs'].every(key => Number.isFinite(restored[key]) && restored[key] > 0) && Array.isArray(result.liveSandboxIDs) && result.liveSandboxIDs.length === 2 && same([...result.liveSandboxIDs].sort(), [peer.sandboxID, restored.restoredSandboxID].sort()) && !result.liveSandboxIDs.includes(source.sandboxID) && result.cleanup === 'explicit_cleanup_mode_required', 'original_core_source_deleted_restore_and_remaining_live_cohort');
  const before = controls.reconnected, after = restored.continuity;
  check(Number.isInteger(before?.pid) && before.pid > 0 && /^[1-9][0-9]*$/.test(before.startTime) && Number.isInteger(before.counter) && before.counter > 0 && before.disconnected === true && after?.pid === before.pid && after.startTime === before.startTime && Number.isInteger(after.counter) && after.counter > before.counter && after.disconnected === false, 'original_core_same_pid_birth_counter_continuity_and_reconnected_completion');
  // This control covers unsupported/malformed create network fields and forced
  // resource overrides, not blanket rejection of N1's valid bounded selectors.
  check(controls.managementVisibility === 'deployment_global' && controls.forcedNetworkResources === 'rejected' && controls.proxyBoundaries === 'rejected' && controls.filesUserDAC === 'not_enforced_by_files_api' && controls.kernelSyntheticDAC === 'denied_uid1000' && controls.tls?.guestTLS === 'actual_s3_read_with_expected_public_CA' && controls.tls.trustedCAUnmodified === true, 'original_core_actual_authorization_isolation_and_tls_controls');
}

// Shared public egress shapes only. Do not interpret destinations, transport
// permissions, port bounds, selector precedence or node ceilings in consumers.
const shapeObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const knownShapeKeys = (value, fields) => shapeObject(value) && Object.keys(value).every(key => fields.includes(key));
const exactShapeKeys = (value, fields) => knownShapeKeys(value, fields) && Object.keys(value).length === fields.length;
const egressRuleFields = ['cidr', 'protocol', 'ports'];
const egressDomainRuleFields = ['domain', 'protocol', 'ports'];
function validEgressPortsShape(ports) {
  return Array.isArray(ports) &&
    ports.every(range => Array.isArray(range) && range.length === 2 && range.every(Number.isSafeInteger));
}
function validEgressRuleShape(value) {
  return exactShapeKeys(value, egressRuleFields) && typeof value.cidr === 'string' &&
    typeof value.protocol === 'string' && validEgressPortsShape(value.ports);
}
function validEgressDomainRuleShape(value) {
  return exactShapeKeys(value, egressDomainRuleFields) && typeof value.domain === 'string' &&
    typeof value.protocol === 'string' && validEgressPortsShape(value.ports);
}
export function validCreateEgressShape(spec) {
  if (!shapeObject(spec)) return false;
  if (Object.hasOwn(spec, 'allow_internet_access') && typeof spec.allow_internet_access !== 'boolean') return false;
  if (Object.hasOwn(spec, 'network')) {
    const network = spec.network;
    if (!knownShapeKeys(network, ['allowOut', 'denyOut', 'allowPublicTraffic'])) return false;
    if (Object.hasOwn(network, 'allowPublicTraffic') && typeof network.allowPublicTraffic !== 'boolean') return false;
    for (const key of ['allowOut', 'denyOut']) {
      if (Object.hasOwn(network, key) && (!Array.isArray(network[key]) || !network[key].every(value => typeof value === 'string'))) return false;
    }
  }
  if (Object.hasOwn(spec, 'egress')) {
    const native = spec.egress;
    if (!knownShapeKeys(native, ['mode', 'rules', 'domains']) || !Object.hasOwn(native, 'mode') || typeof native.mode !== 'string') return false;
    if (Object.hasOwn(native, 'rules') && (!Array.isArray(native.rules) || !native.rules.every(validEgressRuleShape))) return false;
    if (Object.hasOwn(native, 'domains') && (!Array.isArray(native.domains) || !native.domains.every(validEgressDomainRuleShape))) return false;
  }
  return true;
}
export function validEffectiveEgressShape(value) {
  if (!knownShapeKeys(value, ['version', 'digest', 'effective', 'dns', 'ipv6', 'domains', 'domainDeny'])) return false;
  for (const required of ['version', 'digest', 'effective', 'dns', 'ipv6']) {
    if (!Object.hasOwn(value, required)) return false;
  }
  if (value.version !== 1 || typeof value.digest !== 'string' || !/^[a-f0-9]{64}$/.test(value.digest)) return false;
  if (!Array.isArray(value.effective) || !value.effective.every(validEgressRuleShape)) return false;
  if (!Array.isArray(value.dns) || !value.dns.every(validEgressRuleShape)) return false;
  if (typeof value.ipv6 !== 'boolean') return false;
  if (Object.hasOwn(value, 'domains')) {
    if (!Array.isArray(value.domains) || value.domains.length === 0 || !value.domains.every(validEgressDomainRuleShape)) return false;
  }
  if (Object.hasOwn(value, 'domainDeny')) {
    if (!Object.hasOwn(value, 'domains')) return false;
    if (!Array.isArray(value.domainDeny) || value.domainDeny.length === 0 || !value.domainDeny.every(item => typeof item === 'string')) return false;
  }
  return true;
}
