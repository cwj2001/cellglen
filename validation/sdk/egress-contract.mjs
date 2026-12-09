import { isIP } from 'node:net';
import { randomBytes } from 'node:crypto';
import { validEffectiveEgressShape } from '../core-evidence.mjs';
const need = (ok, label) => { if (!ok) throw new Error(label); };
const exact = (v, keys) => v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join() === keys.sort().join();
export function qualification(v) {
  need(exact(v, ['destinationIPv4', 'allowedPort', 'deniedPort', 'dnsName', 'expectedAnswer', 'probeTimeoutMs', 'auditTimeoutMs', 'auditMaxPages', 'auditMaxBytes']), 'egress_required_exact_profile');
  need(isIP(v.destinationIPv4) === 4 && isIP(v.expectedAnswer) === 4, 'egress_numeric_ipv4');
  need([v.allowedPort, v.deniedPort].every(p => Number.isInteger(p) && p >= 1 && p <= 65535) && Math.abs(v.allowedPort - v.deniedPort) === 1, 'egress_adjacent_ports');
  need(typeof v.dnsName === 'string' && v.dnsName.length <= 253 && v.dnsName.includes('.') && v.dnsName.split('.').every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) && isIP(v.dnsName) === 0, 'egress_controlled_hostname');
  for (const [key, min, max] of [['probeTimeoutMs', 100, 5000], ['auditTimeoutMs', 1000, 30000], ['auditMaxPages', 1, 20], ['auditMaxBytes', 1024, 1048576]]) need(Number.isInteger(v[key]) && v[key] >= min && v[key] <= max, `egress_bound_${key}`);
  return Object.freeze({ ...v });
}
export function effectiveView(value, captured) {
  need(validEffectiveEgressShape(value), 'egress_public_shape');
  if (captured) need(JSON.stringify(value) === JSON.stringify(captured), 'egress_capture_changed');
  return structuredClone(value);
}
export function auditMatch(row, sid, digest, ip, port, protocol, verdict) {
  return row.sandboxID === sid && row.policyDigest === digest && row.packet?.destinationIP === ip && row.packet?.ports?.destination === port && row.packet?.protocol === protocol && row.verdict === verdict;
}
// Executable seam for the generated outer shell; argv is always shell quoted.
export function waitStatusCommand(executable, args) {
  const quote = text => `'${String(text).replaceAll("'", "'\\''")}'`;
  return `${[executable, ...args].map(quote).join(' ')}; status=$?; exit "$status"`;
}
// Only validated numeric/hostname values and synthetic hex enter guest code.
export function probeScript(v, port, protocol, dns = false) {
  qualification(v);
  need([v.allowedPort, v.deniedPort].includes(port) && ['tcp', 'udp'].includes(protocol), 'egress_probe_selector');
  const nonce = randomBytes(24).toString('hex');
  const seconds = Math.ceil(v.probeTimeoutMs / 1000);
  if (dns) return waitStatusCommand('/bin/busybox', ['timeout', seconds + 1, '/usr/bin/nslookup', v.dnsName]);
  const receive = protocol === 'tcp' ? `IFS= read -r -t ${seconds} line <&3` : `line=$(/bin/busybox timeout ${seconds} /bin/busybox dd bs=4096 count=1 <&3 2>/dev/null)`;
  const script = `exec 3<>/dev/${protocol}/${v.destinationIPv4}/${port} || exit 20; printf '%s\\n' '${nonce}' >&3 || exit 21; ${receive} || exit 22; test "$line" = '${nonce}' || exit 23; printf 'echo\\n'`;
  return waitStatusCommand('/bin/busybox', ['timeout', seconds + 2, '/bin/bash', '-c', script]);
}
export function probeExitOutcome(status) {
  if (status === 0) return 'echo';
  // BusyBox timeout's default SIGTERM is 128+15, not GNU timeout's 124.
  if ([20, 21, 22, 124, 143].includes(status)) return 'unreachable';
  throw new Error('egress_probe_execution_failed');
}
export const guestToolPreflight = "test -x /bin/bash && test -x /bin/busybox && test -x /usr/bin/nslookup && /bin/busybox timeout 1 /bin/bash -c ':' && /bin/busybox dd count=0 2>/dev/null";
export function dnsAnswer(stdout, profile) {
  need(typeof stdout === 'string' && stdout.length <= 4096, 'egress_dns_bounded_output');
  const lines = stdout.split(/\r?\n/);
  const start = lines.findIndex(line => /^Name:\s*/.test(line) && line.replace(/^Name:\s*/, '').trim().replace(/\.$/, '') === profile.dnsName);
  need(start >= 0, 'egress_dns_answer_name');
  const addresses = lines.slice(start + 1).filter(line => /^Address(?:\s+\d+)?:\s*/.test(line)).map(line => line.replace(/^Address(?:\s+\d+)?:\s*/, '').trim().split(/\s/)[0]);
  need(addresses.length > 0 && addresses.every(ip => ip === profile.expectedAnswer), 'egress_dns_controlled_answer');
  return true;
}
export async function auditEvidence({ profile, sid, digest, expected, request }) {
  const deadline = Date.now() + profile.auditTimeoutMs;
  let cursor = '', bytes = 0;
  const found = new Set(), health = [];
  for (let pageNumber = 0; pageNumber < profile.auditMaxPages; pageNumber++) {
    need(Date.now() < deadline, 'egress_audit_time_bound');
    const result = await request(`/v1/diagnostics/sandboxes/${encodeURIComponent(sid)}/egress?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`, deadline - Date.now(), profile.auditMaxBytes - bytes);
    bytes += result.bytes;
    need(bytes <= profile.auditMaxBytes && result.status === 200, 'egress_audit_unavailable_or_bytes');
    const page = result.data?.page ?? result.data;
    need(page?.version === 1 && Array.isArray(page.records) && page.records.length <= 100, 'egress_audit_page');
    need(page.records.every(row => row.sandboxID === sid), 'egress_audit_wrong_sid');
    health.push({ gap: page.gap, lostCountKnown: page.lostCountKnown, attachmentUnavailable: page.attachmentUnavailable ?? false, counters: page.counters });
    for (const [index, item] of expected.entries()) if (page.records.some(row => auditMatch(row, sid, digest, profile.destinationIPv4, item.port, item.protocol, item.verdict))) found.add(index);
    if (found.size === expected.length) return { matched: found.size, pages: pageNumber + 1, bytes, health, truncated: Boolean(page.nextCursor) };
    need(typeof page.nextCursor === 'string' && page.nextCursor.length > 0 && page.nextCursor.length <= 2048 && page.nextCursor !== cursor, 'egress_audit_required_records_absent');
    cursor = page.nextCursor;
  }
  throw new Error('egress_audit_page_bound_truncated');
}
