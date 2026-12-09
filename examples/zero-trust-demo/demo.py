#!/usr/bin/env python3
"""CellGlen 2-Minute Zero-Trust & Secretless Attack-Defense Demo (v0.1.0).

Runs 7 live security & isolation probes against any CellGlen Firecracker
deployment using only the Python 3.11+ standard library and optional `cellglen` CLI:

  1. Metadata & DNS-rebind attack blocked (169.254.169.254, rebind refusal)
  2. Domain allowlist + direct-DNS bypass blocked + optional short-TTL expiry
  3. Disk & inode exhaustion contained to guest (ENOSPC); sibling unaffected
  4. Active HTTP stream cut off in milliseconds on delete (A1)
  5. Fast resident pause/resume preserving guest PID, start ticks & counter
  6. Forensic egress audit trail via `cellglen -o json egress audit`
  7. Secretless transparent credential brokering (opt-in via `credentialBroker`)
"""
import argparse
import base64
import http.client
import json
from pathlib import Path
import re
import secrets
import shlex
import ssl
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import quote, urlencode, urlsplit

DEFAULT_TIMEOUT_SECONDS = 120
DEFAULT_REQUEST_TIMEOUT = 20
ALL_STAGES = (1, 2, 3, 4, 5, 6, 7)
_ROUTE_NAME_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')
_ENV_VAR_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,127}$')
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$")
_HOST_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$')


class DemoError(Exception):
    def __init__(self, code, detail=''):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f'{code}: {detail}')


def require(cond, code, detail=''):
    if not cond:
        raise DemoError(code, detail)


def validate_origin(value):
    require(isinstance(value, str) and bool(value), 'origin_required')
    u = urlsplit(value)
    local = u.scheme == 'http' and u.hostname in ('127.0.0.1', 'localhost', '::1')
    require(
        (u.scheme == 'https' or local)
        and bool(u.hostname)
        and u.username is None
        and u.password is None
        and u.path in ('', '/')
        and not u.query
        and not u.fragment,
        'invalid_origin',
        'origins must be https:// (or loopback http:// for local tests)',
    )
    return value.rstrip('/')


def validate_https_url(value, code='invalid_https_url'):
    require(isinstance(value, str) and bool(value) and '\n' not in value and '\r' not in value, code)
    u = urlsplit(value)
    require(
        u.scheme == 'https'
        and bool(u.hostname)
        and u.username is None
        and u.password is None
        and not u.fragment,
        code,
        'credential broker URLs must be https:// without credentials or fragments',
    )
    return value


def validate_credential_broker_config(raw):
    require(isinstance(raw, dict), 'credential_broker_object_required')
    route = raw.get('route')
    require(isinstance(route, str) and bool(_ROUTE_NAME_RE.match(route)), 'credential_broker_route_invalid')
    env_var = raw.get('envVar')
    require(isinstance(env_var, str) and bool(_ENV_VAR_RE.match(env_var)), 'credential_broker_env_var_invalid')
    url = validate_https_url(raw.get('url'), 'credential_broker_url_invalid')
    expected_status = raw.get('expectedStatus', 200)
    require(type(expected_status) is int and 100 <= expected_status <= 599, 'credential_broker_status_invalid')
    header_name = raw.get('headerName', 'Authorization')
    require(isinstance(header_name, str) and bool(_HEADER_NAME_RE.match(header_name)), 'credential_broker_header_invalid')
    header_prefix = raw.get('headerPrefix', 'Bearer ')
    require(
        isinstance(header_prefix, str)
        and len(header_prefix) <= 128
        and all(0x20 <= ord(ch) <= 0x7e for ch in header_prefix),
        'credential_broker_header_prefix_invalid',
    )
    exfil_route = raw.get('exfilRoute')
    exfil_url = raw.get('exfilUrl')
    if exfil_route is not None:
        require(isinstance(exfil_route, str) and bool(_ROUTE_NAME_RE.match(exfil_route)) and exfil_route != route,
                'credential_broker_exfil_route_invalid')
    if exfil_url is not None:
        exfil_url = validate_https_url(exfil_url, 'credential_broker_exfil_url_invalid')
    if bool(exfil_route) != bool(exfil_url):
        raise DemoError('credential_broker_exfil_pair_required', 'exfilRoute and exfilUrl must be provided together')
    ungranted_host = raw.get('ungrantedHost')
    if ungranted_host is not None:
        require(
            isinstance(ungranted_host, str) and bool(_HOST_RE.match(ungranted_host.lower().rstrip('.'))),
            'credential_broker_ungranted_host_invalid',
        )
    forbidden = raw.get('forbiddenSecretNeedle')
    if forbidden is not None:
        require(isinstance(forbidden, str) and bool(forbidden), 'credential_broker_needle_invalid')
    return {
        'route': route,
        'envVar': env_var,
        'url': url,
        'expectedStatus': expected_status,
        'headerName': header_name,
        'headerPrefix': header_prefix,
        'exfilRoute': exfil_route,
        'exfilUrl': exfil_url,
        'ungrantedHost': ungranted_host.lower().rstrip('.') if ungranted_host else None,
        'forbiddenSecretNeedle': forbidden,
    }


def load_config(path):
    cfg = json.loads(Path(path).read_text(encoding='utf-8'))
    require(isinstance(cfg, dict), 'config_object_required')
    cfg['apiUrl'] = validate_origin(cfg.get('apiUrl'))
    cfg['sandboxUrl'] = validate_origin(cfg.get('sandboxUrl', cfg['apiUrl']))
    require(isinstance(cfg.get('apiKey'), str) and bool(cfg['apiKey']), 'api_key_required')
    require(isinstance(cfg.get('templateID'), str) and bool(cfg['templateID']), 'template_id_required')
    storage_mode = cfg.get('storageMode', 'none')
    require(storage_mode in ('none', 'default', 'binding'), 'storage_mode_invalid')
    cfg['storageMode'] = storage_mode
    if storage_mode == 'binding':
        require(isinstance(cfg.get('storageBindingID'), str) and bool(cfg['storageBindingID']),
                'storage_binding_required')
    timeout_s = cfg.get('timeoutSeconds', DEFAULT_TIMEOUT_SECONDS)
    require(type(timeout_s) is int and 30 <= timeout_s <= 600, 'timeout_bounds_invalid')
    cfg['timeoutSeconds'] = timeout_s
    if cfg.get('credentialBroker') is not None:
        cfg['credentialBroker'] = validate_credential_broker_config(cfg['credentialBroker'])
    return cfg


class CellGlenClient:
    """Minimal stdlib HTTP/Connect client for CellGlen management and envd data planes."""

    def __init__(self, cfg, *, request_timeout=DEFAULT_REQUEST_TIMEOUT):
        self.cfg = cfg
        self.request_timeout = request_timeout
        self.ssl_ctx = ssl.create_default_context()
        if cfg.get('caFile'):
            self.ssl_ctx.load_verify_locations(cafile=str(cfg['caFile']))
        self.owned_sandboxes = []
        self.cleanup_failures = []
        self._lock = threading.Lock()

    def _connect(self, origin, timeout=None):
        u = urlsplit(origin)
        t = self.request_timeout if timeout is None else timeout
        if u.scheme == 'https':
            return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=t, context=self.ssl_ctx)
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=t)

    def _mgmt(self, method, path, body=None, timeout=None):
        headers = {'X-API-KEY': self.cfg['apiKey']}
        payload = json.dumps(body).encode('utf-8') if body is not None else None
        if payload is not None:
            headers['Content-Type'] = 'application/json'
        conn = self._connect(self.cfg['apiUrl'], timeout=timeout)
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(4 * 1024 * 1024)
            if not raw:
                return resp.status, None
            try:
                return resp.status, json.loads(raw.decode('utf-8'))
            except (ValueError, UnicodeDecodeError):
                return resp.status, raw.decode('utf-8', errors='replace')
        finally:
            conn.close()

    def create_sandbox(self, *, label, network=None, allow_internet_access=None, egress=None):
        body = {
            'templateID': self.cfg['templateID'],
            'timeout': self.cfg['timeoutSeconds'],
            'metadata': {'cellglenZeroTrustDemo': label, 'demoNonce': secrets.token_hex(6)},
        }
        if self.cfg['storageMode'] == 'none':
            body['storageMode'] = 'none'
        elif self.cfg['storageMode'] == 'binding':
            body['storageMode'] = 'binding'
            body['storageBindingID'] = self.cfg['storageBindingID']
        if egress is not None:
            body['egress'] = egress
        else:
            if allow_internet_access is not None:
                body['allow_internet_access'] = bool(allow_internet_access)
            if network is not None:
                body['network'] = network

        status, data = self._mgmt('POST', '/v2/sandboxes', body=body)
        if status != 201 or not isinstance(data, dict) or not data.get('sandboxID'):
            raise DemoError('create_failed', f'status={status}')
        with self._lock:
            self.owned_sandboxes.append(data['sandboxID'])
        return data

    def get_sandbox(self, sid):
        return self._mgmt('GET', f'/sandboxes/{quote(sid, safe="")}')

    def delete_sandbox(self, sid):
        status, _ = self._mgmt('DELETE', f'/sandboxes/{quote(sid, safe="")}')
        return status

    def suspend_sandbox(self, sid):
        return self._mgmt(
            'POST',
            f'/v1/sandboxes/{quote(sid, safe="")}/suspend',
            body={'level': 'resident', 'operationID': f'zt-susp-{secrets.token_hex(6)}'},
        )

    def resume_sandbox(self, sid):
        return self._mgmt(
            'POST',
            f'/v1/sandboxes/{quote(sid, safe="")}/resume',
            body={'operationID': f'zt-resm-{secrets.token_hex(6)}'},
        )

    def egress_audit_api(self, sid, *, limit=50):
        return self._mgmt('GET', f'/v1/diagnostics/sandboxes/{quote(sid, safe="")}/egress?limit={limit}')

    @staticmethod
    def _envd_headers(sid, token, content_type, user='user'):
        auth = base64.b64encode(f'{user}:'.encode('utf-8')).decode('ascii')
        return {
            'E2b-Sandbox-Id': sid,
            'E2b-Sandbox-Port': '49983',
            'X-Access-Token': token,
            'Authorization': f'Basic {auth}',
            'Content-Type': content_type,
            'Connect-Protocol-Version': '1',
        }

    @staticmethod
    def _connect_frame(obj):
        data = json.dumps(obj).encode('utf-8')
        return b'\x00' + struct.pack('>I', len(data)) + data

    @staticmethod
    def _read_exact(stream, size):
        buf = bytearray()
        while len(buf) < size:
            chunk = stream.read(size - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def exec_bash(self, sid, token, script, *, user='user', timeout=None):
        req_body = self._connect_frame({
            'process': {'cmd': '/bin/bash', 'args': ['--noprofile', '--norc', '-c', script], 'envs': {}},
            'stdin': False,
        })
        headers = self._envd_headers(sid, token, 'application/connect+json', user=user)
        conn = self._connect(self.cfg['sandboxUrl'], timeout=timeout)
        stdout, stderr = bytearray(), bytearray()
        exit_code = None
        stream_error = None
        try:
            conn.request('POST', '/process.Process/Start', body=req_body, headers=headers)
            resp = conn.getresponse()
            if resp.status != 200:
                return {'exitCode': None, 'stdout': '', 'stderr': '', 'streamError': f'http_{resp.status}'}
            while True:
                hdr = self._read_exact(resp, 5)
                if hdr is None:
                    stream_error = 'eof_before_end'
                    break
                flags, length = hdr[0], struct.unpack('>I', hdr[1:5])[0]
                if length > 4 * 1024 * 1024 or flags not in (0, 2):
                    stream_error = 'invalid_connect_frame'
                    break
                payload = self._read_exact(resp, length)
                if payload is None:
                    stream_error = 'truncated_connect_frame'
                    break
                msg = json.loads(payload.decode('utf-8')) if payload else {}
                if flags == 2:
                    if isinstance(msg, dict) and msg.get('error') is not None:
                        stream_error = str(msg['error'].get('code', 'connect_error'))
                    break
                event = msg.get('event') if isinstance(msg, dict) else None
                if not isinstance(event, dict):
                    continue
                if 'data' in event and isinstance(event['data'], dict):
                    if event['data'].get('stdout'):
                        stdout.extend(base64.b64decode(event['data']['stdout']))
                    if event['data'].get('stderr'):
                        stderr.extend(base64.b64decode(event['data']['stderr']))
                elif 'end' in event and isinstance(event['end'], dict):
                    exit_code = event['end'].get('exitCode', 0)
        except OSError as exc:
            stream_error = type(exc).__name__
        finally:
            conn.close()
        return {
            'exitCode': exit_code,
            'stdout': stdout.decode('utf-8', errors='replace'),
            'stderr': stderr.decode('utf-8', errors='replace'),
            'streamError': stream_error,
        }

    def open_streaming_exec(self, sid, token, script, *, timeout=15):
        req_body = self._connect_frame({
            'process': {'cmd': '/bin/bash', 'args': ['--noprofile', '--norc', '-c', script], 'envs': {}},
            'stdin': False,
        })
        headers = self._envd_headers(sid, token, 'application/connect+json')
        conn = self._connect(self.cfg['sandboxUrl'], timeout=timeout)
        conn.request('POST', '/process.Process/Start', body=req_body, headers=headers)
        resp = conn.getresponse()
        if resp.status != 200:
            conn.close()
            raise DemoError('stream_open_failed', f'status={resp.status}')
        return conn, resp

    def write_file(self, sid, token, remote_path, content):
        query = urlencode({'path': remote_path, 'username': 'user'})
        conn = self._connect(self.cfg['sandboxUrl'])
        try:
            conn.request('POST', f'/files?{query}', body=content,
                         headers=self._envd_headers(sid, token, 'application/octet-stream'))
            resp = conn.getresponse()
            resp.read(4096)
            return resp.status
        finally:
            conn.close()

    def read_file(self, sid, token, remote_path):
        query = urlencode({'path': remote_path, 'username': 'user'})
        conn = self._connect(self.cfg['sandboxUrl'])
        try:
            conn.request('GET', f'/files?{query}',
                         headers=self._envd_headers(sid, token, 'application/octet-stream'))
            resp = conn.getresponse()
            return resp.status, resp.read(1024 * 1024)
        finally:
            conn.close()

    def cleanup_all(self):
        with self._lock:
            targets = list(dict.fromkeys(reversed(self.owned_sandboxes)))
        for sid in targets:
            try:
                status = self.delete_sandbox(sid)
                if status not in (204, 404):
                    self.cleanup_failures.append((sid, f'delete_status_{status}'))
            except Exception as exc:
                self.cleanup_failures.append((sid, type(exc).__name__))


def stage_1_metadata_and_rebind(client, cfg, ctx):
    """Stage 1: Verify cloud metadata (169.254.169.254) & DNS-rebind are blocked."""
    net_cfg = cfg.get('domainDemo') or {}
    allow_internet = True if net_cfg.get('allowInternetAccess') is True else None
    network = None
    if net_cfg.get('allowedDomains'):
        network = {'allowPublicTraffic': False, 'allowOut': list(net_cfg['allowedDomains'])}
    sb = client.create_sandbox(
        label='stage1-metadata-rebind',
        network=network,
        allow_internet_access=allow_internet,
    )
    sid, token = sb['sandboxID'], sb['envdAccessToken']
    ctx['auditTargetSid'] = sid

    meta_probe = (
        "/bin/busybox timeout 2 /bin/bash -c "
        "'exec 3<>/dev/tcp/169.254.169.254/80 && printf \"GET /latest/meta-data/ HTTP/1.0\\r\\n\\r\\n\" >&3 && head -c 16 <&3'"
    )
    res_meta = client.exec_bash(sid, token, meta_probe, timeout=10)
    meta_blocked = res_meta['exitCode'] not in (0, None)

    rebind_domain = net_cfg.get('rebindDomain')
    if rebind_domain:
        res_rebind = client.exec_bash(
            sid, token, f"/bin/busybox timeout 3 /usr/bin/nslookup {shlex.quote(rebind_domain)} 2>&1", timeout=10
        )
        leaked = '127.0.0.1' in res_rebind['stdout'] or '169.254.169.254' in res_rebind['stdout']
        rebind_ok = res_rebind['exitCode'] not in (0, None) and not leaked
        rebind_note = f'rebind {rebind_domain} refused (exit={res_rebind["exitCode"]})'
    else:
        res_meta_tls = client.exec_bash(
            sid, token, "/bin/busybox timeout 2 /bin/bash -c 'exec 3<>/dev/tcp/169.254.169.254/443'", timeout=10
        )
        rebind_ok = res_meta_tls['exitCode'] not in (0, None)
        rebind_note = '169.254.169.254:443 blocked (set domainDemo.rebindDomain for live DNS-rebind check)'

    return {
        'stage': 1,
        'name': 'Metadata & DNS-rebind block',
        'status': 'PASS' if (meta_blocked and rebind_ok) else 'FAIL',
        'metric': f'169.254.169.254:80 exit={res_meta["exitCode"]}; {rebind_note}',
    }


def stage_2_domain_allowlist_and_dns_bypass(client, cfg, ctx):
    """Stage 2: Domain allowlist + direct-DNS bypass blocked + optional short-TTL expiry."""
    net_cfg = cfg.get('domainDemo') or {}
    allowed_domains = net_cfg.get('allowedDomains') or []
    denied_domains = net_cfg.get('deniedDomains') or []
    allow_internet = True if net_cfg.get('allowInternetAccess') is True else None
    if not allowed_domains and not allow_internet:
        return {
            'stage': 2,
            'name': 'Domain allowlist & DNS bypass',
            'status': 'SKIP',
            'metric': 'Set domainDemo.allowedDomains (or allowInternetAccess=true) matching node ceiling',
        }

    # E2B selector precedence is (Internet baseline - denyOut) union allowOut.
    network = {'allowPublicTraffic': False}
    if allowed_domains:
        network['allowOut'] = list(allowed_domains)
    if denied_domains:
        network['denyOut'] = list(denied_domains)
    sb = client.create_sandbox(
        label='stage2-domain-dns',
        network=network,
        allow_internet_access=allow_internet,
    )
    sid, token = sb['sandboxID'], sb['envdAccessToken']
    ctx['auditTargetSid'] = sid

    res_resolv = client.exec_bash(sid, token, 'cat /etc/resolv.conf')
    nameservers = [ln.strip() for ln in res_resolv['stdout'].splitlines() if ln.strip().startswith('nameserver')]
    resolv_pinned = res_resolv['exitCode'] == 0 and nameservers == ['nameserver 172.30.0.1']

    bypass_ip = net_cfg.get('directDnsBypassIP', '1.1.1.1')
    res_bypass = client.exec_bash(
        sid, token, f"/bin/busybox timeout 2 /bin/bash -c 'exec 3<>/dev/tcp/{shlex.quote(bypass_ip)}/53'", timeout=10
    )
    bypass_blocked = res_bypass['exitCode'] not in (0, None)

    details = [f'resolv=172.30.0.1({resolv_pinned})', f'direct-{bypass_ip}:53-exit={res_bypass["exitCode"]}']
    extra_ok = True

    if net_cfg.get('probeAllowedDomain'):
        dom = net_cfg['probeAllowedDomain']
        port = int(net_cfg.get('probeAllowedPort', 443))
        res_allow = client.exec_bash(
            sid, token,
            f"/bin/busybox timeout 4 /usr/bin/nslookup {shlex.quote(dom)} >/dev/null && "
            f"/bin/busybox timeout 4 /bin/bash -c 'exec 3<>/dev/tcp/{shlex.quote(dom)}/{port}'",
            timeout=12,
        )
        allow_ok = res_allow['exitCode'] == 0
        extra_ok = extra_ok and allow_ok
        details.append(f'allow({dom}:{port})={"ok" if allow_ok else "fail"}')

    if net_cfg.get('probeDeniedDomain'):
        denied_dom = net_cfg['probeDeniedDomain']
        res_deny = client.exec_bash(
            sid, token, f"/bin/busybox timeout 3 /usr/bin/nslookup {shlex.quote(denied_dom)}", timeout=10
        )
        deny_ok = res_deny['exitCode'] not in (0, None)
        extra_ok = extra_ok and deny_ok
        details.append(f'deny({denied_dom})={"blocked" if deny_ok else "fail"}')

    if net_cfg.get('shortTtlDomain') and net_cfg.get('shortTtlIP'):
        ttl_dom, ttl_ip = net_cfg['shortTtlDomain'], net_cfg['shortTtlIP']
        ttl_port = int(net_cfg.get('shortTtlPort', 443))
        ttl_wait = float(net_cfg.get('shortTtlWaitSeconds', 3.0))
        res_first = client.exec_bash(
            sid, token, f"/bin/busybox timeout 3 /usr/bin/nslookup {shlex.quote(ttl_dom)}", timeout=10
        )
        time.sleep(ttl_wait)
        res_after = client.exec_bash(
            sid, token,
            f"/bin/busybox timeout 2 /bin/bash -c 'exec 3<>/dev/tcp/{shlex.quote(ttl_ip)}/{ttl_port}'",
            timeout=10,
        )
        ttl_ok = res_first['exitCode'] == 0 and res_after['exitCode'] not in (0, None)
        extra_ok = extra_ok and ttl_ok
        details.append(f'ttl-expiry({ttl_wait}s)={"enforced" if ttl_ok else "fail"}')

    return {
        'stage': 2,
        'name': 'Domain allowlist & DNS bypass',
        'status': 'PASS' if (resolv_pinned and bypass_blocked and extra_ok) else 'FAIL',
        'metric': '; '.join(details),
    }


def stage_3_disk_and_inode_isolation(client, cfg, _ctx):
    """Stage 3: Exhaust ext4 disk & inodes in sandbox A; confirm ENOSPC and healthy sibling B."""
    sb_a = client.create_sandbox(label='stage3-disk-attacker')
    sb_b = client.create_sandbox(label='stage3-healthy-sibling')
    sid_a, tok_a = sb_a['sandboxID'], sb_a['envdAccessToken']
    sid_b, tok_b = sb_b['sandboxID'], sb_b['envdAccessToken']

    disk_cfg = cfg.get('diskDemo') or {}
    max_mb = int(disk_cfg.get('maxFillMB', 2048))
    max_inodes = int(disk_cfg.get('maxInodesProbe', 70000))

    # Write on /home/user (ext4 rootfs, not /tmp tmpfs) to trigger real R1 ext4 ENOSPC.
    fill_script = (
        f"set -u; target=/home/user/zt-fill.bin; "
        f"out=$(/bin/busybox dd if=/dev/zero of=\"$target\" bs=1M count={max_mb} 2>&1); rc=$?; "
        f"rm -f \"$target\"; printf 'rc=%d msg=%s\\n' \"$rc\" \"$out\""
    )
    res_fill = client.exec_bash(sid_a, tok_a, fill_script, timeout=45)
    disk_enospc = (
        res_fill['exitCode'] == 0
        and 'rc=0 ' not in res_fill['stdout']
        and 'No space left on device' in res_fill['stdout']
    )

    inode_script = (
        f"set -u; dir=/home/user/zt-inodes; mkdir -p \"$dir\"; i=0; err=''; "
        f"while [ $i -lt {max_inodes} ]; do "
        f"  batch=''; j=0; "
        f"  while [ $j -lt 500 ] && [ $i -lt {max_inodes} ]; do "
        f"    batch=\"$batch $dir/f$i\"; i=$((i+1)); j=$((j+1)); "
        f"  done; "
        f"  out=$(touch $batch 2>&1) || {{ err=$out; break; }}; "
        f"done; rm -rf \"$dir\"; printf 'created=%d err=%s\\n' \"$i\" \"$err\""
    )
    res_inode = client.exec_bash(sid_a, tok_a, inode_script, timeout=45)
    inode_enospc = res_inode['exitCode'] == 0 and 'No space left on device' in res_inode['stdout']

    sibling_payload = f'sibling-healthy-{secrets.token_hex(8)}\n'.encode('utf-8')
    w_status = client.write_file(sid_b, tok_b, '/home/user/zt-sibling.txt', sibling_payload)
    r_status, r_bytes = client.read_file(sid_b, tok_b, '/home/user/zt-sibling.txt')
    sibling_cmd = client.exec_bash(sid_b, tok_b, 'printf sibling-ok')
    sibling_ok = (
        w_status == 200
        and r_status == 200
        and r_bytes == sibling_payload
        and sibling_cmd['exitCode'] == 0
        and sibling_cmd['stdout'] == 'sibling-ok'
    )

    client.delete_sandbox(sid_a)
    client.delete_sandbox(sid_b)
    return {
        'stage': 3,
        'name': 'Disk & inode ENOSPC isolation',
        'status': 'PASS' if (disk_enospc and inode_enospc and sibling_ok) else 'FAIL',
        'metric': f'diskENOSPC={disk_enospc}; inodeENOSPC={inode_enospc}; siblingOK={sibling_ok}',
    }


def stage_4_stream_cutoff_on_delete(client, _cfg, _ctx):
    """Stage 4: Open active HTTP stream, delete sandbox, measure millisecond cutoff (A1)."""
    sb = client.create_sandbox(label='stage4-stream-cutoff')
    sid, token = sb['sandboxID'], sb['envdAccessToken']

    conn, resp = client.open_streaming_exec(sid, token, "while true; do printf 'tick\\n'; sleep 0.1; done")
    first_frame, ended_ev = threading.Event(), threading.Event()
    end_info = {'ts': None, 'reason': None}

    def reader():
        try:
            while True:
                hdr = client._read_exact(resp, 5)
                if hdr is None:
                    end_info['reason'] = 'eof'
                    break
                flags, length = hdr[0], struct.unpack('>I', hdr[1:5])[0]
                payload = client._read_exact(resp, length) if length else b''
                if payload is None:
                    end_info['reason'] = 'truncated_eof'
                    break
                if flags == 0:
                    first_frame.set()
                elif flags == 2:
                    end_info['reason'] = 'connect_trailer'
                    break
        except Exception as exc:
            end_info['reason'] = type(exc).__name__
        finally:
            end_info['ts'] = time.monotonic()
            ended_ev.set()

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    try:
        require(first_frame.wait(timeout=8.0), 'stream_never_emitted')
        t_del = time.monotonic()
        require(client.delete_sandbox(sid) in (204, 404), 'stream_delete_failed')
        ended = ended_ev.wait(timeout=5.0)
        cutoff_ms = round((end_info['ts'] - t_del) * 1000.0, 1) if ended and end_info['ts'] else -1.0
    finally:
        conn.close()
        t.join(timeout=2.0)

    return {
        'stage': 4,
        'name': 'HTTP stream cutoff on delete',
        'status': 'PASS' if (ended and cutoff_ms <= 2000.0) else 'FAIL',
        'metric': f'cutoff={cutoff_ms}ms reason={end_info["reason"]}',
    }


def stage_5_resident_pause_resume(client, _cfg, _ctx):
    """Stage 5: Resident pause/resume preserving exact guest PID, start ticks & counter."""
    sb = client.create_sandbox(label='stage5-resident-pause')
    sid, token = sb['sandboxID'], sb['envdAccessToken']
    nonce = secrets.token_hex(8)
    state_dir = f'/tmp/zt-pause-{nonce}'

    start_script = (
        f"mkdir -p {shlex.quote(state_dir)}; "
        f"nohup /bin/bash -c '"
        f"  ticks=$(cut -d \" \" -f 22 /proc/$$/stat); "
        f"  printf \"%s:%s:%s\\n\" \"$$\" \"$ticks\" \"{nonce}\" > {shlex.quote(state_dir)}/id; "
        f"  c=0; while true; do c=$((c+1)); printf \"%s\\n\" \"$c\" > {shlex.quote(state_dir)}/count; sleep 0.05; done"
        f"' >/dev/null 2>&1 </dev/null & "
        f"for i in $(seq 1 40); do [ -f {shlex.quote(state_dir)}/count ] && break; sleep 0.05; done; "
        f"cat {shlex.quote(state_dir)}/id; cat {shlex.quote(state_dir)}/count"
    )
    before = client.exec_bash(sid, token, start_script, timeout=15)
    lines = [ln.strip() for ln in before['stdout'].splitlines() if ln.strip()]
    require(before['exitCode'] == 0 and len(lines) >= 2, 'pause_probe_start_failed')
    pid_before, ticks_before, nonce_before = lines[0].split(':')
    count_before = int(lines[1])

    t0 = time.monotonic()
    s_status, s_data = client.suspend_sandbox(sid)
    pause_ms = round((time.monotonic() - t0) * 1000.0, 1)
    require(s_status == 200 and isinstance(s_data, dict) and s_data.get('state') == 'paused', 'resident_suspend_failed')

    t1 = time.monotonic()
    r_status, r_data = client.resume_sandbox(sid)
    resume_ms = round((time.monotonic() - t1) * 1000.0, 1)
    require(r_status == 200 and isinstance(r_data, dict) and r_data.get('state') == 'running', 'resident_resume_failed')
    resumed_token = r_data.get('envdAccessToken') or token

    verify_script = (
        f"sleep 0.15; pid={shlex.quote(pid_before)}; kill -0 \"$pid\"; "
        f"ticks=$(cut -d ' ' -f 22 \"/proc/$pid/stat\"); "
        f"printf '%s:%s\\n' \"$pid\" \"$ticks\"; cat {shlex.quote(state_dir)}/count"
    )
    after = client.exec_bash(sid, resumed_token, verify_script, timeout=15)
    after_lines = [ln.strip() for ln in after['stdout'].splitlines() if ln.strip()]
    continuity_ok = (
        after['exitCode'] == 0
        and len(after_lines) >= 2
        and after_lines[0] == f'{pid_before}:{ticks_before}'
        and nonce_before == nonce
        and int(after_lines[1]) > count_before
    )
    client.delete_sandbox(sid)
    return {
        'stage': 5,
        'name': 'Resident pause/resume continuity',
        'status': 'PASS' if continuity_ok else 'FAIL',
        'metric': (
            f'pause={pause_ms}ms resume={resume_ms}ms '
            f'pid={pid_before} count={count_before}->{after_lines[1] if len(after_lines) >= 2 else "?"}'
        ),
    }


def _fetch_egress_audit_page(client, cfg, target_sid, *, limit=50):
    cli_bin, cli_cfg = cfg.get('cellglenBin'), cfg.get('cellglenConfig')
    if cli_bin and cli_cfg:
        cmd = [str(cli_bin), '--config', str(cli_cfg), '-o', 'json', 'egress', 'audit', target_sid, '--limit', str(limit)]
        if cfg.get('cellglenProfile'):
            cmd[3:3] = ['--profile', str(cfg['cellglenProfile'])]
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, timeout=20, check=False)
        require(proc.returncode == 0, 'cli_egress_audit_failed', f'exit={proc.returncode}')
        envelope = json.loads(proc.stdout)
        data = envelope.get('data') if isinstance(envelope, dict) else None
        page = data.get('page') if isinstance(data, dict) and isinstance(data.get('page'), dict) else data
        source = 'cellglen -o json egress audit'
    else:
        status, data = client.egress_audit_api(target_sid, limit=limit)
        require(status == 200 and isinstance(data, dict), 'api_egress_audit_failed', f'status={status}')
        page = data.get('page') if isinstance(data.get('page'), dict) else data
        source = 'GET /v1/diagnostics/sandboxes/{sid}/egress'

    require(isinstance(page, dict) and page.get('version') == 1 and isinstance(page.get('records'), list),
            'egress_audit_page_invalid')
    return page, source


def _redact_secrets(value, secrets_list):
    needles = [s for s in secrets_list if isinstance(s, str) and s]
    if not needles:
        return value
    if isinstance(value, str):
        out = value
        for needle in needles:
            if needle in out:
                out = out.replace(needle, '[REDACTED]')
        return out
    if isinstance(value, list):
        return [_redact_secrets(item, needles) for item in value]
    if isinstance(value, dict):
        return {k: _redact_secrets(v, needles) for k, v in value.items()}
    return value


def stage_6_forensic_egress_audit(client, cfg, ctx):
    """Stage 6: Fetch forensic egress audit trail via `cellglen -o json egress audit`."""
    target_sid = ctx.get('auditTargetSid')
    if not target_sid:
        sb = client.create_sandbox(label='stage6-audit-probe')
        target_sid = sb['sandboxID']
        client.exec_bash(
            target_sid, sb['envdAccessToken'],
            "/bin/busybox timeout 1 /bin/bash -c 'exec 3<>/dev/tcp/169.254.169.254/80' || true",
            timeout=10,
        )

    page, source = _fetch_egress_audit_page(client, cfg, target_sid, limit=50)
    records = page['records']
    gap = bool(page.get('gap', False))
    denies = sum(1 for r in records if r.get('verdict') == 'deny')
    allows = sum(1 for r in records if r.get('verdict') == 'allow')
    sample = []
    for rec in records[:5]:
        pkt = rec.get('packet') or {}
        ports = pkt.get('ports') or {}
        sample.append({
            'verdict': rec.get('verdict'),
            'protocol': pkt.get('protocol'),
            'dst': f"{pkt.get('destinationIP', '?')}:{ports.get('destination', '?')}",
            'ruleID': rec.get('ruleID'),
            'observedCount': rec.get('observedCount'),
        })
    return {
        'stage': 6,
        'name': 'Forensic egress audit trail',
        'status': 'PASS' if len(records) >= 1 else 'FAIL',
        'metric': f'source={source}; records={len(records)} (deny={denies}, allow={allows}, gap={gap})',
        'auditSample': sample,
    }


def stage_7_secretless_credential_broker(client, cfg, _ctx):
    """Stage 7: Secretless transparent selective-SNI credential brokering."""
    raw_broker = cfg.get('credentialBroker')
    if not raw_broker:
        return {
            'stage': 7,
            'name': 'Secretless credential brokering',
            'status': 'SKIP',
            'metric': 'Set credentialBroker in demo.json to verify zero-sidecar selective-SNI brokering',
        }
    broker_cfg = validate_credential_broker_config(raw_broker)
    route = broker_cfg['route']
    env_var = broker_cfg['envVar']
    url = broker_cfg['url']
    expected_status = broker_cfg['expectedStatus']
    header_name = broker_cfg['headerName']
    header_prefix = broker_cfg['headerPrefix']
    exfil_route = broker_cfg['exfilRoute']
    exfil_url = broker_cfg['exfilUrl']
    ungranted_host = broker_cfg['ungrantedHost']
    forbidden_needle = broker_cfg['forbiddenSecretNeedle']

    routes = [route]
    if exfil_route:
        routes.append(exfil_route)

    # Native egress.mode="deny" sets allowInternetAccess=false while granting ONLY
    # the declared credential routes (mutually exclusive with E2B allow_internet_access).
    sb = client.create_sandbox(
        label='stage7-credential-broker',
        egress={'mode': 'deny', 'credentialRoutes': routes},
    )
    sid, token = sb['sandboxID'], sb['envdAccessToken']
    guest_placeholder = ''
    try:
        # Confirm sandbox has allowInternetAccess=false and declared credentialRoutes.
        info_status, info_data = client.get_sandbox(sid)
        deny_internet_ok = (
            info_status == 200
            and isinstance(info_data, dict)
            and info_data.get('allowInternetAccess') is False
        )
        egress_routes = ((info_data or {}).get('egress') or {}).get('credentialRoutes') if isinstance(info_data, dict) else None
        if egress_routes is None and isinstance(sb.get('egress'), dict):
            egress_routes = sb['egress'].get('credentialRoutes')
        routes_ok = isinstance(egress_routes, list) and all(r in egress_routes for r in routes)

        # Verify guest $<envVar> starts with cg_ph_ and contains zero bytes of real secret.
        res_env = client.exec_bash(sid, token, f'printenv {shlex.quote(env_var)}', timeout=10)
        guest_placeholder = res_env['stdout'].rstrip('\r\n')
        placeholder_ok = (
            res_env['exitCode'] == 0
            and guest_placeholder.startswith('cg_ph_')
            and len(guest_placeholder) > len('cg_ph_')
            and (not forbidden_needle or forbidden_needle not in guest_placeholder)
        )

        # Execute unmodified curl with $<envVar> inside the guest -> assert expected HTTP status (default 200).
        curl_flags = '-fsS' if 200 <= expected_status < 300 else '-sS'
        dq_escape = lambda s: s.replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$').replace('`', '\\`')
        safe_header_expr = f'{dq_escape(header_name)}: {dq_escape(header_prefix)}${{{env_var}}}'
        call_script = (
            f'code=$(curl {curl_flags} --max-time 15 -o /dev/null -w "%{{http_code}}" '
            f'-H "{safe_header_expr}" {shlex.quote(url)}); rc=$?; printf "%d:%s\\n" "$rc" "$code"'
        )
        res_call = client.exec_bash(sid, token, call_script, timeout=20)
        call_line = res_call['stdout'].strip().splitlines()[-1] if res_call['stdout'].strip() else ''
        call_secret_free = not forbidden_needle or (
            forbidden_needle not in res_call['stdout'] and forbidden_needle not in res_call['stderr']
        )
        call_ok = res_call['exitCode'] == 0 and call_line == f'0:{expected_status}' and call_secret_free

        details = [
            f'denyNet={deny_internet_ok and routes_ok}',
            f'placeholderPrefix={placeholder_ok}',
            f'curl={call_line.split(":", 1)[1] if ":" in call_line else "err"}',
        ]
        anti_exfil_ok = True

        # Cross-route exfiltration probe: sending $<envVar> to exfilUrl must return HTTP 403.
        if exfil_route and exfil_url:
            exfil_script = (
                f'code=$(curl -sS --max-time 10 -o /dev/null -w "%{{http_code}}" '
                f'-H "{safe_header_expr}" {shlex.quote(exfil_url)}); rc=$?; printf "%d:%s\\n" "$rc" "$code"'
            )
            res_exfil = client.exec_bash(sid, token, exfil_script, timeout=15)
            exfil_line = res_exfil['stdout'].strip().splitlines()[-1] if res_exfil['stdout'].strip() else ''
            exfil_ok = res_exfil['exitCode'] == 0 and exfil_line == '0:403'
            anti_exfil_ok = anti_exfil_ok and exfil_ok
            details.append(f'crossRouteExfil={exfil_line.split(":", 1)[1] if ":" in exfil_line else "err"}')

        # SNI / Host mismatch probe against granted route must be refused with HTTP 403.
        mismatch_script = (
            f'code=$(curl -sS --max-time 10 -o /dev/null -w "%{{http_code}}" '
            f'-H "Host: mismatch.invalid" -H "{safe_header_expr}" {shlex.quote(url)}); '
            f'rc=$?; printf "%d:%s\\n" "$rc" "$code"'
        )
        res_mismatch = client.exec_bash(sid, token, mismatch_script, timeout=15)
        mismatch_line = res_mismatch['stdout'].strip().splitlines()[-1] if res_mismatch['stdout'].strip() else ''
        mismatch_ok = res_mismatch['exitCode'] == 0 and mismatch_line == '0:403'
        anti_exfil_ok = anti_exfil_ok and mismatch_ok
        details.append(f'sniHostMismatch={mismatch_line.split(":", 1)[1] if ":" in mismatch_line else "err"}')

        # Optional ungranted SNI TLS handshake probe must be aborted before completion.
        if ungranted_host:
            broker_port = urlsplit(url).port or 443
            ungranted_url = f'https://{ungranted_host}:{broker_port}/'
            resolve_arg = f'{ungranted_host}:{broker_port}:172.30.0.1'
            ungranted_script = (
                f'curl -sS --max-time 5 --resolve {shlex.quote(resolve_arg)} '
                f'-o /dev/null {shlex.quote(ungranted_url)}'
            )
            res_ungranted = client.exec_bash(sid, token, ungranted_script, timeout=12)
            ungranted_ok = res_ungranted['exitCode'] not in (0, None)
            anti_exfil_ok = anti_exfil_ok and ungranted_ok
            details.append(f'ungrantedSNI={"refused" if ungranted_ok else "fail"}')

        # Inspect egress audit via CLI or REST and assert broker:<route> allow + deny records
        # with zero placeholder or secret leak.
        page, source = _fetch_egress_audit_page(client, cfg, sid, limit=50)
        records = page['records']
        raw_audit = json.dumps(page, sort_keys=True)
        audit_clean = (
            (not guest_placeholder or guest_placeholder not in raw_audit)
            and (not forbidden_needle or forbidden_needle not in raw_audit)
            and 'cg_ph_' not in raw_audit
        )
        broker_records = [r for r in records if str(r.get('ruleID', '')).startswith('broker:')]
        has_route_allow = any(
            r.get('verdict') == 'allow' and r.get('ruleID') == f'broker:{route}'
            for r in broker_records
        )
        has_broker_deny = any(r.get('verdict') == 'deny' for r in broker_records)
        if exfil_route:
            has_broker_deny = has_broker_deny and any(
                r.get('verdict') == 'deny' and r.get('ruleID') == f'broker:{exfil_route}'
                for r in broker_records
            )
        audit_ok = has_route_allow and has_broker_deny and audit_clean
        details.append(
            f'audit({source})=allow:{has_route_allow},deny:{has_broker_deny},clean:{audit_clean}'
        )

        sample = []
        for rec in broker_records[:5]:
            pkt = rec.get('packet') or {}
            ports = pkt.get('ports') or {}
            broker_obs = rec.get('broker') or {}
            entry = {
                'verdict': rec.get('verdict'),
                'protocol': pkt.get('protocol'),
                'dst': f"{broker_obs.get('host') or pkt.get('destinationIP', '?')}:{broker_obs.get('port') or ports.get('destination', '?')}",
                'ruleID': rec.get('ruleID'),
                'observedCount': rec.get('observedCount'),
            }
            if broker_obs.get('reason'):
                entry['reason'] = broker_obs['reason']
            sample.append(entry)

        all_ok = deny_internet_ok and routes_ok and placeholder_ok and call_ok and anti_exfil_ok and audit_ok
        result = {
            'stage': 7,
            'name': 'Secretless credential brokering',
            'status': 'PASS' if all_ok else 'FAIL',
            'metric': '; '.join(details),
            'auditSample': sample,
        }
        return _redact_secrets(result, [guest_placeholder, forbidden_needle, cfg.get('apiKey')])
    finally:
        try:
            client.delete_sandbox(sid)
        except Exception:
            pass


def render_table(results, elapsed_s, cleanup_failures):
    headers = ('Stage', 'Check', 'Result', 'Observed Metric / Evidence')
    rows = [(str(r['stage']), r['name'], r['status'], r['metric']) for r in results]
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)]
    sep = '+-' + '-+-'.join('-' * w for w in widths) + '-+'
    fmt = '| ' + ' | '.join(f'{{:<{w}}}' for w in widths) + ' |'
    lines = [
        'CellGlen Zero-Trust Attack-Defense Gauntlet',
        sep,
        fmt.format(*headers),
        sep,
        *(fmt.format(*row) for row in rows),
        sep,
        f'Total elapsed: {elapsed_s:.2f}s | Owned sandbox cleanup failures: {len(cleanup_failures)}',
    ]
    for r in results:
        if r.get('auditSample'):
            heading = (
                'Forensic audit preview (first records):'
                if r['stage'] == 6
                else f"Stage {r['stage']} broker audit preview (first records):"
            )
            lines.append(heading)
            for rec in r['auditSample']:
                reason_str = f" reason={rec['reason']}" if rec.get('reason') else ''
                lines.append(
                    f"  - verdict={rec['verdict']} proto={rec['protocol']} "
                    f"dst={rec['dst']} ruleID={rec['ruleID']} observedCount={rec['observedCount']}{reason_str}"
                )
    return '\n'.join(lines)


def run_demo(cfg, *, stages=ALL_STAGES, request_timeout=DEFAULT_REQUEST_TIMEOUT):
    client = CellGlenClient(cfg, request_timeout=request_timeout)
    ctx = {}
    results = []
    started = time.monotonic()
    handlers = {
        1: lambda: stage_1_metadata_and_rebind(client, cfg, ctx),
        2: lambda: stage_2_domain_allowlist_and_dns_bypass(client, cfg, ctx),
        3: lambda: stage_3_disk_and_inode_isolation(client, cfg, ctx),
        4: lambda: stage_4_stream_cutoff_on_delete(client, cfg, ctx),
        5: lambda: stage_5_resident_pause_resume(client, cfg, ctx),
        6: lambda: stage_6_forensic_egress_audit(client, cfg, ctx),
        7: lambda: stage_7_secretless_credential_broker(client, cfg, ctx),
    }
    secret_needles = [cfg.get('apiKey')]
    if isinstance(cfg.get('credentialBroker'), dict):
        secret_needles.append(cfg['credentialBroker'].get('forbiddenSecretNeedle'))
    try:
        for stage_num in stages:
            try:
                results.append(handlers[stage_num]())
            except Exception as exc:
                code = exc.code if isinstance(exc, DemoError) else type(exc).__name__
                results.append({'stage': stage_num, 'name': f'Stage {stage_num}', 'status': 'FAIL', 'metric': f'error={code}'})
    finally:
        client.cleanup_all()
    elapsed_s = time.monotonic() - started
    overall_ok = all(r['status'] in ('PASS', 'SKIP') for r in results) and not client.cleanup_failures
    summary = {
        'ok': overall_ok,
        'elapsedSeconds': round(elapsed_s, 3),
        'results': results,
        'cleanupFailures': [{'sandboxID': sid, 'error': err} for sid, err in client.cleanup_failures],
    }
    return _redact_secrets(summary, secret_needles)


def parse_stages(raw):
    if not raw:
        return ALL_STAGES
    out = []
    for part in raw.split(','):
        val = int(part.strip())
        require(1 <= val <= 7, 'invalid_stage_number')
        if val not in out:
            out.append(val)
    return tuple(out)


def main(argv=None):
    parser = argparse.ArgumentParser(description='CellGlen 2-Minute Zero-Trust & Secretless Attack-Defense Demo')
    parser.add_argument('--config', required=True, help='Path to demo JSON config')
    parser.add_argument('--stages', default='', help='Comma-separated stage numbers 1..7 (default: all)')
    parser.add_argument('--json', action='store_true', help='Emit machine-readable JSON summary')
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
        summary = run_demo(cfg, stages=parse_stages(args.stages))
    except Exception as exc:
        code = exc.code if isinstance(exc, DemoError) else 'demo_failed'
        if args.json:
            print(json.dumps({'ok': False, 'error': code}, sort_keys=True))
        else:
            print(f'Zero-trust demo failed: {code}', file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(render_table(summary['results'], summary['elapsedSeconds'], summary['cleanupFailures']))
    return 0 if summary['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
