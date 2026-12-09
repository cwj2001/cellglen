"""Pinned official SDK selector serialization and opt-in deployment consumer."""
import argparse
import asyncio
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import secrets
import ssl
from unittest.mock import patch
from urllib.parse import urlsplit

from run import private_json, private_directory, publish, require

IP = '198.18.47.2'
DOMAIN_ALLOW = ('api.example.com', '*.cdn.example.com')
DOMAIN_DENY = ('blocked.cdn.example.com',)
INVALID_DOMAIN = '*.com'

NETWORKS = {
    'false': {'allow_public_traffic': False, 'allow_out': [IP]},
    'true': {'allow_public_traffic': True, 'allow_out': [IP]},
    'overlap': {'allow_public_traffic': False, 'allow_out': [IP], 'deny_out': ['198.18.47.0/24']},
    'domain': {
        'allow_public_traffic': False,
        'allow_out': list(DOMAIN_ALLOW),
        'deny_out': list(DOMAIN_DENY),
    },
    'invalid_domain': {'allow_public_traffic': False, 'allow_out': [INVALID_DOMAIN]},
}
REJECTED_CASES = frozenset({'true', 'invalid_domain'})
REQUIRED_EGRESS_KEYS = frozenset({'version', 'digest', 'effective', 'dns', 'ipv6'})
ALLOWED_EGRESS_KEYS = REQUIRED_EGRESS_KEYS | frozenset({'domains', 'domainDeny'})


def dependencies():
    require(os.environ.get('E2B_CONNECTION_RETRIES') == '0', 'connection_retries_zero_required')
    require(importlib.metadata.version('e2b') == '2.55.0', 'sdk_pin_required')
    import e2b
    return e2b


def _check_ports(ports):
    require(isinstance(ports, list) and bool(ports), 'selector_ports_invalid')
    for interval in ports:
        require(isinstance(interval, list) and len(interval) == 2
                and all(type(port) is int for port in interval)
                and 1 <= interval[0] <= interval[1] <= 65535,
                'selector_ports_invalid')


def _check_cidr_rule(rule, expected_cidr=None):
    require(isinstance(rule, dict) and set(rule) == {'cidr', 'protocol', 'ports'}
            and isinstance(rule['cidr'], str) and bool(rule['cidr'])
            and rule['protocol'] in ('tcp', 'udp'),
            'selector_egress_mismatch')
    if expected_cidr is not None:
        require(rule['cidr'] == expected_cidr, 'selector_egress_mismatch')
    _check_ports(rule['ports'])


def _check_domain_rule(rule, allowed_domains):
    require(isinstance(rule, dict) and set(rule) == {'domain', 'protocol', 'ports'}
            and isinstance(rule['domain'], str) and rule['domain'] in allowed_domains
            and rule['protocol'] in ('tcp', 'udp'),
            'selector_domain_mismatch')
    _check_ports(rule['ports'])


def check_effective(value, case, *, allowed_domains=DOMAIN_ALLOW, denied_domains=DOMAIN_DENY):
    require(case in ('false', 'overlap', 'domain') and isinstance(value, dict)
            and REQUIRED_EGRESS_KEYS <= set(value) <= ALLOWED_EGRESS_KEYS
            and value.get('version') == 1
            and isinstance(value.get('digest'), str)
            and re.fullmatch(r'[0-9a-f]{64}', value['digest']) is not None
            and isinstance(value.get('effective'), list)
            and isinstance(value.get('dns'), list)
            and type(value.get('ipv6')) is bool,
            'effective_egress_missing')
    for dns_rule in value['dns']:
        _check_cidr_rule(dns_rule)
    if case in ('false', 'overlap'):
        require('domains' not in value and 'domainDeny' not in value
                and bool(value['effective']), 'effective_egress_missing')
        for rule in value['effective']:
            _check_cidr_rule(rule, expected_cidr=IP + '/32')
        return
    require('domains' in value and isinstance(value['domains'], list)
            and bool(value['domains']), 'effective_domains_missing')
    for rule in value['effective']:
        _check_cidr_rule(rule)
    allowed_set = set(allowed_domains)
    for rule in value['domains']:
        _check_domain_rule(rule, allowed_set)
    if 'domainDeny' in value:
        require(isinstance(value['domainDeny'], list) and bool(value['domainDeny'])
                and all(isinstance(item, str) and item in set(denied_domains)
                        for item in value['domainDeny']),
                'selector_domain_deny_mismatch')


def expected_wire_network(name, network):
    expected = {'allowPublicTraffic': network['allow_public_traffic'],
                'allowOut': list(network['allow_out'])}
    if 'deny_out' in network:
        expected['denyOut'] = list(network['deny_out'])
    return expected


def offline():
    """Replace only the exact HTTP transport factory; execute real SDK create."""
    sdk = dependencies()
    import httpx
    captures = []

    def capture(request):
        require(request.method == 'POST' and request.url.path == '/v2/sandboxes', 'unexpected_sdk_request')
        captures.append(json.loads(request.content))
        # Deliberate terminal rejection avoids constructing synthetic sandbox handles.
        return httpx.Response(400, json={'code': 400, 'message': 'offline capture complete'})

    async def acapture(request):
        return capture(request)

    async def lane(asynchronous):
        module = 'e2b.api.client_async.get_transport' if asynchronous else 'e2b.api.client_sync.get_transport'
        transport = httpx.MockTransport(acapture if asynchronous else capture)
        with patch(module, return_value=transport):
            for name, network in NETWORKS.items():
                before = len(captures)
                try:
                    cls = sdk.AsyncSandbox if asynchronous else sdk.Sandbox
                    result = cls.create(template='selector-offline', timeout=30, network=network,
                                        api_key='offline-not-a-secret', api_url='https://offline.invalid',
                                        retries=0, request_timeout=2)
                    if asynchronous:
                        await result
                except sdk.SandboxException:
                    pass
                require(len(captures) == before + 1, 'exactly_one_create_required')
                require(captures[-1]['network'] == expected_wire_network(name, network), 'official_wire_mismatch')
        return [{'lane': 'async' if asynchronous else 'sync', 'case': name, 'network': body['network']}
                for name, body in zip(NETWORKS, captures[-len(NETWORKS):])]

    async def both():
        return await lane(False) + await lane(True)
    return asyncio.run(both())


def profile(path):
    value = private_json(path)
    required = {'apiUrl', 'sandboxUrl', 'apiKey', 'templateID', 'timeoutSeconds'}
    optional = {'domainSelector'}
    require(required <= set(value) <= (required | optional), 'profile_fields_invalid')
    for key in ('apiUrl', 'sandboxUrl'):
        u = urlsplit(value[key])
        require(u.hostname and not u.username and not u.password and not u.query and not u.fragment
                and u.path in ('', '/') and (u.scheme == 'https' or
                u.scheme == 'http' and u.hostname in ('localhost', '127.0.0.1', '::1')), 'origin_required')
        value[key] = value[key].rstrip('/')
    require(all(isinstance(value[k], str) and value[k] for k in ('apiKey', 'templateID')), 'profile_strings_required')
    require(type(value['timeoutSeconds']) is int and 30 <= value['timeoutSeconds'] <= 120, 'bounded_lifetime_required')
    if 'domainSelector' in value:
        ds = value['domainSelector']
        require(isinstance(ds, dict) and {'allowOut'} <= set(ds) <= {'allowOut', 'denyOut'},
                'profile_domain_selector_invalid')
        require(isinstance(ds['allowOut'], list) and bool(ds['allowOut'])
                and all(isinstance(item, str) and item for item in ds['allowOut']),
                'profile_domain_selector_invalid')
        if 'denyOut' in ds:
            require(isinstance(ds['denyOut'], list)
                    and all(isinstance(item, str) and item for item in ds['denyOut']),
                    'profile_domain_selector_invalid')
    return value


def _real_cases(fixture):
    cases = [
        ('false', NETWORKS['false'], None, None),
        ('true', NETWORKS['true'], None, None),
        ('overlap', NETWORKS['overlap'], None, None),
        ('invalid_domain', NETWORKS['invalid_domain'], None, None),
    ]
    ds = fixture.get('domainSelector')
    if ds is not None:
        network = {'allow_public_traffic': False, 'allow_out': list(ds['allowOut'])}
        denied = tuple(ds.get('denyOut', ()))
        if denied:
            network['deny_out'] = list(denied)
        cases.append(('domain', network, tuple(ds['allowOut']), denied))
    return cases


async def real(fixture, receipt):
    sdk = dependencies()
    import httpx
    receipt = Path(receipt).absolute()
    private_directory(receipt.parent)
    cases = _real_cases(fixture)
    state = {'version': 1, 'runID': secrets.token_hex(16), 'apiUrl': fixture['apiUrl'],
             'sdkVersion': '2.55.0', 'sourceSHA256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
             'cases': [], 'physicalZero': 'not_established'}
    publish(receipt, state, exclusive=True)  # Never resume by creating replacements.
    opts = dict(api_key=fixture['apiKey'], api_url=fixture['apiUrl'], sandbox_url=fixture['sandboxUrl'],
                retries=0, request_timeout=10)
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False,
                                 verify=ssl.create_default_context()) as observer:
        for asynchronous in (False, True):
            for name, network, allowed_domains, denied_domains in cases:
                row = {'lane': 'async' if asynchronous else 'sync', 'case': name,
                       'operationID': secrets.token_hex(16), 'status': 'UNKNOWN', 'cleanup': 'unresolved'}
                state['cases'].append(row)
                publish(receipt, state)  # Durable intent before any create effect.
                sandbox = None
                try:
                    cls = sdk.AsyncSandbox if asynchronous else sdk.Sandbox
                    try:
                        result = cls.create(template=fixture['templateID'], timeout=fixture['timeoutSeconds'],
                                            metadata={'selectorOperationID': row['operationID']}, network=network, **opts)
                        sandbox = await result if asynchronous else result
                    except sdk.SandboxException as error:
                        require(name in REJECTED_CASES and getattr(error, 'status_code', None) == 400,
                                'create_unresolved')
                        row.update(status='rejected_400', cleanup='no_execution')
                        publish(receipt, state)
                        continue
                    row['sandboxID'] = sandbox.sandbox_id
                    publish(receipt, state)
                    require(name not in REJECTED_CASES, 'rejected_selector_unexpectedly_accepted')
                    response = await observer.get(fixture['apiUrl'] + '/sandboxes/' + sandbox.sandbox_id,
                                                  headers={'X-API-Key': fixture['apiKey']})
                    require(response.status_code == 200, 'public_info_failed')
                    info = response.json()
                    require(info['sandboxID'] == sandbox.sandbox_id and info['metadata']['selectorOperationID'] == row['operationID'],
                            'original_identity_mismatch')
                    if name == 'domain':
                        check_effective(info['egress'], name,
                                        allowed_domains=allowed_domains,
                                        denied_domains=denied_domains)
                    else:
                        check_effective(info['egress'], name)
                    row['egress'] = info['egress']
                    for token in (None, 'foreign-selector-token'):
                        headers = {'E2b-Sandbox-Id': sandbox.sandbox_id, 'E2b-Sandbox-Port': '49983'}
                        if token is not None:
                            headers['X-Access-Token'] = token
                        response = await observer.get(fixture['sandboxUrl'] + '/files?path=/tmp/selector-proof', headers=headers)
                        require(response.status_code == 401, 'unauthorized_data_access')
                    row['status'] = 'passed'
                finally:
                    if sandbox is not None:
                        # Only the exact ID received from this create; never list/delete by prefix.
                        row['cleanup'] = 'UNKNOWN'
                        publish(receipt, state)
                        result = sandbox.kill()
                        if asynchronous:
                            await result
                        response = await observer.get(fixture['apiUrl'] + '/sandboxes/' + sandbox.sandbox_id,
                                                      headers={'X-API-Key': fixture['apiKey']})
                        require(response.status_code == 404, 'owned_cleanup_unresolved')
                        row['cleanup'] = 'public_absent'
                    publish(receipt, state)
    return {'ok': True, 'cases': len(state['cases']), 'physicalZero': 'not_established'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('offline', 'real'))
    parser.add_argument('--input')
    parser.add_argument('--receipt')
    args = parser.parse_args()
    try:
        if args.mode == 'offline':
            result = {'ok': True, 'wire': offline()}
        else:
            require(args.input and args.receipt, 'private_input_and_receipt_required')
            result = asyncio.run(real(profile(args.input), args.receipt))
        print(json.dumps(result, sort_keys=True))
    except Exception:
        # Never publish SDK exception text, URLs containing keys, or private responses.
        print(json.dumps({'ok': False, 'code': 'selector_lane_failed_check_private_receipt'}))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
