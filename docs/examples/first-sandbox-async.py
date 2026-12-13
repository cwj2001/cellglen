#!/usr/bin/env python3
"""Minimal quickstart using the official asynchronous Python E2B SDK (v2).

Environment variables:
  CELLGLEN_API_URL       HTTPS management origin (e.g. https://127.0.0.1:8443)
  CELLGLEN_SANDBOX_URL   Optional data-plane origin (defaults to CELLGLEN_API_URL)
  CELLGLEN_API_KEY       Deployment management API key
  CELLGLEN_TEMPLATE_ID   Template ID (defaults to "base")

For a private/local CA (such as `cellglen init`), set SSL_CERT_FILE=/path/to/ca.pem
and SSL_CERT_DIR="" before running Python.
"""
import asyncio
import os
import re
import sys
from urllib.parse import urlsplit

# Disable pre-write connection retries before importing e2b so create is never replayed.
os.environ['E2B_CONNECTION_RETRIES'] = '0'

PAYLOAD = b'Hello from CellGlen\n'
GUEST_PATH = '/tmp/cellglen-hello.txt'


def _load_e2b():
    import e2b
    return e2b


def _https_origin(value):
    if not re.fullmatch(r'https://[^\s/?#@\\]+/?', value):
        raise ValueError('Use a trusted CellGlen HTTPS origin')
    parsed = urlsplit(value)
    if not parsed.hostname or parsed.port == 0:
        raise ValueError('Use a trusted CellGlen HTTPS origin')
    return f'https://{parsed.netloc}'


async def run_async(*, env=None, sdk_module=None):
    environ = os.environ if env is None else env
    raw_api_url = environ.get('CELLGLEN_API_URL', '').strip()
    api_key = environ.get('CELLGLEN_API_KEY', '').strip()
    template_id = environ.get('CELLGLEN_TEMPLATE_ID', '').strip() or 'base'
    if not raw_api_url or not api_key:
        print('Set CELLGLEN_API_URL and CELLGLEN_API_KEY before running.', file=sys.stderr)
        return 2
    try:
        api_url = _https_origin(raw_api_url)
        raw_sandbox_url = environ.get('CELLGLEN_SANDBOX_URL', '').strip() or api_url
        sandbox_url = _https_origin(raw_sandbox_url)
    except ValueError as exc:
        print(f'Invalid CellGlen origin: {exc}', file=sys.stderr)
        return 2

    e2b = _load_e2b() if sdk_module is None else sdk_module
    client = e2b.E2B(
        api_key=api_key,
        api_url=api_url,
        sandbox_url=sandbox_url,
        debug=False,
        retries=0,
        request_timeout=30,
    )

    sandbox = await client.AsyncSandbox.create(template=template_id, timeout=300, retries=0)
    print(f'Sandbox created: {sandbox.sandbox_id}')
    try:
        res = await sandbox.commands.run("printf 'CellGlen command OK\\n'; id -u", timeout=30)
        if res.exit_code != 0:
            raise RuntimeError(f'unexpected guest exit code: {res.exit_code}')
        print(res.stdout, end='')

        await sandbox.files.write(GUEST_PATH, PAYLOAD)
        data = bytes(await sandbox.files.read(GUEST_PATH, format='bytes'))
        if data != PAYLOAD:
            raise RuntimeError('guest file readback mismatch')
        print(f'File round-trip OK ({len(data)} bytes)')
    finally:
        await client.AsyncSandbox.kill(sandbox.sandbox_id)
        print(f'Sandbox deleted: {sandbox.sandbox_id}')
    return 0


def main(*, env=None, sdk_module=None):
    return asyncio.run(run_async(env=env, sdk_module=sdk_module))


if __name__ == '__main__':
    raise SystemExit(main())
