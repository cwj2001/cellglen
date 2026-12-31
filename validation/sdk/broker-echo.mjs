import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

// Only the validation driver knows the expected credential. Never interpolate it
// into guest commands, include response bodies in errors, or compare a redacted
// header with the plaintext expected by the upstream.
function readEcho(stdout, secret) {
  assert.ok(!secret || !stdout.includes(secret), 'broker exposed plaintext to the guest')
  let echo
  try {
    echo = JSON.parse(stdout)
  } catch {
    throw new Error('invalid HTTPS echo response')
  }
  assert.ok(echo?.headerSHA256 && typeof echo.headerSHA256 === 'object' && !Array.isArray(echo.headerSHA256), 'missing upstream header receipts')
  return echo
}

export function assertBrokerEcho(stdout, header, secret, prefix = 'Bearer ') {
  const echo = readEcho(stdout, secret)
  const digest = echo.headerSHA256[header.toLowerCase()]
  const reflected = Object.entries(echo.headers ?? {}).find(([name]) => name.toLowerCase() === header.toLowerCase())?.[1]
  if (reflected !== undefined) {
    assert.ok(reflected === '[REDACTED]' || reflected === `${prefix}[REDACTED]`, 'broker did not redact the injected header')
  }
  if (secret) {
    const expected = createHash('sha256').update(prefix + secret).digest('hex')
    assert.ok(digest === expected, 'upstream did not receive the expected header')
  } else {
    // Static soak deployments can keep the synthetic value only on the host.
    assert.ok(header.toLowerCase() === 'authorization' && reflected === 'Bearer [REDACTED]' && /^[a-f0-9]{64}$/.test(digest), 'missing static broker confirmation')
  }
}

// One JSON request and one form request. Compare the complete wire echoes
// without including either side of the comparison in assertion diagnostics.
export function assertSubstitutionEcho(stdout, secret) {
  const digest = createHash('sha256').update(secret).digest('hex')
  const prefix = `${digest}\n[REDACTED]\n/substitution/[REDACTED]\ntoken=[REDACTED]\n`
  const expected = `${prefix}{"token":"[REDACTED]"}\n${prefix}token=[REDACTED]\n`
  assert.ok(stdout === expected, 'incorrect credential rotation receipt or unredacted upstream echo')
}

export function assertBrokerAbsent(stdout, header, secret) {
  const echo = readEcho(stdout, secret)
  assert.ok(!Object.hasOwn(echo.headerSHA256, header.toLowerCase()), 'unexpected upstream credential grant')
}
