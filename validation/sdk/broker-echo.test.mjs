import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { assertBrokerAbsent, assertBrokerEcho, assertSubstitutionEcho } from './broker-echo.mjs'

const synthetic = 'test-value-for-redaction'
const header = 'X-CellGlen-Injected'
const receipt = value => createHash('sha256').update(value).digest('hex')
const echo = (value, reflected) => JSON.stringify({
  headers: { [header]: reflected },
  headerSHA256: { 'x-cellglen-injected': receipt(value) },
})

test('upstream receipt proves the rotated value independently of guest redaction', () => {
  const correct = echo(`Bearer ${synthetic}`, '[REDACTED]')
  assertBrokerEcho(correct, header, synthetic)
  assert.throws(() => assertBrokerAbsent(correct, header, synthetic), /unexpected upstream/)
  assert.throws(() => assertBrokerEcho(echo('Bearer stale', '[REDACTED]'), header, synthetic), /expected header/)
  assert.throws(() => assertBrokerEcho(correct, 'X-Other', synthetic), /expected header/)
  assertBrokerAbsent('{"headerSHA256":{}}', header, synthetic)
})

test('substitution receipts require both body formats, encoded echoes and the current key', () => {
  const prefix = [receipt(synthetic), '[REDACTED]', '/substitution/[REDACTED]', 'token=[REDACTED]'].join('\n')
  const result = `${prefix}\n{"token":"[REDACTED]"}\n${prefix}\ntoken=[REDACTED]\n`
  assertSubstitutionEcho(result, synthetic)
  assert.throws(() => assertSubstitutionEcho(result, 'rotated'), /receipt/)
  for (const bad of [result.split('\n').slice(0, 5).join('\n'), result.replace('token=[REDACTED]', `token=${synthetic}`)]) {
    assert.throws(() => assertSubstitutionEcho(bad, synthetic), e => !e.message.includes(synthetic))
  }
})

test('plaintext and malformed responses fail without echoing their contents in diagnostics', () => {
  for (const body of [echo(`Bearer ${synthetic}`, `Bearer ${synthetic}`), synthetic, 'not-json', '{}']) {
    assert.throws(() => assertBrokerEcho(body, header, synthetic), e => !e.message.includes(synthetic))
  }
  const staticEcho = JSON.stringify({ headers: { Authorization: 'Bearer [REDACTED]' }, headerSHA256: { authorization: receipt(`Bearer ${synthetic}`) } })
  assertBrokerEcho(staticEcho, 'Authorization', synthetic)
  assertBrokerEcho(staticEcho, 'Authorization', '')
  assert.throws(() => assertBrokerEcho(staticEcho, header, ''), /static broker/)
})
