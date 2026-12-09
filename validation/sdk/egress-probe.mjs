import { createHash } from 'node:crypto';
import { CommandExitError } from 'e2b';
import { probeExitOutcome } from './egress-contract.mjs';

const output = value => {
  if (typeof value !== 'string') return { type: typeof value };
  const bytes = Buffer.from(value);
  return { type: 'string', bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'), prefix: bytes.subarray(0, 4096).toString('utf8'), truncated: bytes.length > 4096 };
};
export class ProbeFailure extends Error {
  constructor(observed) { super('egress_probe_execution_failed'); this.observed = observed; }
}
export async function executeGuestProbe({ run, persist }) {
  let result, errorType = null, completed = true;
  try { result = await run(); }
  catch (error) {
    errorType = error.constructor?.name ?? 'Error';
    completed = error instanceof CommandExitError;
    // e2b@2.55.0 public CommandExitError getters delegate to its private result.
    // Do not inspect that private field or replace the original command output.
    result = completed ? { exitCode: error.exitCode, stdout: error.stdout, stderr: error.stderr } : {};
  }
  const stdout = output(result.stdout), stderr = output(result.stderr);
  const exitCodeType = typeof result.exitCode;
  const exitCode = ['number', 'string', 'boolean'].includes(exitCodeType) ? result.exitCode : null;
  const receipt = { errorType, completed, exitCode, exitCodeType, stdout, stderr };
  // Original bounded private output survives even if classification rejects it.
  await persist(receipt);
  const redact = value => { const { prefix, ...safe } = value; return safe; };
  const observed = { errorType, completed, exitCode: Number.isFinite(result.exitCode) ? result.exitCode : undefined, exitCodeType, stdout: redact(stdout), stderr: redact(stderr) };
  if (!completed) throw new ProbeFailure(observed);
  let outcome;
  try { outcome = probeExitOutcome(result.exitCode); }
  catch { throw new ProbeFailure(observed); }
  return { result, outcome, observed };
}
