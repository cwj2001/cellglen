// Test-only lifecycle instrumentation: the SDK still dispatches every request
// through its real, unmodified undici Agent. No fetch or response substitution.
import { registerHooks } from 'node:module';

const key = Symbol.for('cellglen.acceptance.undiciAgents');
const agents = globalThis[key] ??= new Set();
const wrapper = new URL('./tracked-undici.mjs', import.meta.url);
const hook = registerHooks({
  resolve(specifier, context, nextResolve) {
    const resolved = nextResolve(specifier, context);
    if ((specifier === 'undici8' || specifier === 'undici') &&
        context.parentURL?.includes('/node_modules/e2b/dist/')) {
      const target = new URL(wrapper);
      target.searchParams.set('module', resolved.url);
      return { url: target.href, shortCircuit: true };
    }
    return resolved;
  },
});

export async function closeSDKTransports() {
  const results = await Promise.allSettled([...agents].map(agent => agent.close()));
  hook.deregister();
  agents.clear();
  if (results.some(result => result.status === 'rejected')) {
    throw new Error('SDK transport close failed');
  }
}
