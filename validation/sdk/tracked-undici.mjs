const actual = await import(new URL(import.meta.url).searchParams.get('module'));
const agents = globalThis[Symbol.for('cellglen.acceptance.undiciAgents')];
export class Agent extends actual.Agent {
  constructor(options) {
    super(options);
    agents.add(this);
  }
}
export class ProxyAgent extends actual.ProxyAgent {
  constructor(options) {
    super(options);
    agents.add(this);
  }
}
export const fetch = actual.fetch;
