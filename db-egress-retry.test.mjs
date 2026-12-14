// If the first read of the agent-run history fails, the next refresh tries again (not an hour later).
import assert from 'node:assert/strict';
import http from 'node:http';
import { after, test } from 'node:test';

let runsRequests = 0;
const fake = http.createServer((req, res) => {
  const table = new URL(req.url, 'http://x').pathname.replace('/rest/v1/', '');
  if (table === 'shannon_agent_runs') {
    runsRequests += 1;
    if (runsRequests === 1) {
      res.writeHead(503, { 'content-type': 'application/json' });
      return res.end('{"message":"temporarily unavailable"}');
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify([{ id: 'run1', user_id: 'u1', target: 'https://a.test', created_at: 1 }]));
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end('[]');
});
await new Promise((resolve) => fake.listen(0, '127.0.0.1', resolve));
after(() => new Promise((resolve) => fake.close(resolve)));

Object.assign(process.env, {
  SUPABASE_URL: `http://127.0.0.1:${fake.address().port}`,
  SUPABASE_SERVICE_ROLE_KEY: 'fake-key-for-tests',
  NODE_ENV: 'test',
});
Reflect.deleteProperty(process.env, 'SHANNON_FORCE_LOCAL_DB');
const db = await import('./packages/dashboard/db.mjs');

test('a failed first read of the run history is retried on the next refresh', async () => {
  const { log, warn } = console;
  console.log = () => {};
  console.warn = () => {};
  try {
    await db.initDb();
    assert.equal(runsRequests, 1);
    assert.equal(db.listAgentRuns('u1').length, 0, 'nothing loaded yet');
    await new Promise((resolve) => setTimeout(resolve, 300));
    await db.refreshDbIfStale(0);
    assert.equal(runsRequests, 2, 'tried again straight away');
    assert.equal(db.listAgentRuns('u1').length, 1);
    await new Promise((resolve) => setTimeout(resolve, 300));
    await db.refreshDbIfStale(0);
    assert.equal(runsRequests, 2, 'and then not again for an hour');
  } finally {
    console.log = log;
    console.warn = warn;
  }
});
