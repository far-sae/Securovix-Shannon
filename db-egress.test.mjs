// How much the dashboard reads from the database while it runs. In December 2026 it re-read up to
// 1,000 agent runs (about 0.8 MB) every few seconds and used up the database's monthly transfer
// allowance, which shut the whole platform down. A fake database counts the requests per table.
import assert from 'node:assert/strict';
import http from 'node:http';
import { after, test } from 'node:test';

const reads = new Map();
const fake = http.createServer((req, res) => {
  const table = new URL(req.url, 'http://x').pathname.replace('/rest/v1/', '');
  if (req.method === 'GET') reads.set(table, (reads.get(table) || 0) + 1);
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(
    table === 'shannon_agent_runs'
      ? JSON.stringify([{ id: 'run1', user_id: 'u1', target: 'https://a.test', created_at: 1 }])
      : '[]',
  );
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

test('agent-run history is read at start-up and then at most once an hour, not on every refresh', async () => {
  const { log, warn } = console;
  console.log = () => {};
  console.warn = () => {};
  try {
    await db.initDb();
    assert.equal(reads.get('shannon_agent_runs'), 1);
    assert.equal(db.listAgentRuns?.('u1')?.length ?? 1, 1);
    // Refreshes are at least 250 ms apart, so wait between them.
    for (let i = 0; i < 4; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 300));
      await db.refreshDbIfStale(0);
    }
    assert.equal(reads.get('shannon_users'), 5, 'the small tables are still refreshed');
    assert.equal(reads.get('shannon_agent_runs'), 1, 'the large one is not read again');
  } finally {
    console.log = log;
    console.warn = warn;
  }
});
