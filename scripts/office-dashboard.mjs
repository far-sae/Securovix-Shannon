// For a local operator with Docker Desktop. Never mount a Docker socket in
// the hosted dashboard. Only this entrypoint opts into the local scanner.
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

process.env.SHANNON_GUARD_LOCAL_AV = '1';
process.env.SHANNON_FORCE_LOCAL_DB = '1';
// Use the existing local account key instead of taking a deployment secret from .env.
if (!process.env.SHANNON_SESSION_SECRET) {
  const dir = process.env.SHANNON_DATA_DIR || join(homedir(), '.shannon');
  const path = join(dir, '.session-secret');
  mkdirSync(dir, { recursive: true });
  if (!existsSync(path)) writeFileSync(path, randomBytes(32).toString('hex'), { mode: 0o600, flag: 'wx' });
  process.env.SHANNON_SESSION_SECRET = readFileSync(path, 'utf8').trim();
}
const { startDashboard } = await import('../packages/dashboard/server.mjs');
await startDashboard({ host: '127.0.0.1' });
