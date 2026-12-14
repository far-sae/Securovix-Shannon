import { spawn } from 'node:child_process';

export const localAvEnabled = () => process.env.SHANNON_GUARD_LOCAL_AV === '1';

export function scanResult(code, output) {
  const line = output.trim();
  if (code === 0 && line === 'stream: OK') return { status: 'no_match' };
  const match = /^stream: ([^\r\n]{1,240}) FOUND$/.exec(line);
  if (code === 1 && match) {
    const signature = match[1];
    return {
      status: /^Heuristics\.(Encrypted|Limits\.Exceeded)/i.test(signature) ? 'incomplete' : 'detected',
      signature,
    };
  }
  return { status: 'incomplete' };
}

let running = 0;
export async function scanLocal(bytes) {
  if (!localAvEnabled()) return { status: 'disabled' };
  if (running >= 3) return { status: 'busy' };
  running++;
  try {
    return await new Promise((resolve) => {
      // Only the byte stream crosses stdin. No supplied file paths, shell,
      // host mounts, Docker socket in the scanner or network access.
      const child = spawn(
        'docker',
        [
          'exec',
          '-i',
          'shannon-guard-av-scanner-1',
          'clamdscan',
          '--config-file=/tmp/clamd.conf',
          '--stream',
          '--no-summary',
          '-',
        ],
        { windowsHide: true, timeout: 60000, stdio: ['pipe', 'pipe', 'ignore'] },
      );
      let output = '';
      let failed = false;
      child.on('error', () => {
        failed = true;
      });
      child.stdin.on('error', () => {
        failed = true;
      });
      child.stdout.on('data', (chunk) => {
        if (output.length + chunk.length > 4096) failed = true;
        else output += chunk.toString();
      });
      child.on('close', (code) => resolve(scanResult(failed ? null : code, output)));
      child.stdin.end(bytes);
    });
  } catch {
    return { status: 'incomplete' };
  } finally {
    running--;
  }
}
