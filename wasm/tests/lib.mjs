// Shared by interop.mjs and browser.mjs: start the reference application and the reference
// provider on free ports, stop them again.
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

export const here = path.dirname(fileURLToPath(import.meta.url));

export function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function start(command, args, log) {
  const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  const lines = [];
  const ready = new Promise((resolve, reject) => {
    let buffer = '';
    child.stdout.on('data', (chunk) => {
      buffer += chunk;
      let i;
      while ((i = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, i);
        buffer = buffer.slice(i + 1);
        lines.push(line);
        if (line === 'ready') resolve();
      }
    });
    child.on('exit', (code) => reject(new Error(command + ' exited with ' + code + ': ' + log.join(''))));
  });
  child.stderr.on('data', (chunk) => {
    log.push(String(chunk));
    if (log.length > 400) log.shift();
  });
  return { child, ready, lines };
}

// env: CT_WRAP_PROVIDER (the reference_provider binary), CT_WRAP_BUNDLE (bundle directory)
export async function startStack(options = {}) {
  const provider = process.env.CT_WRAP_PROVIDER;
  const bundle = options.bundle || process.env.CT_WRAP_BUNDLE;
  if (!provider || !bundle) throw new Error('CT_WRAP_PROVIDER and CT_WRAP_BUNDLE must be set (use run.sh)');
  const [appPort, port, adminPort] = [await freePort(), await freePort(), await freePort()];
  const log = [];
  const app = start('python3', [path.join(here, 'webapp', 'app.py'), String(appPort)], log);
  const args = ['--listen', '127.0.0.1:' + port, '--admin', '127.0.0.1:' + adminPort, '--app', '127.0.0.1:' + appPort,
    '--bundle', bundle, '--grant-secs', String(options.grantSecs || 900)];
  if (options.scriptCookies) args.push('--script-cookies');
  const prov = start(provider, args, log);
  const stop = () => {
    app.child.kill('SIGKILL');
    prov.child.kill('SIGKILL');
  };
  try {
    await Promise.all([app.ready, prov.ready]);
  } catch (e) {
    stop();
    throw e;
  }
  // The exits from here on are the test's own doing.
  app.ready.catch(() => {});
  prov.ready.catch(() => {});
  const origin = 'http://127.0.0.1:' + port;
  const admin = async (method, what) => {
    const response = await fetch('http://127.0.0.1:' + adminPort + what, { method });
    if (!response.ok) throw new Error('admin ' + what + ': ' + response.status);
    return (await response.text()).trim();
  };
  return {
    origin,
    host: '127.0.0.1:' + port,
    log,
    stop,
    build: prov.lines.find((l) => l.startsWith('build ')).slice(6),
    channel: prov.lines.find((l) => l.startsWith('channel ')).slice(8),
    invite: () => admin('POST', '/invite'),
    kill: () => admin('POST', '/kill'),
    unkill: () => admin('POST', '/unkill'),
    drop: () => admin('POST', '/drop'),
    revoke: () => admin('POST', '/revoke'),
    sessions: async () => (await admin('GET', '/sessions')).split('\n').filter(Boolean),
  };
}

// The bytes app.py's /download produces.
export function pattern(n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = ((i % 4096) * 7 + 3) % 251;
  return out;
}
