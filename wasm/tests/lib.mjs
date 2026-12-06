// Shared by interop.mjs and browser.mjs: start the reference application and the reference
// provider on free ports, stop them again.
import { spawn } from 'node:child_process';
import { connect, createServer } from 'node:net';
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
    // 'close', not 'exit': by then everything the process wrote to stderr is in `log`.
    child.on('close', (code) => reject(Object.assign(new Error(command + ' exited with ' + code + ': ' + log.join('')), { code })));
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
  // options.record: a recorder on each leg. The browser talks to the one in front of the
  // provider, the provider to the one in front of the application.
  const front = options.record ? await recorder(port) : null;
  const back = options.record ? await recorder(appPort) : null;
  const publicPort = front ? front.port : port;
  const args = ['--listen', '127.0.0.1:' + port, '--admin', '127.0.0.1:' + adminPort, '--app', '127.0.0.1:' + (back ? back.port : appPort),
    '--bundle', bundle, '--grant-secs', String(options.grantSecs || 900)];
  if (options.scriptCookies) args.push('--script-cookies');
  if (options.signedBy) args.push('--signed-by', options.signedBy);
  if (front) args.push('--public-url', 'http://127.0.0.1:' + publicPort);
  const prov = start(provider, args, log);
  const stop = () => {
    app.child.kill('SIGKILL');
    prov.child.kill('SIGKILL');
    if (front) front.close();
    if (back) back.close();
  };
  try {
    await Promise.all([app.ready, prov.ready]);
  } catch (e) {
    // The other process ends by `stop`; that is not a second failure.
    app.ready.catch(() => {});
    prov.ready.catch(() => {});
    stop();
    throw Object.assign(e, { port });
  }
  // The exits from here on are the test's own doing.
  app.ready.catch(() => {});
  prov.ready.catch(() => {});
  const origin = 'http://127.0.0.1:' + publicPort;
  const admin = async (method, what) => {
    const response = await fetch('http://127.0.0.1:' + adminPort + what, { method });
    if (!response.ok) throw new Error('admin ' + what + ': ' + response.status);
    return (await response.text()).trim();
  };
  return {
    origin,
    host: '127.0.0.1:' + publicPort,
    log,
    front,
    back,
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

// A TCP relay to 127.0.0.1:target on a free port that keeps every byte it carries, per
// connection and per direction ('up': from the side that connected).
export async function recorder(target) {
  const connections = [];
  const sockets = new Set();
  const server = createServer((near) => {
    const record = { up: [], down: [] };
    connections.push(record);
    const far = connect(target, '127.0.0.1');
    for (const s of [near, far]) {
      sockets.add(s);
      s.on('error', () => {});
      s.on('close', () => sockets.delete(s));
    }
    near.on('data', (chunk) => record.up.push(chunk));
    far.on('data', (chunk) => record.down.push(chunk));
    near.pipe(far);
    far.pipe(near);
  });
  await new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return {
    port: server.address().port,
    // [{ up: Buffer, down: Buffer }] of everything carried so far
    recorded: () => connections.map((c) => ({ up: Buffer.concat(c.up), down: Buffer.concat(c.down) })),
    close: () => {
      server.close();
      sockets.forEach((s) => s.destroy());
    },
  };
}

// The payloads of the WebSocket frames in `bytes` (one direction of a connection, starting
// after the HTTP upgrade), unmasked. A frame cut off at the end of the recording is left out.
export function websocketPayloads(bytes) {
  const payloads = [];
  let at = 0;
  for (;;) {
    if (bytes.length - at < 2) break;
    const masked = (bytes[at + 1] & 0x80) !== 0;
    let length = bytes[at + 1] & 0x7f;
    let head = 2;
    if (length === 126) {
      if (bytes.length - at < 4) break;
      length = bytes.readUInt16BE(at + 2);
      head = 4;
    } else if (length === 127) {
      if (bytes.length - at < 10) break;
      length = Number(bytes.readBigUInt64BE(at + 2));
      head = 10;
    }
    const start = at + head + (masked ? 4 : 0);
    if (bytes.length < start + length) break;
    const payload = Buffer.from(bytes.subarray(start, start + length));
    if (masked) {
      const key = bytes.subarray(at + head, at + head + 4);
      for (let i = 0; i < payload.length; i++) payload[i] ^= key[i & 3];
    }
    payloads.push(payload);
    at = start + length;
  }
  return payloads;
}

// The bytes app.py's /download produces.
export function pattern(n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = ((i % 4096) * 7 + 3) % 251;
  return out;
}
