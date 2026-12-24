// Shared by interop.mjs and browser.mjs: start the reference application and a provider on
// free ports, stop them again. The provider is the reference provider of the shell crate
// (CT_WRAP_PROVIDER) or, with CT_WRAP_AGENT set to a ct-agent binary, the product itself:
// `ct-agent expose --web`, driven through its command line only.
import { execFile, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

export const here = path.dirname(fileURLToPath(import.meta.url));

// The two names of the application. Both stacks serve the application's host and the key origin on
// one listener and tell them apart by Host. `sibling` (the default, what a deployment has): the key
// origin is a sibling host of the same site. `cross`: it is on another site, so that a browser with
// partitioned third-party storage keeps the framed store apart from the top-level one.
export const LAYOUTS = {
  sibling: { app: 'app.t.localhost', keys: 'app-keys.t.localhost', sibling: 'evil.t.localhost', foreign: 'foreign.localhost' },
  cross: { app: 'app.localhost', keys: 'app-keys.localhost', sibling: 'evil.localhost', foreign: 'foreign.localhost' },
};

// `count` different free ports, held until `release`: whoever listens on port 0 meanwhile (the
// recorders) cannot be given one of them.
export async function reservePorts(count) {
  const servers = await Promise.all(Array.from({ length: count }, () => new Promise((resolve, reject) => {
    const server = createServer();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server));
  })));
  const ports = servers.map((s) => s.address().port);
  const release = () => Promise.all(servers.map((s) => new Promise((resolve) => s.close(resolve))));
  return { ports, release };
}

export async function freePort() {
  const { ports: [port], release } = await reservePorts(1);
  await release();
  return port;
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

// Which provider the stack runs: 'ct-agent expose --web' or 'reference provider'.
export const providerKind = process.env.CT_WRAP_AGENT ? 'ct-agent expose --web' : 'reference provider';

// The product as the provider. Everything the tests do to it is a command an operator has:
// `expose init --web`, `expose run`, `expose invite`, `expose web off|on`, `expose revoke`.
// What the reference provider's admin port offers beyond that is done from outside: the
// tunnel sockets are cut in a relay in front of the entrance (a network that drops them), and
// the handshake hashes of established sessions are read from the agent's event log.
async function startAgentStack(options) {
  const agent = process.env.CT_WRAP_AGENT;
  const bundle = options.bundle || process.env.CT_WRAP_BUNDLE;
  if (!bundle) throw new Error('CT_WRAP_BUNDLE must be set (use run.sh)');
  const { ports: [appPort, port], release } = await reservePorts(2);
  const log = [];
  const state = mkdtempSync(path.join(tmpdir(), 'ct-wrap-agent-'));
  const env = { ...process.env, CT_AGENT_STATE_DIR: state, CT_AGENT_LOG_FORMAT: 'json' };
  const run = (args) =>
    new Promise((resolve, reject) => {
      execFile(agent, args, { env, timeout: 60000 }, (error, stdout, stderr) => {
        log.push(stderr);
        if (error) reject(Object.assign(new Error('ct-agent ' + args.join(' ') + ' exited with ' + error.code + ': ' + stderr), { code: error.code, port }));
        else resolve(stdout.trim());
      });
    });
  // The browser always talks to a relay in front of the entrance; with options.record it and
  // one on the application's leg keep what they carry.
  const front = await recorder(port);
  const back = options.record ? await recorder(appPort) : null;
  await release();
  const app = start('python3', [path.join(here, 'webapp', 'app.py'), String(appPort)], log);
  const names = LAYOUTS[options.layout || process.env.CT_WRAP_LAYOUT || 'sibling'];
  const origin = (options.tls ? 'https' : 'http') + '://' + names.app + ':' + front.port;
  let child = null;
  let build = null;
  // `expose run`, up when it has said where its browser entrance listens.
  const launch = async () => {
    child = spawn(agent, ['expose', 'run', 'web'], { env, stdio: ['ignore', 'ignore', 'pipe'] });
    const mine = child;
    const up = new Promise((resolve, reject) => {
      let buffer = '';
      mine.stderr.on('data', (chunk) => {
        log.push(String(chunk));
        if (log.length > 400) log.shift();
        buffer += chunk;
        const found = /browser entrance \S+ \([^)]*\), shell build ([0-9a-f]{64})/.exec(buffer);
        if (found) {
          build = found[1];
          resolve();
        }
      });
      mine.on('close', (code) => reject(Object.assign(new Error('ct-agent expose run exited with ' + code + ': ' + log.join('')), { code, port })));
    });
    up.catch(() => {});
    await up;
  };
  const stop = () => {
    app.child.kill('SIGKILL');
    if (child) child.kill('SIGKILL');
    front.close();
    if (back) back.close();
    rmSync(state, { recursive: true, force: true });
  };
  app.ready.catch(() => {});
  try {
    const init = ['expose', 'init', 'web', '--web', '127.0.0.1:' + (back ? back.port : appPort), '--web-listen', '127.0.0.1:' + port,
      '--web-bundle', bundle, '--web-grant-valid', String(options.grantSecs || 900) + 's'];
    if (options.scriptCookies) init.push('--web-script-cookies');
    if (options.signedBy) init.push('--web-signed-by', options.signedBy);
    // Behind the relay the entrance cannot know its public address by itself: the origin is said,
    // and with it the key origin's name (its first label plus -keys).
    init.push('--web-origin', origin);
    if (options.tls) init.push('--web-tls-cert', options.tls.cert, '--web-tls-key', options.tls.key);
    const described = await run(init);
    await Promise.all([app.ready, launch()]);
    const events = () => {
      const lines = [];
      for (const name of ['events.jsonl.1', 'events.jsonl']) {
        const file = path.join(state, name);
        if (existsSync(file)) lines.push(...readFileSync(file, 'utf8').split('\n').filter(Boolean));
      }
      return lines.map((l) => JSON.parse(l));
    };
    return {
      origin,
      host: names.app + ':' + front.port,
      names,
      keysOrigin: origin.replace('//' + names.app, '//' + names.keys),
      keysHost: names.keys + ':' + front.port,
      log,
      front,
      back,
      stop,
      build,
      channel: /^channel\s+([0-9a-f]{64})$/m.exec(described)[1],
      invite: () => run(['expose', 'invite', 'web', '--valid', '10m', '--grant-valid', '1h']),
      kill: () => run(['expose', 'web', 'web', 'off']),
      unkill: () => run(['expose', 'web', 'web', 'on']),
      show: () => run(['expose', 'web', 'web']),
      drop: async () => front.cut(),
      revoke: async () => {
        for (const member of JSON.parse(await run(['expose', 'members', 'web', '--json']))) {
          if (member.state === 'member' || member.state === 'invited') await run(['expose', 'revoke', 'web', member.id]);
        }
      },
      revokeMember: (id) => run(['expose', 'revoke', 'web', id]),
      // SIGTERM, wait for the exit, start again on the same state directory.
      restart: async () => {
        const old = child;
        const gone = new Promise((resolve) => old.on('close', resolve));
        old.kill('SIGTERM');
        await gone;
        await launch();
      },
      events,
      sessions: async () => events().filter((e) => e.kind === 'pq_e2e_established' && e.path === 'web').map((e) => e.handshake),
    };
  } catch (e) {
    stop();
    throw e;
  }
}

// env: CT_WRAP_PROVIDER (the reference_provider binary), CT_WRAP_BUNDLE (bundle directory),
// or CT_WRAP_AGENT (a ct-agent binary: the product is the provider)
export async function startStack(options = {}) {
  if (process.env.CT_WRAP_AGENT) return startAgentStack(options);
  const provider = process.env.CT_WRAP_PROVIDER;
  const bundle = options.bundle || process.env.CT_WRAP_BUNDLE;
  if (!provider || !bundle) throw new Error('CT_WRAP_PROVIDER and CT_WRAP_BUNDLE must be set (use run.sh)');
  const { ports: [appPort, port, adminPort], release } = await reservePorts(3);
  const log = [];
  // options.record: a recorder on each leg. The browser talks to the one in front of the
  // provider, the provider to the one in front of the application.
  const front = options.record ? await recorder(port) : null;
  const back = options.record ? await recorder(appPort) : null;
  await release();
  const app = start('python3', [path.join(here, 'webapp', 'app.py'), String(appPort)], log);
  const publicPort = front ? front.port : port;
  const args = ['--listen', '127.0.0.1:' + port, '--admin', '127.0.0.1:' + adminPort, '--app', '127.0.0.1:' + (back ? back.port : appPort),
    '--bundle', bundle, '--grant-secs', String(options.grantSecs || 900)];
  if (options.scriptCookies) args.push('--script-cookies');
  if (options.signedBy) args.push('--signed-by', options.signedBy);
  const names = LAYOUTS[options.layout || process.env.CT_WRAP_LAYOUT || 'sibling'];
  args.push('--public-url', 'http://' + names.app + ':' + publicPort);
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
  const origin = 'http://' + names.app + ':' + publicPort;
  const admin = async (method, what) => {
    const response = await fetch('http://127.0.0.1:' + adminPort + what, { method });
    if (!response.ok) throw new Error('admin ' + what + ': ' + response.status);
    return (await response.text()).trim();
  };
  return {
    origin,
    host: names.app + ':' + publicPort,
    names,
    keysOrigin: origin.replace('//' + names.app, '//' + names.keys),
    keysHost: names.keys + ':' + publicPort,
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
    // How many tunnel sockets are open now (reference provider only): the oracle for "nothing holds the keys any more".
    sockets: async () => Number(await admin('GET', '/sockets')),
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
    const far = connect(target, '127.0.0.1');
    const record = { up: [], down: [], near, far };
    connections.push(record);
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
    // Cut every connection that is open, as a network does; the relay keeps listening.
    // Returns how many of them were tunnel sockets (WebSocket upgrades).
    cut: () => {
      let tunnels = 0;
      for (const c of connections) {
        if (c.near.destroyed) continue;
        if (/\r\nupgrade: websocket\r\n/i.test(Buffer.concat(c.up).subarray(0, 4096).toString('latin1'))) tunnels += 1;
        c.near.destroy();
        c.far.destroy();
      }
      return tunnels;
    },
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
