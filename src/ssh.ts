import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Client, type ClientChannel, type ConnectConfig } from 'ssh2';
import { expandHome, loadConfig, type SshConfig } from './config.js';
import { checkKnownHosts, fingerprint, hostToken, knownHostsLine } from './knownhosts.js';
import { resolveSecret } from './secrets.js';

const clients = new Map<string, Promise<Client>>();
const listeners = new Map<string, Promise<number>>();
const DEFAULT_KEYS = ['id_ed25519', 'id_ecdsa', 'id_rsa'].map((k) => path.join(os.homedir(), '.ssh', k));

function hostVerifier(name: string, cfg: SshConfig, onReject: (msg: string) => void) {
  return (key: Buffer): boolean => {
    const fp = fingerprint(key);
    if (cfg.hostKeyFingerprint) {
      if (fp === cfg.hostKeyFingerprint) return true;
      onReject(`host key for ssh "${name}" is ${fp}, expected pinned ${cfg.hostKeyFingerprint}`);
      return false;
    }
    if (cfg.hostKey === 'off') return true;
    const file = expandHome(cfg.knownHostsPath);
    const content = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
    const status = checkKnownHosts(content, cfg.host, cfg.port, key);
    if (status === 'match') return true;
    if (status === 'unknown' && cfg.hostKey === 'accept-new') {
      fs.appendFileSync(file, knownHostsLine(cfg.host, cfg.port, key), { mode: 0o600 });
      console.error(`[querith] added ${hostToken(cfg.host, cfg.port)} (${fp}) to ${file}`);
      return true;
    }
    onReject(
      status === 'unknown'
        ? `${hostToken(cfg.host, cfg.port)} is not in ${file} (key ${fp}). Connect once with "ssh ${cfg.username}@${cfg.host}" to trust it, or set "hostKey": "accept-new"`
        : `HOST KEY ${status.toUpperCase()} for ${hostToken(cfg.host, cfg.port)} (got ${fp}). Possible man-in-the-middle; refusing to connect`,
    );
    return false;
  };
}

function authOptions(cfg: SshConfig): Partial<ConnectConfig> {
  const opts: Partial<ConnectConfig> = { agent: process.env.SSH_AUTH_SOCK, passphrase: resolveSecret(cfg.passphrase) };
  const keyPath = cfg.privateKeyPath ? expandHome(cfg.privateKeyPath) : DEFAULT_KEYS.find((k) => fs.existsSync(k));
  if (keyPath) opts.privateKey = fs.readFileSync(keyPath);
  if (!opts.privateKey && !opts.agent) throw new Error('No SSH key found: set privateKeyPath or run an ssh-agent');
  return opts;
}

const forwardOut = (c: Client, host: string, port: number) =>
  new Promise<ClientChannel>((resolve, reject) => c.forwardOut('127.0.0.1', 0, host, port, (e, s) => (e ? reject(e) : resolve(s))));

export function sshClient(name: string, chain: string[] = []): Promise<Client> {
  const existing = clients.get(name);
  if (existing) return existing;
  if (chain.includes(name)) throw new Error(`SSH jump loop: ${[...chain, name].join(' -> ')}`);
  const cfg = loadConfig().ssh[name];
  if (!cfg) throw new Error(`Unknown ssh entry "${name}"`);

  const p = (async () => {
    const sock = cfg.jump ? await forwardOut(await sshClient(cfg.jump, [...chain, name]), cfg.host, cfg.port) : undefined;
    let rejection: string | undefined;
    return new Promise<Client>((resolve, reject) => {
      const c = new Client();
      c.once('ready', () => resolve(c))
        .on('error', (e) => {
          clients.delete(name);
          reject(new Error(`ssh "${name}": ${rejection ?? e.message}`));
        })
        .on('close', () => clients.delete(name))
        .connect({
          host: cfg.host,
          port: cfg.port,
          username: cfg.username,
          sock,
          ...authOptions(cfg),
          hostVerifier: hostVerifier(name, cfg, (m) => (rejection = m)),
          keepaliveInterval: 15000,
          readyTimeout: 20000,
        });
    });
  })();
  p.catch(() => clients.delete(name));
  clients.set(name, p);
  return p;
}

const forward = async (ssh: string, host: string, port: number) => forwardOut(await sshClient(ssh), host, port);

function listen(key: string, onSocket: (s: net.Socket) => void): Promise<number> {
  const existing = listeners.get(key);
  if (existing) return existing;
  const p = new Promise<number>((resolve, reject) => {
    const server = net.createServer(onSocket);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => resolve((server.address() as net.AddressInfo).port));
    server.unref();
  });
  listeners.set(key, p);
  return p;
}

export function localForward(ssh: string, host: string, port: number): Promise<number> {
  return listen(`fwd:${ssh}:${host}:${port}`, (sock) => {
    sock.on('error', () => sock.destroy());
    forward(ssh, host, port)
      .then((stream) => sock.pipe(stream).pipe(sock))
      .catch((e) => {
        console.error(`[querith] ${e.message}`);
        sock.destroy();
      });
  });
}

const socksReply = (code: number) => Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0]);

// Minimal SOCKS5 (no auth, CONNECT only) so the MongoDB driver can resolve mongodb+srv hosts and reach each through SSH.
export function socksProxy(ssh: string): Promise<number> {
  return listen(`socks:${ssh}`, (sock) => {
    sock.on('error', () => sock.destroy());
    sock.once('data', (greet: Buffer) => {
      if (greet[0] !== 5) return sock.destroy();
      sock.write(Buffer.from([5, 0]));
      sock.once('data', (req: Buffer) => {
        if (req[1] !== 1) return sock.end(socksReply(7));
        let host: string;
        let off: number;
        if (req[3] === 1) [host, off] = [[...req.subarray(4, 8)].join('.'), 8];
        else if (req[3] === 3) [host, off] = [req.subarray(5, 5 + req[4]).toString(), 5 + req[4]];
        else return sock.end(socksReply(8));
        forward(ssh, host, req.readUInt16BE(off))
          .then((stream) => {
            sock.write(socksReply(0));
            sock.pipe(stream).pipe(sock);
          })
          .catch((e) => {
            console.error(`[querith] ${e.message}`);
            sock.end(socksReply(5));
          });
      });
    });
  });
}

export function closeTunnels() {
  for (const p of clients.values()) p.then((c) => c.end()).catch(() => {});
  clients.clear();
}
