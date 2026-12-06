import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as z from 'zod';

export const CONFIG_DIR = path.join(os.homedir(), '.config', 'querith');
export const CONFIG_PATH = process.env.QUERITH_CONFIG ?? path.join(CONFIG_DIR, 'connections.json');

export const expandHome = (p: string) => (p === '~' || p.startsWith('~/') ? path.join(os.homedir(), p.slice(1)) : p);

const TYPE_ALIASES: Record<string, string> = { mongo: 'mongodb', postgresql: 'postgres', pg: 'postgres', mariadb: 'mysql' };

const SshSchema = z.strictObject({
  host: z.string(),
  port: z.number().int().default(22),
  username: z.string(),
  privateKeyPath: z.string().optional(),
  passphrase: z.string().optional(),
  jump: z.string().optional().describe('Name of another ssh entry to hop through first'),
  hostKey: z.enum(['verify', 'accept-new', 'off']).default('verify'),
  hostKeyFingerprint: z.string().optional().describe('Pin the host key, e.g. "SHA256:abc…"'),
  knownHostsPath: z.string().default('~/.ssh/known_hosts'),
});

const common = {
  label: z.string().optional().describe('Free text shown to the agent, e.g. "production"'),
  description: z.string().optional(),
  mode: z.enum(['read-only', 'read-write']).default('read-only'),
  ssh: z.string().optional(),
};

const SqlSchema = z.strictObject({
  ...common,
  type: z.enum(['mysql', 'postgres']),
  host: z.string(),
  port: z.number().int().optional(),
  user: z.string(),
  password: z.string().optional(),
  database: z.string().optional(),
  ssl: z.boolean().optional(),
});

const MongoSchema = z.strictObject({
  ...common,
  type: z.literal('mongodb'),
  uri: z.string(),
  username: z.string().optional(),
  password: z.string().optional(),
});

const ConnSchema = z.preprocess(
  (v: any) => (v && typeof v.type === 'string' && TYPE_ALIASES[v.type] ? { ...v, type: TYPE_ALIASES[v.type] } : v),
  z.discriminatedUnion('type', [SqlSchema, MongoSchema]),
);

const ConfigSchema = z
  .strictObject({
    $schema: z.string().optional(),
    defaults: z
      .strictObject({
        maxRows: z.number().int().positive().max(10000).default(500),
        timeoutMs: z.number().int().positive().default(30000),
        maxOutputChars: z.number().int().positive().default(100000),
      })
      .prefault({}),
    audit: z
      .strictObject({ enabled: z.boolean().default(true), path: z.string().default(path.join(CONFIG_DIR, 'audit.log')) })
      .prefault({}),
    ssh: z.record(z.string(), SshSchema).default({}),
    connections: z.record(z.string(), ConnSchema),
  })
  .superRefine((cfg, ctx) => {
    for (const [name, c] of Object.entries(cfg.connections))
      if (c.ssh && !cfg.ssh[c.ssh]) ctx.addIssue({ code: 'custom', path: ['connections', name, 'ssh'], message: `unknown ssh entry "${c.ssh}"` });
    for (const [name, s] of Object.entries(cfg.ssh))
      if (s.jump && !cfg.ssh[s.jump]) ctx.addIssue({ code: 'custom', path: ['ssh', name, 'jump'], message: `unknown ssh entry "${s.jump}"` });
  });

export type Config = z.infer<typeof ConfigSchema>;
export type SshConfig = z.infer<typeof SshSchema>;
export type SqlConn = z.infer<typeof SqlSchema>;
export type MongoConn = z.infer<typeof MongoSchema>;
export type Conn = SqlConn | MongoConn;

let cached: { mtimeMs: number; config: Config } | undefined;
const reloadListeners: Array<() => void> = [];
export const onReload = (fn: () => void) => reloadListeners.push(fn);

export function loadConfig(): Config {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(CONFIG_PATH);
  } catch {
    throw new Error(`No config at ${CONFIG_PATH}. Run "querith init" to create one.`);
  }
  if (cached && cached.mtimeMs === stat.mtimeMs) return cached.config;
  if (process.platform !== 'win32' && stat.mode & 0o077)
    console.error(`[querith] warning: ${CONFIG_PATH} is readable by other users; run: chmod 600 "${CONFIG_PATH}"`);
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
  } catch (e: any) {
    throw new Error(`Invalid JSON in ${CONFIG_PATH}: ${e.message}`);
  }
  const parsed = ConfigSchema.safeParse(raw);
  if (!parsed.success) throw new Error(`Invalid config ${CONFIG_PATH}:\n${z.prettifyError(parsed.error)}`);
  if (cached) reloadListeners.forEach((fn) => fn());
  cached = { mtimeMs: stat.mtimeMs, config: parsed.data };
  return parsed.data;
}

export function getConn(name: string): Conn {
  const { connections } = loadConfig();
  const conn = connections[name];
  if (!conn) throw new Error(`Unknown connection "${name}". Known: ${Object.keys(connections).join(', ')}`);
  return conn;
}
