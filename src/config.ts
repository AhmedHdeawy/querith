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

const PolicySchema = z.strictObject({
  tables: z
    .strictObject({
      allow: z.array(z.string()).optional().describe('Only these tables/collections may be used (glob, "table" or "db.table")'),
      deny: z.array(z.string()).optional(),
    })
    .optional(),
  columns: z
    .strictObject({
      deny: z.array(z.string()).optional().describe('Columns/fields that may never be read or filtered on'),
      mask: z.array(z.string()).optional().describe('Columns/fields whose values are masked in results'),
    })
    .optional(),
  redact: z.array(z.enum(['email', 'phone', 'card', 'secret'])).optional().describe('Detect and mask these values anywhere in results'),
  maskStyle: z.enum(['hash', 'partial', 'redact']).optional(),
  confirmWrites: z.boolean().optional().describe('Ask the user to approve each write in the MCP client'),
  rateLimit: z.number().int().positive().optional().describe('Max queries per minute'),
});

const common = {
  label: z.string().optional().describe('Free text shown to the agent, e.g. "production"'),
  description: z.string().optional(),
  mode: z.enum(['read-only', 'read-write']).default('read-only'),
  ssh: z.string().optional(),
  policy: PolicySchema.optional(),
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
  allowPublicKeyRetrieval: z.boolean().optional().describe('MySQL 8 caching_sha2_password without TLS'),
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
    policy: PolicySchema.optional().describe('Defaults for every connection; connection policies add to / override it'),
    maskKey: z.string().optional().describe('Secret for stable "hash" masks across sessions (supports env:/file:/keychain:)'),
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
export type PolicyConfig = z.infer<typeof PolicySchema>;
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

export interface EffectivePolicy {
  tablesAllow?: string[];
  tablesDeny: string[];
  columnsDeny: string[];
  columnsMask: string[];
  redact: Array<'email' | 'phone' | 'card' | 'secret'>;
  maskStyle: 'hash' | 'partial' | 'redact';
  confirmWrites: boolean;
  rateLimit: number;
}

// Deny/mask lists are unioned (a connection can only tighten the global policy); scalars and allow-lists override.
export function effectivePolicy(conn: Conn): EffectivePolicy {
  const g = loadConfig().policy ?? {};
  const c = conn.policy ?? {};
  const union = (a?: string[], b?: string[]) => [...new Set([...(a ?? []), ...(b ?? [])])];
  return {
    tablesAllow: c.tables?.allow ?? g.tables?.allow,
    tablesDeny: union(g.tables?.deny, c.tables?.deny),
    columnsDeny: union(g.columns?.deny, c.columns?.deny),
    columnsMask: union(g.columns?.mask, c.columns?.mask),
    redact: [...new Set([...(g.redact ?? []), ...(c.redact ?? [])])],
    maskStyle: c.maskStyle ?? g.maskStyle ?? 'hash',
    confirmWrites: c.confirmWrites ?? g.confirmWrites ?? true,
    rateLimit: c.rateLimit ?? g.rateLimit ?? 120,
  };
}
