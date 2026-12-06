import mysql from 'mysql2/promise';
import pg from 'pg';
import { Blocked } from './audit.js';
import { effectivePolicy, getConn, loadConfig, onReload, type EffectivePolicy, type SqlConn } from './config.js';
import { table } from './format.js';
import { applyLimit, checkSql } from './guard.js';
import { resolveSecret } from './secrets.js';
import { localForward, sshClient } from './ssh.js';
import { maskValue, redactDeep } from './redact.js';
import { checkSqlPolicy, tableAllowed } from './sqlpolicy.js';

const RAW_DATE_OIDS = new Set([1082, 1083, 1114, 1184, 1266]);
const DEFAULT_PORT = { mysql: 3306, postgres: 5432 };

const mysqlPools = new Map<string, Promise<mysql.Pool>>();
const pgPools = new Map<string, Promise<pg.Pool>>();

onReload(() => void closeSql());

function sqlConn(name: string): SqlConn {
  const c = getConn(name);
  if (c.type === 'mongodb') throw new Error(`"${name}" is a MongoDB connection; use the mongo_* tools`);
  return c;
}

async function endpoint(c: SqlConn) {
  const port = c.port ?? DEFAULT_PORT[c.type];
  return c.ssh ? { host: '127.0.0.1', port: await localForward(c.ssh, c.host, port) } : { host: c.host, port };
}

function cachedPool<T>(map: Map<string, Promise<T>>, key: string, create: () => Promise<T>): Promise<T> {
  let p = map.get(key);
  if (!p) {
    p = create();
    p.catch(() => map.delete(key));
    map.set(key, p);
  }
  return p;
}

const mysqlPool = (name: string, c: SqlConn) =>
  cachedPool(mysqlPools, name, async () =>
    mysql.createPool({
      ...(await endpoint(c)),
      user: c.user,
      password: resolveSecret(c.password),
      database: c.database,
      ssl: c.ssl ? {} : undefined,
      allowPublicKeyRetrieval: c.allowPublicKeyRetrieval,
      connectionLimit: 3,
      dateStrings: true,
      supportBigNumbers: true,
      bigNumberStrings: true,
      connectTimeout: 20000,
    }),
  );

const pgPool = (name: string, c: SqlConn, database?: string) => {
  const db = database || c.database || 'postgres';
  return cachedPool(pgPools, `${name}/${db}`, async () => {
    const pool = new pg.Pool({
      ...(await endpoint(c)),
      user: c.user,
      password: resolveSecret(c.password),
      database: db,
      ssl: c.ssl || undefined,
      max: 3,
      connectionTimeoutMillis: 20000,
      application_name: 'querith',
      types: { getTypeParser: ((oid: number, fmt: any) => (RAW_DATE_OIDS.has(oid) ? (v: string) => v : pg.types.getTypeParser(oid, fmt))) as any },
    });
    pool.on('error', (e) => console.error(`[querith] pg ${name}/${db}: ${e.message}`));
    return pool;
  });
};

export interface SqlOpts {
  database?: string;
  allowWrite?: boolean;
  maxRows?: number;
  params?: unknown[];
  internal?: boolean;
}

type Access = { maskColumn: (c: string) => boolean; dropColumn: (c: string) => boolean };

function render(columns: string[], rows: unknown[][], maxRows: number, started: number, policy: EffectivePolicy, access: Access) {
  const keep = columns.map((c) => !access.dropColumn(c));
  const masked = columns.map((c) => access.maskColumn(c));
  let out = rows.slice(0, maxRows).map((r) => r.map((v, i) => (masked[i] ? maskValue(v, policy.maskStyle) : v)).filter((_, i) => keep[i]));
  out = redactDeep(out, policy.redact, policy.maskStyle);
  const dropped = columns.filter((_, i) => !keep[i]);
  const text = table(columns.filter((_, i) => keep[i]), out, rows.length > maxRows, Date.now() - started);
  return dropped.length ? `${text}\n-- hidden by policy: ${dropped.join(', ')}` : text;
}

export async function runSql(name: string, input: string, opts: SqlOpts = {}): Promise<string> {
  const c = sqlConn(name);
  const { defaults } = loadConfig();
  const maxRows = Math.min(opts.maxRows ?? defaults.maxRows, 10000);
  const timeout = defaults.timeoutMs;

  if (opts.allowWrite && c.mode !== 'read-write') throw new Blocked(`"${name}" is read-only; set "mode": "read-write" in the config to allow writes`);
  const check = checkSql(input, c.type, !!opts.allowWrite);
  if (!check.ok) throw new Blocked(`${check.reason}${c.mode === 'read-write' ? ' (pass allow_write: true to run writes)' : ''}`);
  const policy = effectivePolicy(c);
  const access = opts.internal ? { ok: true as const, maskColumn: () => false, dropColumn: () => false } : checkSqlPolicy(check.sql, c.type, policy);
  if (!access.ok) throw new Blocked(access.reason);
  const sql = applyLimit(check.sql, check.firstWord, maxRows);
  const readOnly = !opts.allowWrite;
  if (c.ssh) await sshClient(c.ssh);
  const started = Date.now();

  if (c.type === 'mysql') {
    const conn = await (await mysqlPool(name, c)).getConnection().catch((e: Error) => {
      if (/caching_sha2_password|public key/i.test(e.message))
        throw new Error(`${name}: this MySQL user needs the server's RSA key. Set "ssl": true on the connection, or "allowPublicKeyRetrieval": true if the network path (e.g. your SSH tunnel) is trusted.`);
      throw e;
    });
    try {
      if (opts.database) await conn.query(`USE ${conn.escapeId(opts.database)}`);
      await conn.query(`SET SESSION max_execution_time = ${timeout}`);
      await conn.query(readOnly ? 'START TRANSACTION READ ONLY' : 'START TRANSACTION');
      try {
        const [result, fields] = await conn.query({ sql, values: opts.params, timeout, rowsAsArray: true });
        await conn.query(readOnly ? 'ROLLBACK' : 'COMMIT');
        if (!Array.isArray(result)) return `OK: ${JSON.stringify(result)}`;
        const rows = result as unknown[][];
        return render((fields ?? []).map((f: { name: string }) => f.name), rows, maxRows, started, policy, access);
      } catch (e) {
        await conn.query('ROLLBACK').catch(() => {});
        throw e;
      }
    } finally {
      conn.release();
    }
  }

  const client = await (await pgPool(name, c, opts.database)).connect();
  try {
    await client.query(readOnly ? 'BEGIN TRANSACTION READ ONLY' : 'BEGIN');
    await client.query(`SET LOCAL statement_timeout = ${timeout}`);
    // extended protocol rejects multi-statement strings: a second line of defence after the guard
    const res: pg.QueryResult = await client.query({ text: sql, values: opts.params ?? [], rowMode: 'array', queryMode: 'extended' } as any);
    await client.query(readOnly ? 'ROLLBACK' : 'COMMIT');
    if (!res.fields?.length) return `OK: ${res.command} ${res.rowCount ?? ''}`.trim();
    const rows = res.rows as unknown[][];
    return render(res.fields.map((f) => f.name), rows, maxRows, started, policy, access);
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

export async function describeSql(name: string, database?: string, tableName?: string): Promise<string> {
  const c = sqlConn(name);
  const db = database || c.database;
  const q = (sql: string, params: unknown[] = []) => runSql(name, sql, { database, params, maxRows: 5000, internal: true });
  const policy = effectivePolicy(c);
  const guardTable = (db: string | undefined, t: string) => {
    const why = tableAllowed(policy, { db, table: t });
    if (why) throw new Blocked(why);
  };

  if (c.type === 'mysql') {
    if (!db) return q('SHOW DATABASES');
    if (!tableName)
      return q(
        'SELECT table_name, table_rows AS approx_rows, ROUND((data_length + index_length) / 1048576, 1) AS size_mb FROM information_schema.tables WHERE table_schema = ? ORDER BY table_name LIMIT 5000',
        [db],
      );
    const [tdb, t] = tableName.includes('.') ? tableName.split('.') : [db, tableName];
    guardTable(tdb, t);
    return q(`SHOW CREATE TABLE \`${tdb.replace(/`/g, '')}\`.\`${t.replace(/`/g, '')}\``);
  }

  if (!db) return q('SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY 1 LIMIT 5000');
  if (!tableName)
    return q(
      "SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY 1, 2 LIMIT 5000",
    );
  const [schema, t] = tableName.includes('.') ? tableName.split('.') : ['public', tableName];
  guardTable(schema, t);
  const cols = await q(
    'SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position LIMIT 5000',
    [schema, t],
  );
  const idx = await q('SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = $1 AND tablename = $2 LIMIT 5000', [schema, t]);
  return `${cols}\n\n${idx}`;
}

export const pingSql = (name: string) => runSql(name, 'SELECT 1');

export async function closeSql() {
  const pools = [...mysqlPools.values(), ...pgPools.values()];
  mysqlPools.clear();
  pgPools.clear();
  await Promise.allSettled(pools.map((p) => p.then((x: any) => x.end())));
}
