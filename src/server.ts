import { createRequire } from 'node:module';
import { McpServer } from '@modelcontextprotocol/server';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import * as z from 'zod';
import { audit, Blocked } from './audit.js';
import { CONFIG_PATH, effectivePolicy, getConn, loadConfig } from './config.js';
import { takeToken } from './ratelimit.js';
import { scrubError, setMaskKey } from './redact.js';
import { resolveSecret } from './secrets.js';
import { capOutput } from './format.js';
import { closeMongo, mongoAggregate, mongoCount, mongoDescribe, mongoFind, mongoList, mongoWrite } from './mongo.js';
import { closeSql, describeSql, runSql } from './sql.js';
import { closeTunnels } from './ssh.js';

const { version: VERSION } = createRequire(import.meta.url)('../package.json') as { version: string };

let appliedMaskKey: string | undefined;
function applyMaskKey() {
  const key = loadConfig().maskKey;
  if (key && key !== appliedMaskKey) {
    setMaskKey(resolveSecret(key)!);
    appliedMaskKey = key;
  }
}

type Ctx = { mcpReq: { elicitInput: (params: any) => Promise<{ action: string; content?: Record<string, unknown> }> } };

async function confirmWrite(ctx: Ctx, connection: string, summary: string) {
  const c = getConn(connection);
  if (c.mode !== 'read-write' || !effectivePolicy(c).confirmWrites) return;
  let res;
  try {
    res = await ctx.mcpReq.elicitInput({
      mode: 'form',
      message: `Querith: allow this write on "${connection}"${c.label ? ` (${c.label})` : ''}?\n\n${summary.slice(0, 1500)}`,
      requestedSchema: { type: 'object', properties: { approve: { type: 'boolean', title: 'Approve this write' } }, required: ['approve'] },
    });
  } catch {
    throw new Blocked(
      `This write needs your approval, but the MCP client can't show approval prompts. To allow writes without approval, set "policy": { "confirmWrites": false } on "${connection}".`,
    );
  }
  if (res.action !== 'accept' || res.content?.approve !== true) throw new Blocked(`The user did not approve this write (${res.action})`);
}

function protectError(message: string, connection: string | undefined, query: string | undefined) {
  try {
    if (!connection) return message;
    const p = effectivePolicy(getConn(connection));
    return p.columnsMask.length || p.redact.length ? scrubError(message, query, p.maskStyle) : message;
  } catch {
    return message;
  }
}

export async function run(tool: string, args: { connection?: string; allow_write?: boolean }, query: string | undefined, fn: () => Promise<string>) {
  const started = Date.now();
  const base = { tool, connection: args.connection, query, allowWrite: args.allow_write };
  try {
    applyMaskKey();
    if (args.connection) {
      const limit = effectivePolicy(getConn(args.connection)).rateLimit;
      if (!takeToken(args.connection, limit)) throw new Blocked(`Rate limit reached for "${args.connection}" (${limit} queries/minute)`);
    }
    const text = await fn();
    audit({ ...base, status: 'ok', ms: Date.now() - started });
    return { content: [{ type: 'text' as const, text: capOutput(text, loadConfig().defaults.maxOutputChars) }] };
  } catch (e: any) {
    const blocked = e instanceof Blocked;
    const message = blocked ? String(e.message) : protectError(String(e?.message ?? e), args.connection, query);
    audit({ ...base, status: blocked ? 'blocked' : 'error', ms: Date.now() - started, error: message });
    return { content: [{ type: 'text' as const, text: `${blocked ? 'Blocked' : 'Error'}: ${message}` }], isError: true };
  }
}

const connection = z.string().describe('Connection name from list_connections');
const database = z.string().optional().describe('Database name; defaults to the connection default');
const ejson = (what: string) => z.string().optional().describe(`${what} as Extended JSON; ObjectId("…") and ISODate("…") are accepted`);
const allowWrite = z.boolean().optional().describe('Required for writes; only works on connections with mode "read-write"');

export function createServer() {
  const server = new McpServer({ name: 'querith', version: VERSION });

  server.registerTool(
    'list_connections',
    { description: 'List configured database connections: name, type, mode (read-only / read-write), label and target. Call this first.', inputSchema: z.object({}) },
    (a) =>
      run('list_connections', a, undefined, async () => {
        const lines = Object.entries(loadConfig().connections).map(([n, c]) => {
          const target = c.type === 'mongodb' ? c.uri.replace(/\/\/[^@/]*@/, '//').replace(/\?.*$/, '') : `${c.host}${c.port ? ':' + c.port : ''}${c.database ? '/' + c.database : ''}`;
          return [n, c.type, c.mode, c.label ?? '', target + (c.ssh ? ` via ssh:${c.ssh}` : ''), c.description ?? ''].join('\t').trimEnd();
        });
        return lines.length ? `name\ttype\tmode\tlabel\ttarget\tdescription\n${lines.join('\n')}` : `No connections in ${CONFIG_PATH}`;
      }),
  );

  server.registerTool(
    'sql_query',
    {
      description:
        'Run one SQL statement on a MySQL or PostgreSQL connection. Reads run inside a read-only transaction; a LIMIT is appended to SELECTs without one. Writes need allow_write and a read-write connection. Output is tab-separated.',
      inputSchema: z.object({
        connection,
        sql: z.string().describe('A single SQL statement'),
        database,
        params: z.array(z.any()).optional().describe('Bind parameters (? for MySQL, $1 for PostgreSQL)'),
        max_rows: z.number().int().positive().optional(),
        allow_write: allowWrite,
      }),
    },
    (a, ctx) =>
      run('sql_query', a, a.sql, async () => {
        if (a.allow_write) await confirmWrite(ctx as Ctx, a.connection, a.sql);
        return runSql(a.connection, a.sql, { database: a.database, params: a.params, maxRows: a.max_rows, allowWrite: a.allow_write });
      }),
  );

  server.registerTool(
    'sql_schema',
    {
      description: 'Explore SQL schema: no database → list databases; database only → list tables; table → CREATE TABLE (MySQL) or columns and indexes (PostgreSQL; "schema.table" allowed).',
      inputSchema: z.object({ connection, database, table: z.string().optional() }),
    },
    (a) => run('sql_schema', a, a.table, () => describeSql(a.connection, a.database, a.table)),
  );

  server.registerTool(
    'mongo_list',
    { description: 'List databases (no database given) or the collections of a database on a MongoDB connection.', inputSchema: z.object({ connection, database }) },
    (a) => run('mongo_list', a, undefined, () => mongoList(a.connection, a.database)),
  );

  server.registerTool(
    'mongo_describe',
    { description: 'Show approximate document count, indexes and the 3 latest documents of a collection.', inputSchema: z.object({ connection, database, collection: z.string() }) },
    (a) => run('mongo_describe', a, a.collection, () => mongoDescribe(a.connection, a.collection, a.database)),
  );

  server.registerTool(
    'mongo_find',
    {
      description: 'Run find() on a collection. Output is one relaxed-EJSON document per line.',
      inputSchema: z.object({
        connection,
        database,
        collection: z.string(),
        filter: ejson('Filter'),
        projection: ejson('Projection'),
        sort: ejson('Sort'),
        skip: z.number().int().nonnegative().optional(),
        limit: z.number().int().positive().optional(),
      }),
    },
    (a) => run('mongo_find', a, `${a.collection} ${a.filter ?? '{}'}`, () => mongoFind(a.connection, a)),
  );

  server.registerTool(
    'mongo_count',
    { description: 'countDocuments() with an optional filter.', inputSchema: z.object({ connection, database, collection: z.string(), filter: ejson('Filter') }) },
    (a) => run('mongo_count', a, `${a.collection} ${a.filter ?? '{}'}`, () => mongoCount(a.connection, a.collection, a.filter, a.database)),
  );

  server.registerTool(
    'mongo_aggregate',
    {
      description: 'Run an aggregation pipeline. A $limit is appended. $out/$merge need allow_write on a read-write connection; server-side JavaScript operators are blocked in read mode.',
      inputSchema: z.object({
        connection,
        database,
        collection: z.string(),
        pipeline: z.string().describe('Pipeline as an Extended JSON array'),
        limit: z.number().int().positive().optional(),
        allow_write: allowWrite,
      }),
    },
    (a, ctx) =>
      run('mongo_aggregate', a, `${a.collection} ${a.pipeline}`, async () => {
        if (a.allow_write) await confirmWrite(ctx as Ctx, a.connection, `aggregate on ${a.collection}:\n${a.pipeline}`);
        return mongoAggregate(a.connection, { ...a, allowWrite: a.allow_write });
      }),
  );

  server.registerTool(
    'mongo_write',
    {
      description: 'Insert, update or delete documents. Only works on connections with mode "read-write". updateMany/deleteMany need a non-empty filter.',
      inputSchema: z.object({
        connection,
        database,
        collection: z.string(),
        operation: z.enum(['insertOne', 'insertMany', 'updateOne', 'updateMany', 'deleteOne', 'deleteMany']),
        filter: ejson('Filter for update/delete'),
        update: ejson('Update document, e.g. {"$set":{…}}'),
        documents: ejson('Document (insertOne) or array (insertMany)'),
      }),
    },
    (a, ctx) => {
      const summary = `${a.operation} ${a.collection} ${a.filter ?? ''} ${a.update ?? a.documents ?? ''}`.trim();
      return run('mongo_write', { ...a, allow_write: true }, summary, async () => {
        if (getConn(a.connection).mode !== 'read-write') throw new Blocked(`"${a.connection}" is read-only; set "mode": "read-write" in the config to allow writes`);
        await confirmWrite(ctx as Ctx, a.connection, summary);
        return mongoWrite(a.connection, a);
      });
    },
  );

  return server;
}

export async function closeAll() {
  await Promise.allSettled([closeSql(), closeMongo()]);
  closeTunnels();
}

export async function serve() {
  try {
    loadConfig();
  } catch (e: any) {
    console.error(`[querith] ${e.message}`);
  }
  const shutdown = async () => {
    await closeAll();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  process.stdin.on('close', shutdown);
  await createServer().connect(new StdioServerTransport());
  console.error(`[querith] ready (config: ${CONFIG_PATH})`);
}
