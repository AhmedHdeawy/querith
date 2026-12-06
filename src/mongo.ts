import { BSON, MongoClient, type Document } from 'mongodb';
import { Blocked } from './audit.js';
import { effectivePolicy, getConn, loadConfig, onReload, type MongoConn } from './config.js';
import { checkCollection, checkFind, checkPipeline, protectDocs, type MongoCheck } from './mongopolicy.js';
import { findOperator, MONGO_JS_OPERATORS, MONGO_WRITE_OPERATORS, parseMongoInput as parse } from './guard.js';
import { resolveSecret } from './secrets.js';
import { socksProxy, sshClient } from './ssh.js';

const { EJSON } = BSON;
const clients = new Map<string, Promise<MongoClient>>();

onReload(() => void closeMongo());

function mongoConn(name: string): MongoConn {
  const c = getConn(name);
  if (c.type !== 'mongodb') throw new Error(`"${name}" is a ${c.type} connection; use sql_query`);
  return c;
}

function client(name: string): Promise<MongoClient> {
  let p = clients.get(name);
  if (!p) {
    const c = mongoConn(name);
    p = (async () => {
      const proxy = c.ssh ? { proxyHost: '127.0.0.1', proxyPort: await socksProxy(c.ssh) } : {};
      const auth = c.username ? { auth: { username: c.username, password: resolveSecret(c.password) } } : {};
      return new MongoClient(c.uri, { ...proxy, ...auth, appName: 'querith', serverSelectionTimeoutMS: 20000 }).connect();
    })();
    p.catch(() => clients.delete(name));
    clients.set(name, p);
  }
  return p;
}

const db = async (name: string, database?: string) => {
  const ssh = mongoConn(name).ssh;
  if (ssh) await sshClient(ssh);
  return (await client(name)).db(database || undefined);
};

const limits = (limit?: number) => {
  const { maxRows, timeoutMs } = loadConfig().defaults;
  return { max: Math.min(limit ?? maxRows, 10000), maxTimeMS: timeoutMs };
};

const out = (docs: Document[], truncated: boolean, ms: number) =>
  [...docs.map((d) => EJSON.stringify(d, { relaxed: true })), `-- ${docs.length} doc(s)${truncated ? ' (truncated)' : ''} in ${ms}ms`].join('\n');

const enforce = (r: MongoCheck) => {
  if (!r.ok) throw new Blocked(r.reason);
};

async function collection(name: string, database: string | undefined, coll: string) {
  const d = await db(name, database);
  const policy = effectivePolicy(mongoConn(name));
  enforce(checkCollection(policy, d.databaseName, coll));
  return { col: d.collection(coll), policy, dbName: d.databaseName };
}

function guardRead(...inputs: unknown[]) {
  const hit = findOperator(inputs, [...MONGO_JS_OPERATORS, ...MONGO_WRITE_OPERATORS]);
  if (hit) throw new Blocked(`${hit} is not allowed`);
}

export async function mongoList(name: string, database?: string): Promise<string> {
  const d = await db(name, database);
  if (!database) {
    try {
      const { databases } = await d.admin().listDatabases({ nameOnly: true });
      return `databases: ${databases.map((x) => x.name).join(', ')}\ndefault: ${d.databaseName}`;
    } catch {
      // user may lack listDatabases; fall through to the URI's default database
    }
  }
  const policy = effectivePolicy(mongoConn(name));
  const cols = (await d.listCollections({}, { nameOnly: true }).toArray()).filter((c) => checkCollection(policy, d.databaseName, c.name).ok);
  return `db ${d.databaseName}: ${cols.length} collection(s)\n${cols.map((c) => c.name).sort().join('\n')}`;
}

export async function mongoDescribe(name: string, collectionName: string, database?: string): Promise<string> {
  const { col, policy } = await collection(name, database, collectionName);
  const [indexes, count, sample] = await Promise.all([
    col.indexes(),
    col.estimatedDocumentCount(),
    col.find({}, { maxTimeMS: limits().maxTimeMS }).sort({ _id: -1 }).limit(3).toArray(),
  ]);
  return [
    `~${count} docs`,
    'indexes:',
    ...indexes.map((i) => `  ${i.name}: ${JSON.stringify(i.key)}${i.unique ? ' unique' : ''}`),
    'latest 3 docs:',
    ...protectDocs(sample, policy).map((d) => EJSON.stringify(d, { relaxed: true })),
  ].join('\n');
}

export interface FindArgs {
  database?: string;
  collection: string;
  filter?: string;
  projection?: string;
  sort?: string;
  skip?: number;
  limit?: number;
}

export async function mongoFind(name: string, a: FindArgs): Promise<string> {
  mongoConn(name);
  const filter = parse(a.filter, {});
  const projection = parse(a.projection, undefined as Document | undefined);
  const sort = parse(a.sort, undefined as Document | undefined);
  guardRead(filter, projection);
  const { col, policy } = await collection(name, a.database, a.collection);
  enforce(checkFind(policy, filter, projection, sort));
  const { max, maxTimeMS } = limits(a.limit);
  const started = Date.now();
  const docs = await col
    .find(filter, { projection, sort: sort as any, skip: a.skip, maxTimeMS })
    .limit(max + 1)
    .toArray();
  return out(protectDocs(docs.slice(0, max), policy), docs.length > max, Date.now() - started);
}

export async function mongoCount(name: string, coll: string, filter?: string, database?: string): Promise<string> {
  mongoConn(name);
  const f = parse(filter, {});
  guardRead(f);
  const { col, policy } = await collection(name, database, coll);
  enforce(checkFind(policy, f));
  return String(await col.countDocuments(f, { maxTimeMS: limits().maxTimeMS }));
}

export async function mongoAggregate(name: string, a: { database?: string; collection: string; pipeline: string; limit?: number; allowWrite?: boolean }) {
  const c = mongoConn(name);
  const pipeline = parse<Document[]>(a.pipeline, []);
  if (!Array.isArray(pipeline)) throw new Blocked('pipeline must be a JSON array');
  const writes = !!findOperator(pipeline, MONGO_WRITE_OPERATORS);
  if (a.allowWrite && c.mode !== 'read-write') throw new Blocked(`"${name}" is read-only`);
  if (!a.allowWrite) guardRead(pipeline);
  const { col, policy, dbName } = await collection(name, a.database, a.collection);
  enforce(checkPipeline(policy, dbName, pipeline));
  const { max, maxTimeMS } = limits(a.limit);
  if (!writes) pipeline.push({ $limit: max + 1 });
  const started = Date.now();
  const docs = await col.aggregate(pipeline, { maxTimeMS }).toArray();
  return out(protectDocs(docs.slice(0, max), policy), docs.length > max, Date.now() - started);
}

export type WriteOp = 'insertOne' | 'insertMany' | 'updateOne' | 'updateMany' | 'deleteOne' | 'deleteMany';

export async function mongoWrite(name: string, a: { database?: string; collection: string; operation: WriteOp; filter?: string; update?: string; documents?: string }) {
  const c = mongoConn(name);
  if (c.mode !== 'read-write') throw new Blocked(`"${name}" is read-only; set "mode": "read-write" in the config to allow writes`);
  const { col } = await collection(name, a.database, a.collection);
  const filter = parse(a.filter, {});
  const needsFilter = ['updateMany', 'deleteMany'].includes(a.operation);
  if (needsFilter && !Object.keys(filter).length) throw new Blocked(`${a.operation} needs a non-empty filter`);
  let res: unknown;
  switch (a.operation) {
    case 'insertOne': res = await col.insertOne(parse(a.documents, {})); break;
    case 'insertMany': res = await col.insertMany(parse<Document[]>(a.documents, [])); break;
    case 'updateOne': res = await col.updateOne(filter, parse(a.update, {})); break;
    case 'updateMany': res = await col.updateMany(filter, parse(a.update, {})); break;
    case 'deleteOne': res = await col.deleteOne(filter); break;
    case 'deleteMany': res = await col.deleteMany(filter); break;
  }
  return EJSON.stringify(res as Document, { relaxed: true });
}

export async function pingMongo(name: string) {
  await (await db(name)).command({ ping: 1 });
  return 'OK';
}

export async function closeMongo() {
  const all = [...clients.values()];
  clients.clear();
  await Promise.allSettled(all.map((p) => p.then((c) => c.close())));
}
