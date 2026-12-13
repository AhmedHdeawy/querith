import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';

const enabled = !!process.env.QUERITH_IT;
const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const policy = {
  tables: { deny: ['secrets'] },
  columns: { deny: ['password_hash', 'password', 'profile.ssn'], mask: ['email'] },
  redact: ['email', 'phone', 'card'],
};

let m: typeof import('./sql.js');
let g: typeof import('./mongo.js');
let srv: typeof import('./server.js');
let auditFile: string;

before(async () => {
  if (!enabled) return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'querith-it-'));
  const ssh = { host: '127.0.0.1', port: 12222, username: 'tester', privateKeyPath: path.join(root, 'test/.tmp/id_ed25519'), knownHostsPath: path.join(dir, 'known_hosts') };
  const config = {
    audit: { path: (auditFile = path.join(dir, 'audit.log')) },
    ssh: { bastion: { ...ssh, hostKey: 'accept-new' }, impostor: { ...ssh, hostKeyFingerprint: 'SHA256:not-the-real-key' } },
    connections: {
      my: { type: 'mysql', host: '127.0.0.1', port: 13306, user: 'reader', password: 'reader', database: 'shop', allowPublicKeyRetrieval: true, policy },
      'my-open': { type: 'mysql', host: '127.0.0.1', port: 13306, user: 'reader', password: 'reader', database: 'shop', allowPublicKeyRetrieval: true },
      'my-rw': { type: 'mysql', mode: 'read-write', host: '127.0.0.1', port: 13306, user: 'root', password: 'root', database: 'shop', allowPublicKeyRetrieval: true, policy: { confirmWrites: false } },
      'my-ssh': { type: 'mysql', ssh: 'bastion', host: 'mysql', port: 3306, user: 'reader', password: 'reader', database: 'shop', allowPublicKeyRetrieval: true },
      'my-impostor': { type: 'mysql', ssh: 'impostor', host: 'mysql', port: 3306, user: 'reader', password: 'reader', database: 'shop', allowPublicKeyRetrieval: true },
      'pg-redact': { type: 'postgres', host: '127.0.0.1', port: 15432, user: 'postgres', password: 'postgres', database: 'shop', policy: { redact: ['email'] } },
      pg: { type: 'postgres', host: '127.0.0.1', port: 15432, user: 'postgres', password: 'postgres', database: 'shop', policy },
      mg: { type: 'mongodb', uri: 'mongodb://127.0.0.1:27018/shop?directConnection=true', policy: { ...policy, maskStyle: 'redact' } },
      'mg-ssh': { type: 'mongodb', ssh: 'bastion', uri: 'mongodb://mongo:27017/shop?directConnection=true' },
    },
  };
  const file = path.join(dir, 'connections.json');
  fs.writeFileSync(file, JSON.stringify(config), { mode: 0o600 });
  process.env.QUERITH_CONFIG = file;
  [m, g, srv] = await Promise.all([import('./sql.js'), import('./mongo.js'), import('./server.js')]);
});

after(async () => {
  if (enabled) await srv.closeAll();
});

const rejects = (p: Promise<unknown>, re: RegExp) => assert.rejects(p, (e: Error) => re.test(e.message));

describe('integration: SQL', { skip: !enabled }, () => {
  it('reads with an automatic LIMIT', async () => {
    const out = await m.runSql('my-open', 'SELECT id, total FROM orders ORDER BY id', { maxRows: 2 });
    assert.match(out, /^id\ttotal\n10\t99\.50\n11\t15\.00\n-- 2 row\(s\) \(truncated/);
  });

  it('masks, drops and redacts according to policy', async () => {
    const out = await m.runSql('my', 'SELECT * FROM customers ORDER BY id');
    assert.doesNotMatch(out, /alice@example\.com|hash-a|4111 1111/);
    assert.match(out, /h:[0-9a-f]{12}/);
    assert.match(out, /hidden by policy: password_hash/);
  });

  it('blocks denied tables, columns and renamed masked columns', async () => {
    await rejects(m.runSql('my', 'SELECT * FROM secrets'), /denied/);
    await rejects(m.runSql('my', 'SELECT password_hash FROM customers'), /denied/);
    await rejects(m.runSql('my', 'SELECT email AS e FROM customers'), /Masked/);
    await rejects(m.runSql('pg', 'SELECT row_to_json(c) FROM customers c'), /Whole-row/);
  });

  it('keeps reads inside a database-enforced read-only transaction', async () => {
    await rejects(m.runSql('pg', "SELECT nextval('order_seq')"), /read-only transaction/);
  });

  it('only writes on read-write connections with allow_write', async () => {
    await rejects(m.runSql('my', 'UPDATE orders SET total = 0', { allowWrite: true }), /read-only/);
    await rejects(m.runSql('my-rw', 'UPDATE orders SET total = 1 WHERE id = 12'), /not a read statement/);
    assert.match(await m.runSql('my-rw', 'UPDATE orders SET total = 43 WHERE id = 12', { allowWrite: true }), /affectedRows":1/);
  });

  it('tunnels through the SSH bastion and verifies its host key', async () => {
    assert.match(await m.runSql('my-ssh', 'SELECT COUNT(*) AS n FROM orders'), /^n\n3\n/);
    await rejects(m.runSql('my-impostor', 'SELECT 1'), /expected pinned/);
  });
});

describe('integration: errors never leak protected values', { skip: !enabled }, () => {
  const call = (tool: string, connection: string, query: string, fn: () => Promise<string>) => srv.run(tool, { connection }, query, fn);
  const leaks = /alice@example\.com|Alice/;

  it('blocks casting a masked column', async () => {
    const sql = 'SELECT id FROM customers WHERE CAST(email AS int) = 1';
    const r = await call('sql_query', 'pg', sql, () => m.runSql('pg', sql));
    assert.equal(r.isError, true);
    assert.doesNotMatch(r.content[0].text, leaks);
    const q = '{"$expr":{"$eq":[{"$toInt":"$email"},1]}}';
    const r2 = await call('mongo_find', 'mg', q, () => g.mongoFind('mg', { collection: 'customers', filter: q }));
    assert.match(r2.content[0].text, /^Blocked/);
  });

  it('scrubs values quoted in database errors from the reply and the audit log', async () => {
    for (const sql of ['SELECT CAST(email AS int) FROM customers', 'SELECT name::int FROM customers']) {
      const r = await call('sql_query', 'pg-redact', sql, () => m.runSql('pg-redact', sql));
      assert.match(r.content[0].text, /^Error: invalid input syntax/);
      assert.doesNotMatch(r.content[0].text, leaks);
    }
    assert.doesNotMatch(fs.readFileSync(auditFile, 'utf8'), leaks);
  });
});

describe('integration: MongoDB', { skip: !enabled }, () => {
  it('strips denied fields and masks masked ones', async () => {
    const out = await g.mongoFind('mg', { collection: 'customers', sort: '{"_id":1}' });
    assert.doesNotMatch(out, /alice@example|"password"|"ssn"/);
    assert.match(out, /"email":"\[MASKED\]"/);
    assert.match(out, /"city":"Cairo"/);
  });

  it('blocks denied collections, fields and copying protected fields', async () => {
    await rejects(g.mongoFind('mg', { collection: 'secrets' }), /denied/);
    await rejects(g.mongoFind('mg', { collection: 'customers', filter: '{"password":"p1"}' }), /denied/);
    await rejects(g.mongoAggregate('mg', { collection: 'customers', pipeline: '[{"$project":{"e":"$email"}}]' }), /masked/);
    await rejects(g.mongoAggregate('mg', { collection: 'orders', pipeline: '[{"$lookup":{"from":"secrets","localField":"_id","foreignField":"_id","as":"s"}}]' }), /denied/);
  });

  it('resolves through SSH via the SOCKS proxy', async () => {
    assert.equal(await g.mongoCount('mg-ssh', 'orders'), '2');
  });
});
