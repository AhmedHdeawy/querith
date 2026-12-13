import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { checkSqlPolicy, type AccessPolicy } from './sqlpolicy.js';

const policy: AccessPolicy = {
  tablesDeny: ['secrets', 'audit_*'],
  columnsDeny: ['users.password_hash', 'api_token'],
  columnsMask: ['customers.email', 'phone'],
};
const ok = (sql: string, p = policy, d: 'mysql' | 'postgres' = 'mysql') => {
  const r = checkSqlPolicy(sql, d, p);
  assert.equal(r.ok, true, `${sql}: ${!r.ok ? r.reason : ''}`);
  return r as { ok: true; maskColumn: (c: string) => boolean; dropColumn: (c: string) => boolean };
};
const no = (sql: string, p = policy, d: 'mysql' | 'postgres' = 'mysql') => assert.equal(checkSqlPolicy(sql, d, p).ok, false, sql);

describe('table rules', () => {
  it('denies listed tables, including joins, subqueries and CTEs', () => {
    no('SELECT * FROM secrets');
    no('SELECT * FROM shop.secrets');
    no('SELECT o.id FROM orders o JOIN audit_log a ON a.id = o.id');
    no('SELECT id FROM orders WHERE id IN (SELECT order_id FROM secrets)');
    no('WITH s AS (SELECT * FROM secrets) SELECT * FROM s', policy, 'postgres');
    no('DESCRIBE secrets');
    ok('SELECT id FROM orders');
  });

  it('enforces allow-lists and ignores CTE names', () => {
    const allow: AccessPolicy = { tablesAllow: ['orders', 'customers'], tablesDeny: [], columnsDeny: [], columnsMask: [] };
    ok('SELECT o.id FROM orders o JOIN customers c ON c.id = o.customer_id', allow);
    ok('WITH recent AS (SELECT * FROM orders) SELECT count(*) FROM recent', allow, 'postgres');
    no('SELECT * FROM payments', allow);
  });
});

describe('denied columns', () => {
  it('blocks denied columns anywhere', () => {
    no('SELECT password_hash FROM users');
    no('SELECT u.password_hash AS x FROM users u');
    no('SELECT id FROM users WHERE password_hash = "x"');
    no('SELECT md5(password_hash) FROM users');
    no('SELECT api_token FROM integrations');
    no('SELECT * FROM (SELECT password_hash FROM users) t');
    ok('SELECT id, name FROM users');
    ok('SELECT password_hash FROM legacy_users');
  });

  it('allows outer SELECT * (denied columns are dropped from output) but blocks renaming paths', () => {
    const r = ok('SELECT * FROM users');
    assert.equal(r.dropColumn('password_hash'), true);
    assert.equal(r.dropColumn('id'), false);
    ok('SELECT u.* FROM users u');
    ok('SELECT * FROM orders');
    no('SELECT id, name FROM a UNION SELECT * FROM users');
    no('SELECT row_to_json(u) FROM users u', policy, 'postgres');
    no('SELECT json_agg(u.*) FROM users u', policy, 'postgres');
  });
});

describe('masked columns', () => {
  it('allows bare selection in the outer query and masks the output', () => {
    const r = ok('SELECT id, email FROM customers WHERE email LIKE "%@x.com"');
    assert.equal(r.maskColumn('email'), true);
    assert.equal(r.maskColumn('id'), false);
    assert.equal(ok('SELECT * FROM customers').maskColumn('email'), true);
    assert.equal(ok('SELECT email FROM leads').maskColumn('email'), false);
    assert.equal(ok('SELECT phone FROM leads').maskColumn('phone'), true);
  });

  it('blocks renaming or transforming masked columns', () => {
    no('SELECT email AS e FROM customers');
    no('SELECT lower(email) FROM customers');
    no("SELECT concat(email, '') FROM customers");
    no('SELECT id FROM orders UNION SELECT email FROM customers');
    no('SELECT e FROM (SELECT email AS e FROM customers) t');
    no('SELECT x.email FROM (SELECT email FROM customers) x');
    no('SELECT * FROM customers AS t(a, b, c)', policy, 'postgres');
  });
});

describe('fail closed', () => {
  it('blocks unparseable SQL only when a policy exists', () => {
    no('SELECT id FROM orders WHERE ??? weird');
    assert.equal(checkSqlPolicy('SELECT ??? weird', 'mysql', { tablesDeny: [], columnsDeny: [], columnsMask: [] }).ok, true);
  });
});

describe('masked columns in filters', () => {
  it('allows comparing and sorting as-is, blocks casts and functions', () => {
    ok("SELECT id FROM customers WHERE email = 'a@b.c' ORDER BY email");
    ok("SELECT id FROM customers WHERE email IN ('a') AND email LIKE '%@x.com'");
    no('SELECT id FROM customers WHERE CAST(email AS signed) = 1');
    no('SELECT id FROM customers WHERE email::int = 1', policy, 'postgres');
    no('SELECT id FROM customers WHERE lower(email) = 1');
    no('SELECT id FROM customers ORDER BY upper(email)');
    no('SELECT id FROM customers WHERE id IN (SELECT id FROM customers WHERE CAST(email AS signed) = 1)');
  });
});
