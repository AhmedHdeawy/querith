import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { applyLimit, checkSql, findOperator, MONGO_JS_OPERATORS, MONGO_WRITE_OPERATORS, parseMongoInput, type Dialect } from './guard.js';

const allowed = (sql: string, d: Dialect = 'mysql') => assert.equal(checkSql(sql, d, false).ok, true, sql);
const blocked = (sql: string, d: Dialect = 'mysql') => assert.equal(checkSql(sql, d, false).ok, false, sql);

describe('checkSql read mode', () => {
  it('allows reads', () => {
    for (const d of ['mysql', 'postgres'] as const) {
      allowed('SELECT * FROM orders WHERE id = 1', d);
      allowed('  select 1;  ', d);
      allowed('WITH x AS (SELECT 1) SELECT * FROM x', d);
      allowed('EXPLAIN SELECT 1', d);
      allowed("SELECT 'for update; drop table x' AS s", d);
      allowed('SELECT 1 -- trailing comment', d);
      allowed('/* leading */ SELECT 1', d);
    }
    allowed('SHOW TABLES');
    allowed('DESCRIBE orders');
    allowed('SELECT `into` FROM t');
    allowed('SELECT "delete" FROM t', 'postgres');
    allowed('SELECT $$; DROP TABLE x$$', 'postgres');
  });

  it('blocks writes and DDL', () => {
    for (const d of ['mysql', 'postgres'] as const) {
      blocked('DELETE FROM orders', d);
      blocked('update orders set a = 1', d);
      blocked('INSERT INTO t VALUES (1)', d);
      blocked('DROP TABLE t', d);
      blocked('TRUNCATE t', d);
      blocked('GRANT ALL ON *.* TO x', d);
      blocked('SET autocommit = 0', d);
      blocked('/* SELECT */ DELETE FROM t', d);
    }
  });

  it('blocks multiple statements', () => {
    blocked('SELECT 1; DELETE FROM t');
    blocked('SELECT 1; SELECT 2', 'postgres');
    blocked("SELECT 1;\n-- c\nDROP TABLE t");
  });

  it('blocks locking reads, SELECT INTO and dangerous functions', () => {
    blocked('SELECT * FROM t FOR UPDATE');
    blocked('SELECT * FROM t FOR NO KEY UPDATE', 'postgres');
    blocked('SELECT * FROM t LOCK IN SHARE MODE');
    blocked("SELECT * INTO OUTFILE '/tmp/x' FROM t");
    blocked('SELECT * INTO new_table FROM t', 'postgres');
    blocked('SELECT pg_terminate_backend(123)', 'postgres');
    blocked("SELECT set_config('default_transaction_read_only', 'off', false)", 'postgres');
    blocked("SELECT LOAD_FILE('/etc/passwd')");
  });

  it('blocks every advisory lock variant and denied functions called through quoted identifiers', () => {
    blocked('SELECT pg_try_advisory_lock(1)', 'postgres');
    blocked('SELECT pg_advisory_lock_shared(1)', 'postgres');
    blocked('SELECT "pg_advisory_lock"(1)', 'postgres');
    blocked('SELECT "dblink_exec"(\'x\', \'DELETE FROM t\')', 'postgres');
    blocked('SELECT U&"\\0070g_advisory_lock"(1)', 'postgres');
    blocked('SELECT `get_lock`(\'x\', 0)', 'mysql');
    allowed('SELECT "order_id" FROM "orders"', 'postgres');
    allowed("SELECT id FROM notes WHERE body = 'pg_advisory_lock'");
  });

  it('blocks data-modifying CTEs and EXPLAIN ANALYZE writes', () => {
    blocked('WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d', 'postgres');
    blocked('EXPLAIN ANALYZE DELETE FROM t', 'postgres');
  });

  it('blocks MySQL executable comments and unterminated input', () => {
    blocked('SELECT 1 /*!50000 , SLEEP(1) */');
    blocked("SELECT 'abc");
    blocked('SELECT 1 /* open');
  });

  it('allows writes only when asked', () => {
    assert.equal(checkSql('DELETE FROM t WHERE id = 1', 'mysql', true).ok, true);
    assert.equal(checkSql('DELETE FROM t; DROP TABLE t', 'mysql', true).ok, false);
  });
});

describe('applyLimit', () => {
  it('appends a limit when missing', () => {
    assert.equal(applyLimit('SELECT * FROM t', 'select', 500), 'SELECT * FROM t LIMIT 501');
    assert.equal(applyLimit('SELECT * FROM t LIMIT 10', 'select', 500), 'SELECT * FROM t LIMIT 10');
    assert.equal(applyLimit('SELECT * FROM t LIMIT 10 OFFSET 5', 'select', 500), 'SELECT * FROM t LIMIT 10 OFFSET 5');
    assert.equal(applyLimit('SELECT * FROM t FETCH FIRST 5 ROWS ONLY', 'select', 500), 'SELECT * FROM t FETCH FIRST 5 ROWS ONLY');
    assert.equal(applyLimit('SHOW TABLES', 'show', 500), 'SHOW TABLES');
  });
});

describe('mongo guards', () => {
  const read = [...MONGO_JS_OPERATORS, ...MONGO_WRITE_OPERATORS];
  it('finds nested write and JS operators', () => {
    assert.equal(findOperator([{ $match: {} }, { $out: 'x' }], read), '$out');
    assert.equal(findOperator([{ $facet: { a: [{ $merge: 'y' }] } }], read), '$merge');
    assert.equal(findOperator([{ $lookup: { from: 'x', pipeline: [{ $out: 'z' }] } }], read), '$out');
    assert.equal(findOperator({ $where: 'sleep(1000)' }, read), '$where');
    assert.equal(findOperator([{ $match: { a: 1 } }, { $group: { _id: '$a' } }], read), undefined);
  });

  it('parses shell helpers', () => {
    const f = parseMongoInput<any>('{"_id": ObjectId("507f1f77bcf86cd799439011"), "at": {"$gte": ISODate("2026-01-01T00:00:00Z")}}', {});
    assert.equal(f._id.toHexString(), '507f1f77bcf86cd799439011');
    assert.ok(f.at.$gte instanceof Date);
    assert.throws(() => parseMongoInput('{a: 1}', {}));
  });
});
