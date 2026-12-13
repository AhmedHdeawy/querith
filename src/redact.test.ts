import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { maskValue, redactString, scrubError } from './redact.js';

describe('masking', () => {
  it('hashes consistently within a session and supports other styles', () => {
    assert.equal(maskValue('a@b.com', 'hash'), maskValue('a@b.com', 'hash'));
    assert.notEqual(maskValue('a@b.com', 'hash'), maskValue('c@b.com', 'hash'));
    assert.equal(maskValue('john@example.com', 'partial'), 'j***@e***.com');
    assert.equal(maskValue('secret', 'redact'), '[MASKED]');
    assert.equal(maskValue(null, 'hash'), null);
  });
});

describe('PII detection', () => {
  const all = ['email', 'phone', 'card', 'secret'] as const;
  const r = (s: string) => redactString(s, [...all], 'redact');
  it('redacts PII and secrets inside free text', () => {
    assert.equal(r('contact john@example.com now'), 'contact [MASKED] now');
    assert.equal(r('call +20 100 123 4567'), 'call [MASKED]');
    assert.equal(r('call 01001234567'), 'call [MASKED]');
    assert.equal(r('card 4111 1111 1111 1111'), 'card [MASKED]');
    assert.equal(r('key sk_live_abcdefghijklmnop'), 'key [SECRET]');
    assert.equal(r('token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'), 'token [SECRET]');
  });

  it('leaves ordinary values alone', () => {
    assert.equal(r('order 123456 on 2026-12-06 10:00:00'), 'order 123456 on 2026-12-06 10:00:00');
    assert.equal(r('amount 4111111111111112'), 'amount 4111111111111112');
    assert.equal(r('id 507f1f77bcf86cd799439011'), 'id 507f1f77bcf86cd799439011');
  });
});

describe('audit chain', async () => {
  it('detects edits', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'querith-'));
    const cfg = path.join(dir, 'c.json');
    const log = path.join(dir, 'audit.log');
    fs.writeFileSync(cfg, JSON.stringify({ audit: { path: log }, connections: {} }));
    process.env.QUERITH_CONFIG = cfg;
    const { audit, verifyAudit } = await import('./audit.js');
    audit({ tool: 'a', status: 'ok', ms: 1 });
    audit({ tool: 'b', status: 'blocked', ms: 1 });
    audit({ tool: 'c', status: 'ok', ms: 1 });
    assert.equal(verifyAudit(log).ok, true);
    const lines = fs.readFileSync(log, 'utf8').split('\n');
    lines[1] = lines[1].replace('"blocked"', '"ok"');
    fs.writeFileSync(log, lines.join('\n'));
    assert.equal(verifyAudit(log).ok, false);
  });
});

describe('error scrubbing', () => {
  it('masks quoted values the query did not contain, keeps the rest', () => {
    assert.equal(scrubError('invalid input syntax for type integer: "Alice"', 'SELECT name::int FROM c', 'redact'), 'invalid input syntax for type integer: "[MASKED]"');
    assert.equal(scrubError('relation "custs" does not exist', 'SELECT * FROM custs', 'redact'), 'relation "custs" does not exist');
    assert.doesNotMatch(scrubError("Failed to parse number 'alice@example.com'", '{}', 'redact'), /alice/);
    assert.doesNotMatch(scrubError('bad value alice@example.com here', '', 'redact'), /alice/);
  });
});
