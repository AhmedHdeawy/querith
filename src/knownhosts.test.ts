import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import { checkKnownHosts, fingerprint, keyType } from './knownhosts.js';

const blob = (type: string, body: string) => {
  const t = Buffer.from(type);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(t.length);
  return Buffer.concat([len, t, Buffer.from(body)]);
};
const key = blob('ssh-ed25519', 'key-one');
const other = blob('ssh-ed25519', 'key-two');
const b64 = key.toString('base64');

const hashed = (host: string) => {
  const salt = crypto.randomBytes(20);
  return `|1|${salt.toString('base64')}|${crypto.createHmac('sha1', salt).update(host).digest('base64')}`;
};

describe('known_hosts', () => {
  it('reads key type and fingerprint', () => {
    assert.equal(keyType(key), 'ssh-ed25519');
    assert.match(fingerprint(key), /^SHA256:[A-Za-z0-9+/]+$/);
  });

  it('matches plain, hashed, port and wildcard entries', () => {
    assert.equal(checkKnownHosts(`10.0.0.1 ssh-ed25519 ${b64}`, '10.0.0.1', 22, key), 'match');
    assert.equal(checkKnownHosts(`${hashed('10.0.0.1')} ssh-ed25519 ${b64}`, '10.0.0.1', 22, key), 'match');
    assert.equal(checkKnownHosts(`[10.0.0.1]:2222 ssh-ed25519 ${b64}`, '10.0.0.1', 2222, key), 'match');
    assert.equal(checkKnownHosts(`[10.0.0.1]:2222 ssh-ed25519 ${b64}`, '10.0.0.1', 22, key), 'unknown');
    assert.equal(checkKnownHosts(`*.example.com,!bad.example.com ssh-ed25519 ${b64}`, 'db.example.com', 22, key), 'match');
    assert.equal(checkKnownHosts(`*.example.com,!bad.example.com ssh-ed25519 ${b64}`, 'bad.example.com', 22, key), 'unknown');
  });

  it('detects changed and revoked keys', () => {
    assert.equal(checkKnownHosts(`10.0.0.1 ssh-ed25519 ${other.toString('base64')}`, '10.0.0.1', 22, key), 'mismatch');
    assert.equal(checkKnownHosts(`10.0.0.1 ssh-rsa ${other.toString('base64')}`, '10.0.0.1', 22, key), 'unknown');
    assert.equal(checkKnownHosts(`10.0.0.1 ssh-ed25519 ${b64}\n@revoked * ssh-ed25519 ${b64}`, '10.0.0.1', 22, key), 'revoked');
  });
});
