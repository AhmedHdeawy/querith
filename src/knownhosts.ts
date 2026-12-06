import crypto from 'node:crypto';

export type HostKeyStatus = 'match' | 'mismatch' | 'unknown' | 'revoked';

export const hostToken = (host: string, port: number) => (port === 22 ? host : `[${host}]:${port}`);

export function keyType(blob: Buffer): string {
  const len = blob.readUInt32BE(0);
  return blob.subarray(4, 4 + len).toString('ascii');
}

export const fingerprint = (blob: Buffer) => `SHA256:${crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')}`;

const glob = (pattern: string, s: string) =>
  new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`, 'i').test(s);

export function hostMatches(patterns: string, token: string): boolean {
  if (patterns.startsWith('|1|')) {
    const [, , salt, hash] = patterns.split('|');
    return crypto.createHmac('sha1', Buffer.from(salt, 'base64')).update(token).digest('base64') === hash;
  }
  let matched = false;
  for (const p of patterns.split(',')) {
    if (p.startsWith('!')) {
      if (glob(p.slice(1), token)) return false;
    } else if (glob(p, token)) matched = true;
  }
  return matched;
}

export function checkKnownHosts(content: string, host: string, port: number, key: Buffer): HostKeyStatus {
  const token = hostToken(host, port);
  const type = keyType(key);
  let status: HostKeyStatus = 'unknown';
  for (const raw of content.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const fields = line.split(/\s+/);
    const marker = fields[0].startsWith('@') ? fields.shift() : undefined;
    const [patterns, ktype, b64] = fields;
    if (!b64 || marker === '@cert-authority' || !hostMatches(patterns, token)) continue;
    const same = Buffer.from(b64, 'base64').equals(key);
    if (marker === '@revoked') {
      if (same) return 'revoked';
      continue;
    }
    if (same) status = 'match';
    else if (ktype === type && status !== 'match') status = 'mismatch';
  }
  return status;
}

export const knownHostsLine = (host: string, port: number, key: Buffer) =>
  `${hostToken(host, port)} ${keyType(key)} ${key.toString('base64')}\n`;
