import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { expandHome, loadConfig } from './config.js';

export interface AuditEntry {
  tool: string;
  connection?: string;
  status: 'ok' | 'blocked' | 'error';
  ms: number;
  query?: string;
  allowWrite?: boolean;
  approved?: boolean;
  error?: string;
}

const GENESIS = '0'.repeat(64);
let last: { file: string; hash: string } | undefined;

const digest = (prev: string, body: string) => crypto.createHash('sha256').update(prev).update(body).digest('hex');

function lastHash(file: string): string {
  if (last?.file === file) return last.hash;
  try {
    const lines = fs.readFileSync(file, 'utf8').trimEnd().split('\n');
    return JSON.parse(lines[lines.length - 1]).hash ?? GENESIS;
  } catch {
    return GENESIS;
  }
}

// Each line carries the hash of the previous one, so edits or deletions break the chain (see "querith audit verify").
export function audit(entry: AuditEntry) {
  try {
    const { audit: cfg } = loadConfig();
    if (!cfg.enabled) return;
    const file = expandHome(cfg.path);
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const prev = lastHash(file);
    const record = { ts: new Date().toISOString(), ...entry, query: entry.query?.slice(0, 4000), prev };
    const body = JSON.stringify(record);
    const hash = digest(prev, body);
    fs.appendFileSync(file, `${JSON.stringify({ ...record, hash })}\n`, { mode: 0o600 });
    last = { file, hash };
  } catch (e: any) {
    console.error(`[querith] audit log failed: ${e.message}`);
  }
}

export function verifyAudit(file: string): { ok: boolean; lines: number; error?: string } {
  const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let rec: any;
    try {
      rec = JSON.parse(lines[i]);
    } catch {
      return { ok: false, lines: lines.length, error: `line ${i + 1}: not valid JSON` };
    }
    if (rec.hash === undefined) {
      prev = GENESIS;
      continue;
    }
    const { hash, ...rest } = rec;
    if (rest.prev !== prev) return { ok: false, lines: lines.length, error: `line ${i + 1}: chain broken (a line before it was removed or edited)` };
    if (digest(prev, JSON.stringify(rest)) !== hash) return { ok: false, lines: lines.length, error: `line ${i + 1}: content was modified` };
    prev = hash;
  }
  return { ok: true, lines: lines.length };
}

export class Blocked extends Error {}
