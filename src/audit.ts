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
  error?: string;
}

export function audit(entry: AuditEntry) {
  try {
    const { audit: cfg } = loadConfig();
    if (!cfg.enabled) return;
    const file = expandHome(cfg.path);
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const line = { ts: new Date().toISOString(), ...entry, query: entry.query?.slice(0, 4000) };
    fs.appendFileSync(file, JSON.stringify(line) + '\n', { mode: 0o600 });
  } catch (e: any) {
    console.error(`[querith] audit log failed: ${e.message}`);
  }
}

export class Blocked extends Error {}
