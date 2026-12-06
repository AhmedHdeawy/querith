#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyAudit } from './audit.js';
import { CONFIG_PATH, expandHome, loadConfig } from './config.js';
import { pingMongo } from './mongo.js';
import { closeAll, serve } from './server.js';
import { pingSql } from './sql.js';

const HELP = `querith: query MySQL, PostgreSQL and MongoDB over SSH tunnels from an AI agent

Usage:
  querith            Start the MCP server (stdio)
  querith init       Create a starter config at ${CONFIG_PATH}
  querith test [names...]   Check that connections work
  querith audit verify      Check the audit log has not been edited
  querith help

Config path can be overridden with QUERITH_CONFIG.`;

function init() {
  if (fs.existsSync(CONFIG_PATH)) return console.log(`Config already exists: ${CONFIG_PATH}`);
  const example = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'connections.example.json');
  fs.mkdirSync(path.dirname(CONFIG_PATH), { recursive: true, mode: 0o700 });
  fs.copyFileSync(example, CONFIG_PATH);
  fs.chmodSync(CONFIG_PATH, 0o600);
  console.log(`Created ${CONFIG_PATH} (chmod 600). Edit it, then run: querith test`);
}

async function test(names: string[]) {
  const { connections } = loadConfig();
  const targets = names.length ? names : Object.keys(connections);
  let failed = 0;
  for (const name of targets) {
    const c = connections[name];
    const started = Date.now();
    try {
      if (!c) throw new Error('not in config');
      await (c.type === 'mongodb' ? pingMongo(name) : pingSql(name));
      console.log(`✓ ${name} (${c.type}, ${c.mode}) ${Date.now() - started}ms`);
    } catch (e: any) {
      failed++;
      console.log(`✗ ${name}: ${e.message}`);
    }
  }
  await closeAll();
  process.exit(failed ? 1 : 0);
}

const [cmd, ...rest] = process.argv.slice(2);
try {
  if (!cmd || cmd === 'serve') await serve();
  else if (cmd === 'init') init();
  else if (cmd === 'test') await test(rest);
  else if (cmd === 'audit' && rest[0] === 'verify') {
    const file = expandHome(loadConfig().audit.path);
    const r = verifyAudit(file);
    console.log(r.ok ? `✓ ${file}: ${r.lines} entries, chain intact` : `✗ ${file}: ${r.error}`);
    process.exit(r.ok ? 0 : 1);
  }
  else console.log(HELP);
} catch (e: any) {
  console.error(e.message);
  process.exit(1);
}
