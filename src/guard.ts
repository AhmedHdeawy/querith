import { BSON, type Document } from 'mongodb';

export type Dialect = 'mysql' | 'postgres';

export interface Scan {
  sql: string;
  words: string[];
  idents: string[];
  multipleStatements: boolean;
  executableComment: boolean;
}

// Strips comments (keeping string literals and quoted identifiers intact) and collects bare keywords.
export function scanSql(input: string, dialect: Dialect): Scan {
  const mysql = dialect === 'mysql';
  let out = '';
  const words: string[] = [];
  const idents: string[] = [];
  let i = 0;
  let afterSemicolon = false;
  let multipleStatements = false;
  let executableComment = false;
  const n = input.length;

  const quoted = (q: string, backslash: boolean, ident = false) => {
    const start = i++;
    while (i < n) {
      const c = input[i];
      if (backslash && c === '\\') i += 2;
      else if (c === q && input[i + 1] === q) i += 2;
      else if (c === q) break;
      else i++;
    }
    if (i >= n) throw new Error('Unterminated quoted string or identifier');
    if (ident) idents.push(/u&$/i.test(out) ? '\0unicode' : input.slice(start + 1, i).split(q + q).join(q).toLowerCase());
    out += input.slice(start, ++i);
  };

  while (i < n) {
    const c = input[i];
    const next = input[i + 1];
    if (afterSemicolon && c !== ';' && !/\s/.test(c) && !(c === '-' && next === '-') && !(c === '/' && next === '*') && !(mysql && c === '#'))
      multipleStatements = true;

    if ((c === '-' && next === '-' && (!mysql || /\s|$/.test(input[i + 2] ?? ''))) || (mysql && c === '#')) {
      while (i < n && input[i] !== '\n') i++;
      out += ' ';
    } else if (c === '/' && next === '*') {
      if (mysql && input[i + 2] === '!') executableComment = true;
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (!mysql && input[i] === '/' && input[i + 1] === '*') (depth++, (i += 2));
        else if (input[i] === '*' && input[i + 1] === '/') (depth--, (i += 2));
        else i++;
      }
      if (depth > 0) throw new Error('Unterminated /* comment');
      out += ' ';
    } else if (c === "'") {
      quoted("'", mysql || /[eE]$/.test(out));
    } else if (c === '"') {
      quoted('"', mysql, !mysql);
    } else if (c === '`' && mysql) {
      quoted('`', false, true);
    } else if (c === '$' && !mysql && /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.test(input.slice(i))) {
      const tag = input.slice(i).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/)![0];
      const end = input.indexOf(tag, i + tag.length);
      if (end < 0) throw new Error('Unterminated dollar-quoted string');
      out += input.slice(i, end + tag.length);
      i = end + tag.length;
    } else if (/[A-Za-z_]/.test(c)) {
      const m = input.slice(i).match(/^[A-Za-z_][A-Za-z0-9_$]*/)![0];
      words.push(m.toLowerCase());
      out += m;
      i += m.length;
    } else {
      if (c === ';') afterSemicolon = true;
      out += c;
      i++;
    }
  }
  return { sql: out.trim().replace(/[;\s]+$/, ''), words, idents, multipleStatements, executableComment };
}

const READ_FIRST = new Set(['select', 'show', 'describe', 'desc', 'explain', 'with', 'values', 'table']);
const DML = new Set(['insert', 'update', 'delete', 'merge']);
const DENY_FUNCTIONS = new Set([
  'pg_terminate_backend', 'pg_cancel_backend', 'pg_reload_conf', 'pg_rotate_logfile', 'set_config',
  'lo_import', 'lo_export', 'lo_unlink', 'pg_read_file', 'pg_read_binary_file', 'pg_ls_dir', 'pg_stat_file',
  'dblink', 'dblink_exec', 'dblink_connect', 'pg_logical_emit_message', 'pg_advisory_lock', 'pg_advisory_xact_lock',
  'load_file', 'get_lock', 'release_lock', 'release_all_locks', 'sys_exec', 'sys_eval',
  'query_to_xml', 'query_to_xml_and_xmlschema', 'table_to_xml', 'table_to_xml_and_xmlschema', 'cursor_to_xml',
  'schema_to_xml', 'database_to_xml', 'lo_get', 'lo_from_bytea', 'pg_file_write',
]);

// Session-level advisory locks outlive the rolled-back transaction and stay held on the pooled connection.
const deniedFunction = (w: string) => DENY_FUNCTIONS.has(w) || /^pg_(try_)?advisory/.test(w);

export type SqlCheck = { ok: true; sql: string; isRead: boolean; firstWord: string } | { ok: false; reason: string };

export function checkSql(input: string, dialect: Dialect, allowWrite: boolean): SqlCheck {
  let scan: Scan;
  try {
    scan = scanSql(input, dialect);
  } catch (e: any) {
    return { ok: false, reason: e.message };
  }
  const { sql, words } = scan;
  if (!sql) return { ok: false, reason: 'Empty statement' };
  if (scan.multipleStatements) return { ok: false, reason: 'Only one statement per call is allowed' };
  const firstWord = words[0] ?? '';
  if (allowWrite) return { ok: true, sql, isRead: READ_FIRST.has(firstWord), firstWord };

  if (scan.executableComment) return { ok: false, reason: 'MySQL executable comments (/*! … */) are not allowed in read mode' };
  if (!READ_FIRST.has(firstWord)) return { ok: false, reason: `"${firstWord.toUpperCase()}" is not a read statement` };
  for (let k = 0; k < words.length; k++) {
    const w = words[k];
    if ((firstWord === 'with' || firstWord === 'explain') && DML.has(w)) return { ok: false, reason: `${w.toUpperCase()} is not allowed in read mode` };
    if (w === 'into') return { ok: false, reason: 'SELECT … INTO is not allowed in read mode' };
    if (w === 'for' && ['update', 'share', 'no', 'key'].includes(words[k + 1])) return { ok: false, reason: 'Locking reads (FOR UPDATE/SHARE) are not allowed' };
    if (w === 'lock' && words[k + 1] === 'in') return { ok: false, reason: 'LOCK IN SHARE MODE is not allowed' };
    if (deniedFunction(w)) return { ok: false, reason: `${w}() is not allowed` };
  }
  for (const id of scan.idents) {
    if (id === '\0unicode') return { ok: false, reason: 'Unicode-escaped identifiers (U&"…") are not allowed in read mode' };
    if (deniedFunction(id)) return { ok: false, reason: `${id}() is not allowed` };
  }
  return { ok: true, sql, isRead: true, firstWord };
}

const TRAILING_LIMIT = /\blimit\s+(\d+|\?|\$\d+)(\s*(,|offset)\s*(\d+|\?|\$\d+))?\s*$/i;
const TRAILING_FETCH = /\bfetch\s+(first|next)\b[^;]*\bonly\s*$/i;

export function applyLimit(sql: string, firstWord: string, maxRows: number): string {
  if (!['select', 'with', 'table'].includes(firstWord) || TRAILING_LIMIT.test(sql) || TRAILING_FETCH.test(sql)) return sql;
  return `${sql} LIMIT ${maxRows + 1}`;
}

export const MONGO_WRITE_OPERATORS = ['$out', '$merge'];
export const MONGO_JS_OPERATORS = ['$where', '$function', '$accumulator'];

export function findOperator(value: unknown, keys: string[]): string | undefined {
  if (Array.isArray(value)) {
    for (const v of value) {
      const hit = findOperator(v, keys);
      if (hit) return hit;
    }
  } else if (value && typeof value === 'object' && !(value instanceof Uint8Array)) {
    for (const [k, v] of Object.entries(value)) {
      if (keys.includes(k)) return k;
      const hit = findOperator(v, keys);
      if (hit) return hit;
    }
  }
  return undefined;
}

// Extended JSON plus common mongo-shell helpers: ObjectId("…"), ISODate("…"), new Date("…").
export function parseMongoInput<T = Document>(input: string | undefined, fallback: T): T {
  if (!input?.trim()) return fallback;
  const s = input
    .replace(/ObjectId\(\s*["']([0-9a-fA-F]{24})["']\s*\)/g, '{"$oid":"$1"}')
    .replace(/(?:new\s+Date|ISODate)\(\s*["']([^"']+)["']\s*\)/g, '{"$date":"$1"}');
  try {
    return BSON.EJSON.parse(s, { relaxed: false }) as T;
  } catch (e: any) {
    throw new Error(`Invalid JSON input: ${e.message}. Keys must be double-quoted.`);
  }
}
