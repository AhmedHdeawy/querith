import { createRequire } from 'node:module';
import type { Dialect } from './guard.js';
import { columnPatternsFor, glob, matchColumn, matchTable, type TableRef } from './patterns.js';

const { Parser } = createRequire(import.meta.url)('node-sql-parser') as { Parser: new () => any };
const parser = new Parser();

export interface AccessPolicy {
  tablesAllow?: string[];
  tablesDeny: string[];
  columnsDeny: string[];
  columnsMask: string[];
}

export const hasAccessRules = (p: AccessPolicy) => !!p.tablesAllow || p.tablesDeny.length > 0 || p.columnsDeny.length > 0 || p.columnsMask.length > 0;

export type PolicyCheck = { ok: true; maskColumn: (name: string) => boolean; dropColumn: (name: string) => boolean } | { ok: false; reason: string };

const NO_MASK = () => false;
const name = (v: any): string | undefined => (v == null ? undefined : typeof v === 'string' ? v : (v.expr?.value ?? v.value)?.toString());
const fmt = (t: TableRef) => (t.db ? `${t.db}.${t.table}` : t.table);

export function tableAllowed(policy: AccessPolicy, ref: TableRef): string | undefined {
  if (policy.tablesDeny.some((p) => matchTable(p, ref))) return `Access to table "${fmt(ref)}" is denied by policy`;
  if (policy.tablesAllow && !policy.tablesAllow.some((p) => matchTable(p, ref))) return `Table "${fmt(ref)}" is not in the allowed tables`;
  return undefined;
}

class Denied extends Error {}

export function checkSqlPolicy(sql: string, dialect: Dialect, policy: AccessPolicy): PolicyCheck {
  if (!hasAccessRules(policy)) return { ok: true, maskColumn: NO_MASK, dropColumn: NO_MASK };
  const opt = { database: dialect === 'mysql' ? 'MySQL' : 'PostgresQL' };
  let ast: any;
  let tableList: string[];
  try {
    ast = parser.astify(sql, opt);
    tableList = parser.tableList(sql, opt);
  } catch (e: any) {
    return { ok: false, reason: `This connection has an access policy and the query could not be verified (${String(e.message).split('\n')[0].slice(0, 120)}). Try a simpler query.` };
  }
  if (Array.isArray(ast)) {
    if (ast.length !== 1) return { ok: false, reason: 'Only one statement per call is allowed' };
    ast = ast[0];
  }

  const cteNames = new Set<string>();
  const aliases = new Map<string, TableRef | 'derived'>();
  const tables: TableRef[] = [];
  const addTable = (db: string | null | undefined, table: string) => {
    if (!tables.some((t) => t.table === table && t.db === (db ?? undefined))) tables.push({ db: db ?? undefined, table });
  };

  try {
  // Pass 1: collect CTE names, table aliases and every referenced table.
  (function collect(node: any) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) return node.forEach(collect);
    if (Array.isArray(node.with)) for (const w of node.with) { const n = name(w.name); if (n) cteNames.add(n.toLowerCase()); }
    if (Array.isArray(node.from)) {
      for (const f of node.from) {
        const alias = typeof f.as === 'string' ? f.as.replace(/\(.*$/, '').trim() : name(f.as);
        if (f.table) {
          const ref = { db: f.db ?? undefined, table: name(f.table)! };
          if (alias) aliases.set(alias.toLowerCase(), ref);
          aliases.set(ref.table.toLowerCase(), ref);
          if (typeof f.as === 'string' && f.as.includes('(') && (columnPatternsFor(policy.columnsDeny, ref).length || columnPatternsFor(policy.columnsMask, ref).length))
            throw new Denied(`Column alias lists on "${fmt(ref)}" are not allowed because it has protected columns`);
        } else if (alias) aliases.set(alias.toLowerCase(), 'derived');
      }
    }
    if ((node.type === 'desc' || node.type === 'show') && node.table) {
      const t = typeof node.table === 'string' ? { db: null, table: node.table } : node.table;
      addTable(t.db, name(t.table)!);
    }
    for (const v of Object.values(node)) collect(v);
  })(ast);

  for (const entry of tableList) {
    const [, db, table] = entry.split('::');
    if (!table || table === 'null') continue;
    if (db === 'null' && cteNames.has(table.toLowerCase())) continue;
    addTable(db === 'null' ? undefined : db, table);
  }

    for (const t of tables) {
      const why = tableAllowed(policy, t);
      if (why) throw new Denied(why);
    }

    const candidates = (tbl: string | undefined): TableRef[] => {
      if (!tbl) return tables;
      const hit = aliases.get(tbl.toLowerCase());
      return hit && hit !== 'derived' ? [hit] : tables;
    };
    const isDenied = (col: string, tbl?: string) => policy.columnsDeny.some((p) => (tables.length ? candidates(tbl) : [undefined]).some((t) => matchColumn(p, t, col)));
    const isMasked = (col: string, tbl?: string) => policy.columnsMask.some((p) => (tables.length ? candidates(tbl) : [undefined]).some((t) => matchColumn(p, t, col)));
    const protectedIn = (tbl?: string, list = [...policy.columnsDeny, ...policy.columnsMask]) => candidates(tbl).some((t) => columnPatternsFor(list, t).length > 0);

    const checkRef = (ref: any, starOk = false) => {
      const col = name(ref.column);
      const tbl = name(ref.table);
      if (!col) return;
      if (col === '*') {
        if (!starOk && protectedIn(tbl))
          throw new Denied(`* on ${tbl ?? 'these tables'} is only allowed in the outer query's column list, because some columns are protected. List the columns explicitly.`);
        return;
      }
      if (!tbl && aliases.has(col.toLowerCase()) && aliases.get(col.toLowerCase()) !== 'derived' && protectedIn(col))
        throw new Denied(`Whole-row reference "${col}" is not allowed because the table has protected columns`);
      if (isDenied(col, tbl)) throw new Denied(`Column "${tbl ? tbl + '.' : ''}${col}" is denied by policy`);
    };

    const refsIn = (node: any, out: any[] = []): any[] => {
      if (!node || typeof node !== 'object') return out;
      if (Array.isArray(node)) {
        node.forEach((n) => refsIn(n, out));
        return out;
      }
      if (node.type === 'select' || node.ast?.type === 'select') return out;
      if (node.type === 'column_ref') out.push(node);
      for (const v of Object.values(node)) refsIn(v, out);
      return out;
    };

    // Filtering and sorting on a masked column is fine, but casting or passing it to a function can make the database echo its raw value in an error.
    const TRANSFORMS = new Set(['function', 'aggr_func', 'cast', 'extract', 'window_func']);
    const checkTransforms = (node: any, inTransform = false) => {
      if (!node || typeof node !== 'object') return;
      if (Array.isArray(node)) return node.forEach((n) => checkTransforms(n, inTransform));
      if (node.type === 'select' || node.ast?.type === 'select') return;
      if (node.type === 'column_ref' && inTransform) {
        const col = name(node.column);
        if (col && (col === '*' ? protectedIn(name(node.table), policy.columnsMask) : isMasked(col, name(node.table))))
          throw new Denied(`Masked column "${col}" can't be used inside expressions or functions`);
      }
      const t = inTransform || TRANSFORMS.has(node.type);
      for (const v of Object.values(node)) checkTransforms(v, t);
    };

    const walk = (node: any, outer: boolean) => {
      if (!node || typeof node !== 'object') return;
      if (Array.isArray(node)) return node.forEach((n) => walk(n, outer));
      if (node.ast?.type === 'select') return walk(node.ast, false);
      if (node.type === 'select') {
        const top = outer && !node._next && !node.set_op;
        for (const item of Array.isArray(node.columns) ? node.columns : []) {
          const expr = item.expr ?? item;
          if (expr?.type === 'column_ref') {
            checkRef(expr, top);
            const col = name(expr.column)!;
            const tbl = name(expr.table);
            const alias = name(item.as);
            if (col === '*') {
              if (!top && protectedIn(tbl, policy.columnsMask)) throw new Denied('Masked columns can only be selected in the outer query');
            } else if (isMasked(col, tbl) && (!top || (alias && alias.toLowerCase() !== col.toLowerCase())))
              throw new Denied(`Masked column "${col}" can only be selected as-is (no alias) in the outer query`);
          } else {
            for (const ref of refsIn(expr)) {
              checkRef(ref);
              const col = name(ref.column)!;
              if (col === '*' ? protectedIn(name(ref.table), policy.columnsMask) : isMasked(col, name(ref.table)))
                throw new Denied(`Masked column "${col}" can't be used inside expressions or functions`);
            }
          }
          if (expr?.type !== 'column_ref') walk(expr, false);
        }
        for (const [k, v] of Object.entries(node)) {
          if (k === 'columns') continue;
          if (k === '_next') walk(v, false);
          else {
            for (const ref of refsIn(v)) checkRef(ref);
            checkTransforms(v);
            walk(v, false);
          }
        }
        return;
      }
      if (node.type === 'column_ref') return checkRef(node);
      for (const v of Object.values(node)) walk(v, outer);
    };

    walk(ast, true);
  } catch (e) {
    if (e instanceof Denied) return { ok: false, reason: e.message };
    throw e;
  }

  const matcher = (patterns: string[]) => (col: string) =>
    patterns.some((p) => {
      const parts = p.split('.');
      if (!glob(parts[parts.length - 1], col)) return false;
      return parts.length === 1 || tables.some((t) => matchTable(parts.slice(0, -1).join('.'), t));
    });
  return { ok: true, maskColumn: matcher(policy.columnsMask), dropColumn: matcher(policy.columnsDeny) };
}
