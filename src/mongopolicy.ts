import type { Document } from 'mongodb';
import type { EffectivePolicy } from './config.js';
import { glob } from './patterns.js';
import { maskValue, redactDeep } from './redact.js';
import { tableAllowed } from './sqlpolicy.js';

const segs = (p: string) => p.split('.');

// A pattern matches a field path or any suffix of it, so "email" also covers "orders.email" after a $lookup.
export function pathMatches(pattern: string, path: string): boolean {
  const ps = segs(pattern);
  const xs = segs(path);
  for (let i = 0; i + ps.length <= xs.length; i++) {
    if (i + ps.length !== xs.length) continue;
    if (ps.every((p, k) => glob(p, xs[i + k]))) return true;
  }
  return false;
}

// True when the referenced path contains a protected field below it (e.g. "$profile" when "profile.ssn" is protected).
function coversProtected(pattern: string, path: string): boolean {
  const ps = segs(pattern);
  const xs = segs(path);
  for (let i = 0; i < xs.length; i++) {
    const tail = xs.slice(i);
    if (tail.length < ps.length && tail.every((x, k) => glob(ps[k], x))) return true;
  }
  return false;
}

const hasFieldRules = (p: EffectivePolicy) => p.columnsDeny.length > 0 || p.columnsMask.length > 0;

class Denied extends Error {}

function checkRefString(s: string, patterns: string[], what: string) {
  let path: string | undefined;
  if (s.startsWith('$$')) {
    const [v, ...rest] = s.slice(2).split('.');
    if (!rest.length && ['ROOT', 'CURRENT'].includes(v)) throw new Denied(`$$${v} is not allowed because this connection protects some fields`);
    path = rest.join('.');
  } else if (s.startsWith('$') && s.length > 1 && !s.startsWith('$ ')) path = s.slice(1);
  if (!path) return;
  for (const p of patterns) {
    if (pathMatches(p, path)) throw new Denied(`Field "${path}" is ${what}`);
    if (coversProtected(p, path)) throw new Denied(`"${s}" contains protected field "${p}"`);
  }
}

const COMPARE = new Set(['$eq', '$ne', '$gt', '$gte', '$lt', '$lte', '$in', '$nin', '$cmp']);

// In filters a masked field may only be compared as-is: wrapping it ($toInt, $convert, …) can make the server echo its raw value in an error.
function scanRefs(node: unknown, deny: string[], mask: string[], allowMasked: boolean, op?: string) {
  if (typeof node === 'string') {
    checkRefString(node, deny, 'denied by policy');
    if (!allowMasked) checkRefString(node, mask, 'masked and can only be selected as-is');
    else if (!op || !COMPARE.has(op)) checkRefString(node, mask, 'masked and can only be compared as-is in filters');
    return;
  }
  if (Array.isArray(node)) return node.forEach((n) => scanRefs(n, deny, mask, allowMasked, op));
  if (!node || typeof node !== 'object' || node instanceof Date || (node as any)._bsontype) return;
  for (const [k, v] of Object.entries(node)) {
    if ((k === '$getField' || k === '$setField' || k === '$unsetField') && v) {
      const field = typeof v === 'string' ? v : (v as any).field;
      if (typeof field === 'string' && [...deny, ...mask].some((p) => pathMatches(p, field))) throw new Denied(`${k} on protected field "${field}" is not allowed`);
    }
    if (k === '$where') throw new Denied('$where is not allowed');
    scanRefs(v, deny, mask, allowMasked, k);
  }
}

function filterKeys(node: unknown, prefix: string, out: string[]) {
  if (Array.isArray(node)) return node.forEach((n) => filterKeys(n, prefix, out));
  if (!node || typeof node !== 'object' || node instanceof Date || (node as any)._bsontype) return;
  for (const [k, v] of Object.entries(node)) {
    if (k.startsWith('$')) filterKeys(v, prefix, out);
    else {
      const path = prefix ? `${prefix}.${k}` : k;
      out.push(path);
      filterKeys(v, path, out);
    }
  }
}

export type MongoCheck = { ok: true } | { ok: false; reason: string };

const wrap = (fn: () => void): MongoCheck => {
  try {
    fn();
    return { ok: true };
  } catch (e) {
    if (e instanceof Denied) return { ok: false, reason: e.message };
    throw e;
  }
};

export function checkCollection(policy: EffectivePolicy, db: string | undefined, collection: string): MongoCheck {
  const why = tableAllowed(policy, { db, table: collection });
  return why ? { ok: false, reason: why.replace('table', 'collection') } : { ok: true };
}

export function checkFind(policy: EffectivePolicy, filter: Document, projection?: Document, sort?: Document): MongoCheck {
  if (!hasFieldRules(policy)) return { ok: true };
  return wrap(() => {
    const keys: string[] = [];
    filterKeys(filter, '', keys);
    filterKeys(sort ?? {}, '', keys);
    for (const k of keys) if (policy.columnsDeny.some((p) => pathMatches(p, k))) throw new Denied(`Field "${k}" is denied by policy`);
    scanRefs(filter, policy.columnsDeny, policy.columnsMask, true);
    if (projection) for (const v of Object.values(projection)) scanRefs(v, policy.columnsDeny, policy.columnsMask, false);
  });
}

const COLLECTION_STAGES: Record<string, (v: any) => Array<string | undefined>> = {
  $lookup: (v) => [v?.from],
  $graphLookup: (v) => [v?.from],
  $unionWith: (v) => [typeof v === 'string' ? v : v?.coll],
  $out: (v) => [typeof v === 'string' ? v : v?.coll],
  $merge: (v) => [typeof v === 'string' ? v : typeof v?.into === 'string' ? v.into : v?.into?.coll],
};

function collectionsIn(node: unknown, out: string[]) {
  if (Array.isArray(node)) return node.forEach((n) => collectionsIn(n, out));
  if (!node || typeof node !== 'object') return;
  for (const [k, v] of Object.entries(node)) {
    if (COLLECTION_STAGES[k]) out.push(...(COLLECTION_STAGES[k](v).filter(Boolean) as string[]));
    collectionsIn(v, out);
  }
}

export function checkPipeline(policy: EffectivePolicy, db: string | undefined, pipeline: Document[]): MongoCheck {
  return wrap(() => {
    const cols: string[] = [];
    collectionsIn(pipeline, cols);
    for (const c of cols) {
      const r = checkCollection(policy, db, c);
      if (!r.ok) throw new Denied(r.reason);
    }
    if (!hasFieldRules(policy)) return;
    for (const stage of pipeline) {
      const [name, body] = Object.entries(stage)[0] ?? [];
      const filtering = name === '$match' || name === '$sort';
      if (filtering) {
        const keys: string[] = [];
        filterKeys(body, '', keys);
        for (const k of keys) if (policy.columnsDeny.some((p) => pathMatches(p, k))) throw new Denied(`Field "${k}" is denied by policy`);
      }
      if (name === '$lookup' || name === '$graphLookup') {
        for (const f of [body?.localField, body?.foreignField, body?.connectFromField, body?.connectToField])
          if (typeof f === 'string' && policy.columnsDeny.some((p) => pathMatches(p, f))) throw new Denied(`Field "${f}" is denied by policy`);
      }
      scanRefs(body, policy.columnsDeny, policy.columnsMask, filtering);
    }
  });
}

function applyFields(value: unknown, path: string, policy: EffectivePolicy): unknown {
  if (Array.isArray(value)) return value.map((v) => applyFields(v, path, policy));
  if (!value || typeof value !== 'object' || value instanceof Date || (value as any)._bsontype || Buffer.isBuffer(value)) return value;
  const out: Document = {};
  for (const [k, v] of Object.entries(value)) {
    const p = path ? `${path}.${k}` : k;
    if (policy.columnsDeny.some((d) => pathMatches(d, p))) continue;
    out[k] = policy.columnsMask.some((m) => pathMatches(m, p)) ? maskValue(v, policy.maskStyle) : applyFields(v, p, policy);
  }
  return out;
}

export function protectDocs(docs: Document[], policy: EffectivePolicy): Document[] {
  const shaped = hasFieldRules(policy) ? docs.map((d) => applyFields(d, '', policy) as Document) : docs;
  return policy.redact.length ? shaped.map((d) => redactDeep(d, policy.redact, policy.maskStyle)) : shaped;
}
