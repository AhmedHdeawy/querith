const cache = new Map<string, RegExp>();

export function glob(pattern: string, value: string): boolean {
  let re = cache.get(pattern);
  if (!re) {
    re = new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^.]*').replace(/\?/g, '[^.]')}$`, 'i');
    cache.set(pattern, re);
  }
  return re.test(value);
}

export interface TableRef {
  db?: string;
  table: string;
}

// "orders" matches the table in any database/schema; "shop.orders" also checks the database/schema.
export function matchTable(pattern: string, ref: TableRef): boolean {
  const parts = pattern.split('.');
  if (parts.length === 1) return glob(parts[0], ref.table);
  const [db, table] = parts.slice(-2);
  return glob(table, ref.table) && (ref.db === undefined || glob(db, ref.db));
}

// "email" matches any table; "customers.email" or "shop.customers.email" scope it.
export function matchColumn(pattern: string, table: TableRef | undefined, column: string): boolean {
  const parts = pattern.split('.');
  if (!glob(parts[parts.length - 1], column)) return false;
  if (parts.length === 1) return true;
  if (!table) return true;
  return matchTable(parts.slice(0, -1).join('.'), table);
}

export const columnPatternsFor = (patterns: string[], table: TableRef) =>
  patterns.filter((p) => p.split('.').length === 1 || matchTable(p.split('.').slice(0, -1).join('.'), table));
