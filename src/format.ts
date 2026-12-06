const MAX_CELL = 1000;

export function cell(v: unknown): string {
  if (v === null || v === undefined) return 'NULL';
  let s: string;
  if (Buffer.isBuffer(v)) s = v.length <= 32 ? `0x${v.toString('hex')}` : `<binary ${v.length} bytes>`;
  else if (v instanceof Date) s = v.toISOString();
  else if (typeof v === 'object') s = JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x));
  else s = String(v);
  s = s.replace(/\t/g, '\\t').replace(/\r?\n/g, '\\n');
  return s.length > MAX_CELL ? `${s.slice(0, MAX_CELL)}…(${s.length} chars)` : s;
}

export function table(columns: string[], rows: unknown[][], truncated: boolean, ms: number): string {
  const lines = [columns.join('\t'), ...rows.map((r) => r.map(cell).join('\t'))];
  lines.push(`-- ${rows.length} row(s)${truncated ? ' (truncated: add filters/LIMIT or raise max_rows)' : ''} in ${ms}ms`);
  return lines.join('\n');
}

export function capOutput(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max)}\n-- output truncated at ${max} characters`;
}
