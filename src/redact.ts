import crypto from 'node:crypto';

export type MaskStyle = 'hash' | 'partial' | 'redact';
export type Detector = 'email' | 'phone' | 'card' | 'secret';

// Per-process key: hashes stay stable within a session (so the agent can join/group/compare)
// but can't be precomputed or matched across sessions.
let hashKey = crypto.randomBytes(32);
export const setMaskKey = (key: string) => (hashKey = crypto.createHash('sha256').update(key).digest());

export function maskValue(value: unknown, style: MaskStyle): unknown {
  if (value === null || value === undefined) return value;
  const s = typeof value === 'string' ? value : Buffer.isBuffer(value) ? value.toString('hex') : typeof value === 'object' ? JSON.stringify(value) : String(value);
  if (style === 'redact') return '[MASKED]';
  if (style === 'hash') return `h:${crypto.createHmac('sha256', hashKey).update(s).digest('hex').slice(0, 12)}`;
  const at = s.indexOf('@');
  if (at > 0) return `${s[0]}***@${s.slice(at + 1).replace(/^[^.]+/, (d) => `${d[0]}***`)}`;
  return s.length <= 4 ? '***' : `${s[0]}***${s.slice(-2)}`;
}

const luhn = (digits: string) => {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2) d = d * 2 > 9 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return sum % 10 === 0;
};

const DETECTORS: Record<Detector, { re: RegExp; valid?: (m: string) => boolean }> = {
  email: { re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g },
  phone: {
    re: /(?<![\w+])(?:\+|00)\d[\d\s-]{6,16}\d(?![\w])|(?<![\w])0\d{9,10}(?![\w])/g,
    valid: (m) => {
      const n = m.replace(/\D/g, '').length;
      return n >= 8 && n <= 15;
    },
  },
  card: {
    re: /(?<![\w])\d(?:[ -]?\d){12,18}(?![\w])/g,
    valid: (m) => luhn(m.replace(/\D/g, '')),
  },
  secret: {
    re: new RegExp(
      [
        'eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}',
        '\\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}',
        '\\bsk-[A-Za-z0-9_-]{20,}',
        '\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}',
        '\\bgithub_pat_[A-Za-z0-9_]{30,}',
        '\\bxox[abposr]-[A-Za-z0-9-]{10,}',
        '\\bAKIA[0-9A-Z]{16}\\b',
        '\\bAIza[0-9A-Za-z_-]{35}',
        '\\$2[aby]\\$\\d{2}\\$[./A-Za-z0-9]{53}',
        '-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----',
      ].join('|'),
      'g',
    ),
  },
};

export function redactString(s: string, detectors: Detector[], style: MaskStyle): string {
  let out = s;
  for (const d of detectors) {
    const { re, valid } = DETECTORS[d];
    out = out.replace(re, (m) => (valid && !valid(m) ? m : d === 'secret' ? '[SECRET]' : String(maskValue(m, style))));
  }
  return out;
}

export function redactDeep<T>(value: T, detectors: Detector[], style: MaskStyle): T {
  if (!detectors.length) return value;
  if (typeof value === 'string') return redactString(value, detectors, style) as T;
  if (Array.isArray(value)) return value.map((v) => redactDeep(v, detectors, style)) as T;
  if (value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redactDeep(v, detectors, style)])) as T;
  }
  return value;
}

// Database errors can quote row values (e.g. a failed cast). Quoted text the caller didn't write in the query came from the data.
export function scrubError(message: string, query: string | undefined, style: MaskStyle): string {
  const q = query ?? '';
  const out = message.replace(/"([^"\n]*)"|'([^'\n]*)'/g, (m, a, b) => {
    const inner = a ?? b;
    return !inner || q.includes(inner) ? m : `${m[0]}[MASKED]${m[0]}`;
  });
  return redactString(out, ['email', 'phone', 'card', 'secret'], style);
}
