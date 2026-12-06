import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { expandHome } from './config.js';

// "env:NAME" | "file:/path" | "keychain:service" (macOS) | literal value
export function resolveSecret(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const [scheme, ...rest] = value.split(':');
  const arg = rest.join(':');
  switch (scheme) {
    case 'env': {
      const v = process.env[arg];
      if (v === undefined) throw new Error(`Environment variable ${arg} is not set`);
      return v;
    }
    case 'file':
      return fs.readFileSync(expandHome(arg), 'utf8').trimEnd();
    case 'keychain':
      if (process.platform !== 'darwin') throw new Error('keychain: secrets are only supported on macOS');
      try {
        return execFileSync('security', ['find-generic-password', '-s', arg, '-w'], { encoding: 'utf8' }).trim();
      } catch {
        throw new Error(`Keychain item "${arg}" not found. Add it with: security add-generic-password -a "$USER" -s ${arg} -w`);
      }
    default:
      return value;
  }
}
