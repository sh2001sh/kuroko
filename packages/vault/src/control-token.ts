import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import path from 'node:path';
import type { KurokoConfig, KurokoPaths } from '@kuroko/core';

const CONTROL_KEYCHAIN_SERVICE = 'kuroko-control';

function getControlAccount(paths: KurokoPaths): string {
  const hash = createHash('sha256').update(path.resolve(paths.home).toLowerCase()).digest('hex').slice(0, 12);
  return `admin-token-${hash}`;
}

/**
 * Generates or loads the daemon's 256-bit Control-Plane admin token.
 * - Never writes plaintext tokens to disk under ~/.kuroko/.
 * - Uses KUROKO_ADMIN_TOKEN env if explicitly provisioned (CI / scripts / tests).
 * - Otherwise generates a fresh 256-bit random token and stores it in OS Keychain when available,
 *   or keeps it strictly in daemon memory (accessible to the authenticated in-process `kuroko ui`).
 */
export async function initDaemonControlToken(
  paths: KurokoPaths,
  config: KurokoConfig,
): Promise<{ token: string; source: 'env' | 'os-keychain' | 'ephemeral-memory' }> {
  const envToken = (process.env.KUROKO_ADMIN_TOKEN ?? '').trim();
  if (envToken.length >= 16) {
    return { token: envToken, source: 'env' };
  }

  const generated = randomBytes(32).toString('hex');
  if (config.vault.provider === 'os-keychain' && process.env.KUROKO_VAULT_PROVIDER !== 'file-key') {
    try {
      const mod = await import('@napi-rs/keyring');
      const entry = new mod.Entry(CONTROL_KEYCHAIN_SERVICE, getControlAccount(paths));
      entry.setPassword(generated);
      return { token: generated, source: 'os-keychain' };
    } catch {
      // Fallback safely to ephemeral in-memory token (never write plaintext file)
    }
  }
  return { token: generated, source: 'ephemeral-memory' };
}

/**
 * Reads the daemon's Control-Plane admin token from OS Keychain.
 * Callers MUST ONLY invoke this after verifying interactive human presence (TTY confirmation).
 */
export async function readControlTokenFromKeychain(paths: KurokoPaths): Promise<string | null> {
  try {
    const mod = await import('@napi-rs/keyring');
    const entry = new mod.Entry(CONTROL_KEYCHAIN_SERVICE, getControlAccount(paths));
    const val = entry.getPassword();
    return val && val.trim().length >= 16 ? val.trim() : null;
  } catch {
    return null;
  }
}

export function verifyControlToken(expected: string, provided: string | undefined): boolean {
  if (!expected || !provided) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}
