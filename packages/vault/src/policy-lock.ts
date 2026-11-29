import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { computePolicyHash, type KurokoConfig, type KurokoPaths } from '@kuroko/core';
import { createMasterKeyStore, type LocalMasterKeyProvider } from './master-key.js';

const KEYCHAIN_SERVICE = 'kuroko-vault';

function getPolicyLockKeychainAccount(paths: KurokoPaths): string {
  const hash = createHash('sha256')
    .update(path.resolve(paths.home).toLowerCase())
    .digest('hex')
    .slice(0, 12);
  return `policy-lock-${hash}`;
}

export interface PolicyLockStatus {
  locked: boolean;
  valid: boolean;
  backend: 'os-keychain' | 'master-key-hmac' | 'none';
  currentHash: string;
  expectedHash?: string;
  lockedAt?: string;
  reason?: string;
}

interface SignedLockFile {
  version: 1;
  sha256: string;
  hmac: string;
  lockedAt: string;
}

function shouldUseKeychain(config: KurokoConfig): boolean {
  const override = process.env.KUROKO_VAULT_PROVIDER;
  const effective = override || config.vault.provider;
  return effective === 'os-keychain';
}

async function getLocalHmacKey(paths: KurokoPaths, config: KurokoConfig): Promise<Buffer> {
  const provider = config.vault.provider;
  const localProvider: LocalMasterKeyProvider =
    provider === 'memory' ? 'memory' : provider === 'os-keychain' ? 'os-keychain' : 'file-key';
  const store = createMasterKeyStore(paths, localProvider);
  return store.getOrCreateMasterKey();
}

function computeLockHmac(masterKey: Buffer, sha256: string, lockedAt: string): string {
  return createHmac('sha256', masterKey)
    .update(`kuroko-policy-lock:v1:${sha256}:${lockedAt}`)
    .digest('hex');
}

export async function lockPolicy(
  paths: KurokoPaths,
  config: KurokoConfig,
): Promise<PolicyLockStatus> {
  const currentHash = computePolicyHash(paths);
  const lockedAt = new Date().toISOString();

  if (shouldUseKeychain(config)) {
    try {
      const mod = await import('@napi-rs/keyring');
      const entry = new mod.Entry(KEYCHAIN_SERVICE, getPolicyLockKeychainAccount(paths));
      entry.setPassword(JSON.stringify({ sha256: currentHash, lockedAt }));
      if (fs.existsSync(paths.policyLockFile)) {
        fs.unlinkSync(paths.policyLockFile);
      }
      return {
        locked: true,
        valid: true,
        backend: 'os-keychain',
        currentHash,
        expectedHash: currentHash,
        lockedAt,
      };
    } catch {
      // Fall through to master-key HMAC lock file if OS keychain is unavailable
    }
  }

  const masterKey = await getLocalHmacKey(paths, config);
  const hmac = computeLockHmac(masterKey, currentHash, lockedAt);
  const record: SignedLockFile = { version: 1, sha256: currentHash, hmac, lockedAt };
  fs.mkdirSync(path.dirname(paths.policyLockFile), { recursive: true, mode: 0o700 });
  fs.writeFileSync(paths.policyLockFile, JSON.stringify(record, null, 2), {
    encoding: 'utf8',
    mode: 0o600,
  });

  return {
    locked: true,
    valid: true,
    backend: 'master-key-hmac',
    currentHash,
    expectedHash: currentHash,
    lockedAt,
  };
}

export async function unlockPolicy(
  paths: KurokoPaths,
  config: KurokoConfig,
): Promise<{ unlocked: boolean }> {
  let removed = false;
  if (shouldUseKeychain(config)) {
    try {
      const mod = await import('@napi-rs/keyring');
      const entry = new mod.Entry(KEYCHAIN_SERVICE, getPolicyLockKeychainAccount(paths));
      if (entry.getPassword() !== null) {
        entry.deletePassword();
        removed = true;
      }
    } catch {
      // ignore
    }
  }
  if (fs.existsSync(paths.policyLockFile)) {
    fs.unlinkSync(paths.policyLockFile);
    removed = true;
  }
  return { unlocked: removed };
}

export async function getPolicyLockStatus(
  paths: KurokoPaths,
  config: KurokoConfig,
): Promise<PolicyLockStatus> {
  const currentHash = computePolicyHash(paths);

  if (shouldUseKeychain(config)) {
    try {
      const mod = await import('@napi-rs/keyring');
      const entry = new mod.Entry(KEYCHAIN_SERVICE, getPolicyLockKeychainAccount(paths));
      const raw = entry.getPassword();
      if (raw) {
        const parsed = JSON.parse(raw) as { sha256: string; lockedAt?: string };
        const valid = parsed.sha256 === currentHash;
        return {
          locked: true,
          valid,
          backend: 'os-keychain',
          currentHash,
          expectedHash: parsed.sha256,
          lockedAt: parsed.lockedAt,
          reason: valid
            ? undefined
            : 'policy.yaml SHA-256 does not match OS Keychain lock digest (possible unauthorized modification). Run "kuroko policy lock" to approve changes or restore policy.yaml.',
        };
      }
    } catch {
      // fall through to file check
    }
  }

  if (fs.existsSync(paths.policyLockFile)) {
    try {
      const rec = JSON.parse(fs.readFileSync(paths.policyLockFile, 'utf8')) as SignedLockFile;
      const masterKey = await getLocalHmacKey(paths, config);
      const expectedHmac = computeLockHmac(masterKey, rec.sha256, rec.lockedAt);
      const sigOk =
        rec.hmac.length === expectedHmac.length &&
        timingSafeEqual(Buffer.from(rec.hmac, 'hex'), Buffer.from(expectedHmac, 'hex'));
      const hashOk = rec.sha256 === currentHash;
      const valid = sigOk && hashOk;
      return {
        locked: true,
        valid,
        backend: 'master-key-hmac',
        currentHash,
        expectedHash: rec.sha256,
        lockedAt: rec.lockedAt,
        reason: valid
          ? undefined
          : !sigOk
            ? 'Policy lock signature invalid (.policy-lock.json was tampered with).'
            : 'policy.yaml SHA-256 does not match locked digest. Run "kuroko policy lock" after verifying changes.',
      };
    } catch (err) {
      return {
        locked: true,
        valid: false,
        backend: 'master-key-hmac',
        currentHash,
        reason: `Corrupted policy lock file: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  return {
    locked: false,
    valid: true,
    backend: 'none',
    currentHash,
  };
}
