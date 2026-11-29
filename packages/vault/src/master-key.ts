import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { KurokoPaths, VaultProviderType } from '@kuroko/core';
import type { VaultHealth } from './types.js';

export interface MasterKeyStore {
  readonly backendName: string;
  getOrCreateMasterKey(): Promise<Buffer>;
  healthCheck(): Promise<VaultHealth>;
}

const KEY_BYTES = 32;
const KEYCHAIN_SERVICE = 'kuroko-vault';

function getKeychainAccount(paths: KurokoPaths): string {
  const hash = createHash('sha256').update(path.resolve(paths.home).toLowerCase()).digest('hex').slice(0, 12);
  return `master-key-${hash}`;
}

export class OsKeychainMasterKeyStore implements MasterKeyStore {
  readonly backendName = 'os-keychain';

  constructor(private readonly paths: KurokoPaths) {}

  private async loadEntry() {
    const mod = await import('@napi-rs/keyring');
    return new mod.Entry(KEYCHAIN_SERVICE, getKeychainAccount(this.paths));
  }

  async getOrCreateMasterKey(): Promise<Buffer> {
    const entry = await this.loadEntry();
    const existing = entry.getPassword();
    if (existing) {
      const buf = Buffer.from(existing, 'base64');
      if (buf.length !== KEY_BYTES) {
        throw new Error('Corrupted master key length in OS keychain.');
      }
      return buf;
    }

    const generated = randomBytes(KEY_BYTES);
    entry.setPassword(generated.toString('base64'));
    return generated;
  }

  async healthCheck(): Promise<VaultHealth> {
    try {
      const entry = await this.loadEntry();
      const exists = entry.getPassword() !== null;
      return {
        ok: true,
        backend: this.backendName,
        detail: exists
          ? `OS Keychain reachable (master key present for ${getKeychainAccount(this.paths)})`
          : `OS Keychain reachable (master key will be created on first secret write)`,
      };
    } catch (err) {
      return {
        ok: false,
        backend: this.backendName,
        detail: `OS Keychain unavailable: ${err instanceof Error ? err.message : String(err)}. On headless Linux/WSL2, set vault.provider: file-key in config.yaml.`,
      };
    }
  }
}

export class FileMasterKeyStore implements MasterKeyStore {
  readonly backendName = 'file-key';

  constructor(private readonly paths: KurokoPaths) {}

  async getOrCreateMasterKey(): Promise<Buffer> {
    if (fs.existsSync(this.paths.vaultKeyFile)) {
      const raw = fs.readFileSync(this.paths.vaultKeyFile, 'utf8').trim();
      const buf = Buffer.from(raw, 'base64');
      if (buf.length !== KEY_BYTES) {
        throw new Error(`Corrupted vault master key file: ${this.paths.vaultKeyFile}`);
      }
      return buf;
    }

    fs.mkdirSync(path.dirname(this.paths.vaultKeyFile), { recursive: true, mode: 0o700 });
    const generated = randomBytes(KEY_BYTES);
    fs.writeFileSync(this.paths.vaultKeyFile, `${generated.toString('base64')}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    return generated;
  }

  async healthCheck(): Promise<VaultHealth> {
    const exists = fs.existsSync(this.paths.vaultKeyFile);
    return {
      ok: true,
      backend: this.backendName,
      detail: exists
        ? `Local 0600 keyfile ready (${this.paths.vaultKeyFile})`
        : `Local 0600 keyfile configured (will be created on first secret write)`,
    };
  }
}

export class MemoryMasterKeyStore implements MasterKeyStore {
  readonly backendName = 'memory';
  private key: Buffer | null = null;

  async getOrCreateMasterKey(): Promise<Buffer> {
    if (!this.key) {
      this.key = randomBytes(KEY_BYTES);
    }
    return this.key;
  }

  async healthCheck(): Promise<VaultHealth> {
    return { ok: true, backend: this.backendName, detail: 'Ephemeral in-memory master key' };
  }
}

export type LocalMasterKeyProvider = 'os-keychain' | 'file-key' | 'memory';

export function createMasterKeyStore(
  paths: KurokoPaths,
  provider: LocalMasterKeyProvider,
): MasterKeyStore {
  const envOverride = process.env.KUROKO_VAULT_PROVIDER as VaultProviderType | undefined;
  const effective =
    envOverride === 'os-keychain' || envOverride === 'file-key' || envOverride === 'memory'
      ? envOverride
      : provider;
  switch (effective) {
    case 'os-keychain':
      return new OsKeychainMasterKeyStore(paths);
    case 'file-key':
      return new FileMasterKeyStore(paths);
    case 'memory':
      return new MemoryMasterKeyStore();
    default:
      throw new Error(`Unsupported local master key provider: ${String(effective)}`);
  }
}
