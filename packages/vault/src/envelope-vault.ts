import { createCipheriv, createDecipheriv, randomBytes, randomInt } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  summarizeSecretMask,
  type KurokoPaths,
} from '@kuroko/core';
import {
  createMasterKeyStore,
  type LocalMasterKeyProvider,
  type MasterKeyStore,
} from './master-key.js';
import type { PasswordGenOptions, SecretMetadata, VaultHealth, VaultProvider } from './types.js';

interface EncryptedVaultRecord {
  meta: SecretMetadata;
  iv: string;
  tag: string;
  ciphertext: string;
}

interface VaultFileFormat {
  version: 1;
  entries: Record<string, EncryptedVaultRecord>;
}

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!@#$%^&*-_=+';

export function generateStrongPassword(options: PasswordGenOptions = {}): string {
  const length = Math.max(12, Math.min(128, options.length ?? 24));
  const useSymbols = options.symbols ?? true;
  const groups = useSymbols ? [UPPER, LOWER, DIGITS, SYMBOLS] : [UPPER, LOWER, DIGITS];
  const all = groups.join('');

  const chars: string[] = [];
  for (const g of groups) {
    chars.push(g[randomInt(0, g.length)]!);
  }
  while (chars.length < length) {
    chars.push(all[randomInt(0, all.length)]!);
  }

  // Fisher-Yates shuffle with CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(0, i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }
  return chars.join('');
}

export function normalizeSecretKeyName(key: string): string {
  const trimmed = key.trim();
  if (!trimmed || !/^[a-zA-Z0-9_.:-]{1,128}$/.test(trimmed)) {
    throw new Error(
      `Invalid secret key name "${key}". Allowed characters: [a-zA-Z0-9_.:-], length 1-128.`,
    );
  }
  return trimmed;
}

export function siteCredentialKey(site: string, field: 'user' | 'password' | string): string {
  let host = site.trim().toLowerCase();
  if (host.includes('://')) {
    try {
      host = new URL(host).hostname.toLowerCase();
    } catch {
      // keep trimmed
    }
  }
  host = host.replace(/^www\./, '').replace(/[^a-z0-9.-]/g, '_');
  const normField = field.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '_');
  return normalizeSecretKeyName(`site:${host}:${normField}`);
}

export class EnvelopeVault implements VaultProvider {
  private readonly keyStore: MasterKeyStore;

  constructor(
    private readonly paths: KurokoPaths,
    provider: LocalMasterKeyProvider = 'os-keychain',
    customKeyStore?: MasterKeyStore,
  ) {
    this.keyStore = customKeyStore ?? createMasterKeyStore(paths, provider);
  }

  private readVaultFile(): VaultFileFormat {
    if (!fs.existsSync(this.paths.vaultFile)) {
      return { version: 1, entries: {} };
    }
    const parsed = JSON.parse(fs.readFileSync(this.paths.vaultFile, 'utf8')) as VaultFileFormat;
    return {
      version: 1,
      entries: parsed.entries ?? {},
    };
  }

  private writeVaultFile(data: VaultFileFormat): void {
    const dir = path.dirname(this.paths.vaultFile);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${this.paths.vaultFile}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, this.paths.vaultFile);
  }

  async listMeta(): Promise<SecretMetadata[]> {
    const vault = this.readVaultFile();
    return Object.values(vault.entries)
      .map((r) => r.meta)
      .sort((a, b) => a.key.localeCompare(b.key));
  }

  async hasSecret(key: string): Promise<boolean> {
    const norm = normalizeSecretKeyName(key);
    const vault = this.readVaultFile();
    return Boolean(vault.entries[norm]);
  }

  async setSecret(
    key: string,
    value: string,
    meta?: { site?: string; field?: string },
  ): Promise<SecretMetadata> {
    const norm = normalizeSecretKeyName(key);
    if (!value) {
      throw new Error(`Refusing to store empty secret for key "${norm}".`);
    }

    const masterKey = await this.keyStore.getOrCreateMasterKey();
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', masterKey, iv);
    cipher.setAAD(Buffer.from(norm, 'utf8'));
    const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    const vault = this.readVaultFile();
    const now = new Date().toISOString();
    const prev = vault.entries[norm];

    const secretMeta: SecretMetadata = {
      key: norm,
      site: meta?.site ?? prev?.meta.site,
      field: meta?.field ?? prev?.meta.field,
      createdAt: prev?.meta.createdAt ?? now,
      updatedAt: now,
      length: value.length,
      mask: summarizeSecretMask(value),
    };

    vault.entries[norm] = {
      meta: secretMeta,
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: encrypted.toString('base64'),
    };
    this.writeVaultFile(vault);
    return secretMeta;
  }

  async deleteSecret(key: string): Promise<boolean> {
    const norm = normalizeSecretKeyName(key);
    const vault = this.readVaultFile();
    if (!vault.entries[norm]) return false;
    delete vault.entries[norm];
    this.writeVaultFile(vault);
    return true;
  }

  async generateAndStoreSecret(
    key: string,
    options?: PasswordGenOptions & { site?: string; field?: string },
  ): Promise<SecretMetadata> {
    const secret = generateStrongPassword(options);
    return this.setSecret(key, secret, {
      site: options?.site,
      field: options?.field ?? 'password',
    });
  }

  async getSecretInternal(key: string): Promise<string | null> {
    const norm = normalizeSecretKeyName(key);
    const vault = this.readVaultFile();
    const record = vault.entries[norm];
    if (!record) return null;

    const masterKey = await this.keyStore.getOrCreateMasterKey();
    const decipher = createDecipheriv('aes-256-gcm', masterKey, Buffer.from(record.iv, 'base64'));
    decipher.setAAD(Buffer.from(norm, 'utf8'));
    decipher.setAuthTag(Buffer.from(record.tag, 'base64'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(record.ciphertext, 'base64')),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  }

  async healthCheck(): Promise<VaultHealth> {
    const storeHealth = await this.keyStore.healthCheck();
    const entries = await this.listMeta();
    return {
      ok: storeHealth.ok,
      backend: `${storeHealth.backend}+aes-256-gcm`,
      detail: `${storeHealth.detail}; ${entries.length} secret(s) stored in ${this.paths.vaultFile}`,
    };
  }
}
