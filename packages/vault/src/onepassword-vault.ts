import { summarizeSecretMask, type KurokoVaultConfig } from '@kuroko/core';
import { execCliCommand } from './cli-exec.js';
import { generateStrongPassword, normalizeSecretKeyName } from './envelope-vault.js';
import type { PasswordGenOptions, SecretMetadata, VaultHealth, VaultProvider } from './types.js';

interface OpItemSummary {
  id: string;
  title: string;
  created_at?: string;
  updated_at?: string;
  tags?: string[];
  urls?: Array<{ href?: string }>;
}

interface OpItemDetail extends OpItemSummary {
  fields?: Array<{
    id?: string;
    label?: string;
    type?: string;
    value?: string;
  }>;
}

/**
 * 1Password CLI (`op` v2) VaultProvider adapter.
 * Zero-plaintext argv: passes secret templates strictly via stdin (`--template -` / `-`).
 */
export class OnePasswordCliVault implements VaultProvider {
  private readonly bin: string;
  private readonly vaultName: string;
  private readonly account?: string;
  private readonly tag: string;

  constructor(cfg: KurokoVaultConfig['onepassword']) {
    this.bin = cfg.bin || 'op';
    this.vaultName = cfg.vault || 'kuroko';
    this.account = cfg.account || undefined;
    this.tag = cfg.tag || 'kuroko';
  }

  private baseArgs(): string[] {
    const args: string[] = [];
    if (this.account) args.push('--account', this.account);
    return args;
  }

  private async runOp(args: string[], stdin?: string): Promise<string> {
    const res = await execCliCommand(this.bin, [...this.baseArgs(), ...args], { stdin });
    if (res.code !== 0) {
      const msg = (res.stderr || res.stdout).trim() || `exit code ${res.code}`;
      throw new Error(`1Password CLI (${this.bin}) failed: ${msg}`);
    }
    return res.stdout;
  }

  private async findItems(): Promise<OpItemSummary[]> {
    const out = await this.runOp([
      'item',
      'list',
      '--vault',
      this.vaultName,
      '--tags',
      this.tag,
      '--format',
      'json',
    ]);
    const trimmed = out.trim();
    if (!trimmed) return [];
    const parsed = JSON.parse(trimmed) as OpItemSummary[];
    return Array.isArray(parsed) ? parsed : [];
  }

  private extractMetaFromSummary(item: OpItemSummary, fallbackMask = '[1password]'): SecretMetadata {
    const siteTag = item.tags?.find((t) => t.startsWith('kuroko-site:'))?.slice('kuroko-site:'.length);
    const fieldTag = item.tags?.find((t) => t.startsWith('kuroko-field:'))?.slice('kuroko-field:'.length);
    const maskTag = item.tags?.find((t) => t.startsWith('kuroko-mask:'))?.slice('kuroko-mask:'.length);
    const lenTag = item.tags?.find((t) => t.startsWith('kuroko-len:'))?.slice('kuroko-len:'.length);

    return {
      key: item.title,
      site: siteTag || item.urls?.[0]?.href,
      field: fieldTag,
      createdAt: item.created_at ?? new Date().toISOString(),
      updatedAt: item.updated_at ?? new Date().toISOString(),
      length: lenTag ? Number(lenTag) || 0 : 0,
      mask: maskTag || fallbackMask,
    };
  }

  async listMeta(): Promise<SecretMetadata[]> {
    const items = await this.findItems();
    return items
      .map((item) => this.extractMetaFromSummary(item))
      .sort((a, b) => a.key.localeCompare(b.key));
  }

  async hasSecret(key: string): Promise<boolean> {
    const norm = normalizeSecretKeyName(key);
    const items = await this.findItems();
    return items.some((i) => i.title === norm);
  }

  async setSecret(
    key: string,
    value: string,
    meta?: { site?: string; field?: string },
  ): Promise<SecretMetadata> {
    const norm = normalizeSecretKeyName(key);
    if (!value) throw new Error(`Refusing to store empty secret for key "${norm}".`);

    const mask = summarizeSecretMask(value);
    const tags = [this.tag, `kuroko-mask:${mask}`, `kuroko-len:${value.length}`];
    if (meta?.site) tags.push(`kuroko-site:${meta.site}`);
    if (meta?.field) tags.push(`kuroko-field:${meta.field}`);

    const existing = (await this.findItems()).find((i) => i.title === norm);
    const template = {
      title: norm,
      category: 'PASSWORD',
      tags,
      urls: meta?.site ? [{ primary: true, href: meta.site }] : [],
      fields: [
        {
          id: 'password',
          label: 'password',
          type: 'CONCEALED',
          purpose: 'PASSWORD',
          value,
        },
      ],
    };

    if (existing) {
      // Edit via stdin JSON so secret value never touches CLI argv
      const out = await this.runOp(
        ['item', 'edit', existing.id, '--vault', this.vaultName, '--format', 'json', '-'],
        JSON.stringify({ ...template, id: existing.id }),
      );
      const saved = (out.trim() ? JSON.parse(out) : existing) as OpItemSummary;
      return {
        ...this.extractMetaFromSummary(saved, mask),
        site: meta?.site,
        field: meta?.field,
        length: value.length,
        mask,
      };
    }

    const out = await this.runOp(
      ['item', 'create', '--vault', this.vaultName, '--format', 'json', '--template', '-'],
      JSON.stringify(template),
    );
    const saved = (out.trim() ? JSON.parse(out) : { id: '', title: norm }) as OpItemSummary;
    return {
      ...this.extractMetaFromSummary(saved, mask),
      site: meta?.site,
      field: meta?.field,
      length: value.length,
      mask,
    };
  }

  async deleteSecret(key: string): Promise<boolean> {
    const norm = normalizeSecretKeyName(key);
    const existing = (await this.findItems()).find((i) => i.title === norm);
    if (!existing) return false;
    await this.runOp(['item', 'delete', existing.id, '--vault', this.vaultName]);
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
    const existing = (await this.findItems()).find((i) => i.title === norm);
    if (!existing) return null;

    const out = await this.runOp([
      'item',
      'get',
      existing.id,
      '--vault',
      this.vaultName,
      '--format',
      'json',
    ]);
    const detail = JSON.parse(out) as OpItemDetail;
    const field =
      detail.fields?.find((f) => f.id === 'password' || f.label === 'password') ??
      detail.fields?.find((f) => f.type === 'CONCEALED');
    return field?.value ?? null;
  }

  async healthCheck(): Promise<VaultHealth> {
    try {
      const out = await this.runOp(['whoami', '--format', 'json']);
      const who = JSON.parse(out) as { email?: string; url?: string };
      return {
        ok: true,
        backend: '1password-cli',
        detail: `Signed in as ${who.email ?? '1Password user'} (${who.url ?? 'op'}), vault="${this.vaultName}"`,
      };
    } catch (err) {
      return {
        ok: false,
        backend: '1password-cli',
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }
}
