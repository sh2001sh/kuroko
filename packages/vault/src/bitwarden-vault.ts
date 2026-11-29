import { summarizeSecretMask, type KurokoVaultConfig } from '@kuroko/core';
import { execCliCommand } from './cli-exec.js';
import { generateStrongPassword, normalizeSecretKeyName } from './envelope-vault.js';
import type { PasswordGenOptions, SecretMetadata, VaultHealth, VaultProvider } from './types.js';

interface BwCustomField {
  name: string;
  value: string;
  type: number; // 0 = text, 1 = hidden
}

interface BwItem {
  id: string;
  type: number; // 1 = Login
  name: string;
  creationDate?: string;
  revisionDate?: string;
  login?: {
    username?: string;
    password?: string;
    uris?: Array<{ uri?: string }>;
  };
  fields?: BwCustomField[];
}

/**
 * Bitwarden CLI (`bw`) VaultProvider adapter.
 * Zero-plaintext argv: sends base64-encoded item JSON via stdin (`bw create item` / `bw edit item <id>`)
 * and passes session key via environment variable (`BW_SESSION`), never CLI flags.
 */
export class BitwardenCliVault implements VaultProvider {
  private readonly bin: string;
  private readonly prefix: string;
  private readonly sessionEnv: string;

  constructor(cfg: KurokoVaultConfig['bitwarden']) {
    this.bin = cfg.bin || 'bw';
    this.prefix = cfg.item_prefix || 'kuroko::';
    this.sessionEnv = cfg.session_env || 'BW_SESSION';
  }

  private async runBw(args: string[], stdin?: string): Promise<string> {
    const env: NodeJS.ProcessEnv = { ...process.env };
    const sessionVal = process.env[this.sessionEnv];
    if (sessionVal) {
      env.BW_SESSION = sessionVal;
    }
    const res = await execCliCommand(this.bin, ['--nointeraction', ...args], { stdin, env });
    if (res.code !== 0) {
      const msg = (res.stderr || res.stdout).trim() || `exit code ${res.code}`;
      throw new Error(`Bitwarden CLI (${this.bin}) failed: ${msg}`);
    }
    return res.stdout;
  }

  private toItemName(key: string): string {
    return `${this.prefix}${key}`;
  }

  private fromItemName(name: string): string | null {
    if (!name.startsWith(this.prefix)) return null;
    return name.slice(this.prefix.length);
  }

  private async listRawItems(searchTerm?: string): Promise<BwItem[]> {
    const out = await this.runBw(['list', 'items', '--search', searchTerm ?? this.prefix]);
    const trimmed = out.trim();
    if (!trimmed) return [];
    const parsed = JSON.parse(trimmed) as BwItem[];
    return Array.isArray(parsed) ? parsed.filter((i) => i.name?.startsWith(this.prefix)) : [];
  }

  private toMeta(item: BwItem): SecretMetadata {
    const key = this.fromItemName(item.name) ?? item.name;
    const fieldMap = new Map<string, string>();
    for (const f of item.fields ?? []) {
      fieldMap.set(f.name, f.value);
    }
    const pw = item.login?.password ?? '';
    return {
      key,
      site: fieldMap.get('kuroko_site') || item.login?.uris?.[0]?.uri,
      field: fieldMap.get('kuroko_field'),
      createdAt: item.creationDate ?? new Date().toISOString(),
      updatedAt: item.revisionDate ?? new Date().toISOString(),
      length: Number(fieldMap.get('kuroko_len') || pw.length || 0),
      mask: fieldMap.get('kuroko_mask') || (pw ? summarizeSecretMask(pw) : '[bitwarden]'),
    };
  }

  async listMeta(): Promise<SecretMetadata[]> {
    const items = await this.listRawItems();
    return items.map((i) => this.toMeta(i)).sort((a, b) => a.key.localeCompare(b.key));
  }

  async hasSecret(key: string): Promise<boolean> {
    const norm = normalizeSecretKeyName(key);
    const items = await this.listRawItems(this.toItemName(norm));
    return items.some((i) => i.name === this.toItemName(norm));
  }

  async setSecret(
    key: string,
    value: string,
    meta?: { site?: string; field?: string },
  ): Promise<SecretMetadata> {
    const norm = normalizeSecretKeyName(key);
    if (!value) throw new Error(`Refusing to store empty secret for key "${norm}".`);

    const itemName = this.toItemName(norm);
    const mask = summarizeSecretMask(value);
    const fields: BwCustomField[] = [
      { name: 'kuroko_mask', value: mask, type: 0 },
      { name: 'kuroko_len', value: String(value.length), type: 0 },
    ];
    if (meta?.site) fields.push({ name: 'kuroko_site', value: meta.site, type: 0 });
    if (meta?.field) fields.push({ name: 'kuroko_field', value: meta.field, type: 0 });

    const existing = (await this.listRawItems(itemName)).find((i) => i.name === itemName);
    const payload: Omit<BwItem, 'id'> & { id?: string } = {
      ...(existing ? { id: existing.id } : {}),
      type: 1,
      name: itemName,
      login: {
        username: meta?.field === 'user' ? value : existing?.login?.username ?? '',
        password: value,
        uris: meta?.site ? [{ uri: meta.site }] : existing?.login?.uris ?? [],
      },
      fields,
    };

    const encodedStdin = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
    const out = existing
      ? await this.runBw(['edit', 'item', existing.id], encodedStdin)
      : await this.runBw(['create', 'item'], encodedStdin);

    const saved = (out.trim() ? JSON.parse(out) : payload) as BwItem;
    return this.toMeta(saved);
  }

  async deleteSecret(key: string): Promise<boolean> {
    const norm = normalizeSecretKeyName(key);
    const itemName = this.toItemName(norm);
    const existing = (await this.listRawItems(itemName)).find((i) => i.name === itemName);
    if (!existing) return false;
    await this.runBw(['delete', 'item', existing.id]);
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
    const itemName = this.toItemName(norm);
    const existing = (await this.listRawItems(itemName)).find((i) => i.name === itemName);
    return existing?.login?.password ?? null;
  }

  async healthCheck(): Promise<VaultHealth> {
    try {
      const out = await this.runBw(['status']);
      const st = JSON.parse(out) as { status?: string; userEmail?: string };
      const unlocked = st.status === 'unlocked';
      return {
        ok: unlocked,
        backend: 'bitwarden-cli',
        detail: unlocked
          ? `Bitwarden unlocked (${st.userEmail ?? 'user'}, prefix="${this.prefix}")`
          : `Bitwarden status="${st.status ?? 'unknown'}". Run "bw unlock" and export ${this.sessionEnv}.`,
      };
    } catch (err) {
      return {
        ok: false,
        backend: 'bitwarden-cli',
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }
}
