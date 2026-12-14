import fs from 'node:fs';
import path from 'node:path';
import type { KurokoPaths } from './paths.js';

export type AccountPermissionLevel = 'autonomous' | 'require-approval' | 'read-only' | 'paused';

export interface AccountVaultRefs {
  username?: string;
  password?: string;
  totp?: string;
  apiKey?: string;
}

export interface AccountRecord {
  id: string;
  provider: string;
  label: string;
  domain: string;
  loginUrl: string;
  consoleUrl: string;
  username?: string;
  permission: AccountPermissionLevel;
  profile: string;
  pluginName?: string;
  vaultKeys: AccountVaultRefs;
  sessionVerifiedAt?: string;
  notes?: string;
  createdAt: string;
  updatedAt: string;
}

export interface AccountPreset {
  provider: string;
  label: string;
  domain: string;
  loginUrl: string;
  consoleUrl: string;
  pluginName?: string;
  defaultApiKeyName?: string;
  category: string;
}

export const ACCOUNT_PRESETS: AccountPreset[] = [
  {
    provider: 'github',
    label: 'GitHub',
    domain: 'github.com',
    loginUrl: 'https://github.com/login',
    consoleUrl: 'https://github.com',
    pluginName: 'github-api',
    defaultApiKeyName: 'GITHUB_TOKEN',
    category: 'devtools',
  },
  {
    provider: 'cloudflare',
    label: 'Cloudflare',
    domain: 'dash.cloudflare.com',
    loginUrl: 'https://dash.cloudflare.com/login',
    consoleUrl: 'https://dash.cloudflare.com',
    pluginName: 'cloudflare-api',
    defaultApiKeyName: 'CLOUDFLARE_API_TOKEN',
    category: 'cloud',
  },
  {
    provider: 'vercel',
    label: 'Vercel',
    domain: 'vercel.com',
    loginUrl: 'https://vercel.com/login',
    consoleUrl: 'https://vercel.com/dashboard',
    pluginName: 'vercel-api',
    defaultApiKeyName: 'VERCEL_TOKEN',
    category: 'hosting',
  },
  {
    provider: 'resend',
    label: 'Resend',
    domain: 'resend.com',
    loginUrl: 'https://resend.com/login',
    consoleUrl: 'https://resend.com/api-keys',
    pluginName: 'resend-api',
    defaultApiKeyName: 'RESEND_API_KEY',
    category: 'email',
  },
  {
    provider: 'stripe',
    label: 'Stripe',
    domain: 'dashboard.stripe.com',
    loginUrl: 'https://dashboard.stripe.com/login',
    consoleUrl: 'https://dashboard.stripe.com',
    pluginName: 'stripe-api',
    defaultApiKeyName: 'STRIPE_API_KEY',
    category: 'payments',
  },
  {
    provider: 'openai',
    label: 'OpenAI Platform',
    domain: 'platform.openai.com',
    loginUrl: 'https://platform.openai.com/login',
    consoleUrl: 'https://platform.openai.com/api-keys',
    pluginName: 'openai-api',
    defaultApiKeyName: 'OPENAI_API_KEY',
    category: 'ai',
  },
  {
    provider: 'linear',
    label: 'Linear',
    domain: 'linear.app',
    loginUrl: 'https://linear.app/login',
    consoleUrl: 'https://linear.app',
    pluginName: 'linear-api',
    defaultApiKeyName: 'LINEAR_API_KEY',
    category: 'productivity',
  },
  {
    provider: 'slack',
    label: 'Slack',
    domain: 'app.slack.com',
    loginUrl: 'https://slack.com/signin',
    consoleUrl: 'https://app.slack.com',
    pluginName: 'slack-api',
    defaultApiKeyName: 'SLACK_BOT_TOKEN',
    category: 'messaging',
  },
];

export function findAccountPreset(query: string): AccountPreset | undefined {
  const q = query.trim().toLowerCase();
  return ACCOUNT_PRESETS.find(
    (p) =>
      p.provider === q ||
      p.pluginName === q ||
      p.domain === q ||
      p.label.toLowerCase() === q,
  );
}

export function normalizeAccountId(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!cleaned || cleaned.length > 40) {
    throw new Error(`Invalid account ID "${raw}". Use 1-40 lowercase letters, digits, hyphens, or underscores.`);
  }
  return cleaned;
}

function normalizeDomain(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return '';
  try {
    if (trimmed.includes('://')) {
      return new URL(trimmed).host.toLowerCase();
    }
    return new URL(`https://${trimmed}`).host.toLowerCase();
  } catch {
    return trimmed.replace(/^https?:\/\//, '').split('/')[0] ?? trimmed;
  }
}

export interface UpsertAccountInput {
  id?: string;
  provider?: string;
  label?: string;
  domain?: string;
  loginUrl?: string;
  consoleUrl?: string;
  username?: string;
  permission?: AccountPermissionLevel;
  profile?: string;
  pluginName?: string;
  vaultKeys?: AccountVaultRefs;
  notes?: string;
  sessionVerifiedAt?: string;
}

interface AccountStoreFile {
  version: 1;
  accounts: AccountRecord[];
}

export class AccountManager {
  constructor(private readonly paths: KurokoPaths) {}

  private readStore(): AccountStoreFile {
    if (!fs.existsSync(this.paths.accountsFile)) {
      return { version: 1, accounts: [] };
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(this.paths.accountsFile, 'utf8')) as Partial<AccountStoreFile>;
      return {
        version: 1,
        accounts: Array.isArray(parsed.accounts) ? parsed.accounts : [],
      };
    } catch {
      return { version: 1, accounts: [] };
    }
  }

  private writeStore(store: AccountStoreFile): void {
    fs.mkdirSync(path.dirname(this.paths.accountsFile), { recursive: true, mode: 0o700 });
    fs.writeFileSync(this.paths.accountsFile, JSON.stringify(store, null, 2) + '\n', {
      encoding: 'utf8',
      mode: 0o600,
    });
  }

  list(): AccountRecord[] {
    return this.readStore().accounts.sort((a, b) => a.id.localeCompare(b.id));
  }

  get(id: string): AccountRecord | null {
    const q = id.trim().toLowerCase();
    return (
      this.readStore().accounts.find(
        (a) => a.id.toLowerCase() === q || a.provider.toLowerCase() === q || a.label.toLowerCase() === q,
      ) ?? null
    );
  }

  findByPlugin(pluginName: string): AccountRecord | null {
    const q = pluginName.trim().toLowerCase();
    return this.readStore().accounts.find((a) => a.pluginName?.toLowerCase() === q) ?? null;
  }

  findByProfile(profileName: string): AccountRecord | null {
    const q = profileName.trim().toLowerCase();
    return this.readStore().accounts.find((a) => a.profile.toLowerCase() === q) ?? null;
  }

  findByUrl(rawUrl: string): AccountRecord | null {
    const host = normalizeDomain(rawUrl);
    if (!host) return null;
    return (
      this.readStore().accounts.find((a) => {
        const d = normalizeDomain(a.domain);
        return d && (host === d || host.endsWith(`.${d}`) || d.endsWith(`.${host}`));
      }) ?? null
    );
  }

  upsert(input: UpsertAccountInput): AccountRecord {
    const store = this.readStore();
    const preset = findAccountPreset(input.provider || input.id || input.domain || '');
    const id = normalizeAccountId(input.id || preset?.provider || input.domain || input.label || '');
    const existingIdx = store.accounts.findIndex((a) => a.id === id);
    const existing = existingIdx >= 0 ? store.accounts[existingIdx] : undefined;

    const provider = (input.provider || existing?.provider || preset?.provider || 'custom').trim().toLowerCase();
    const domain = normalizeDomain(input.domain || existing?.domain || preset?.domain || '');
    if (!domain) {
      throw new Error(`Account "${id}" requires a domain (e.g. "github.com" or "app.example.com").`);
    }

    const consoleUrl = (input.consoleUrl || existing?.consoleUrl || preset?.consoleUrl || `https://${domain}`).trim();
    const loginUrl = (input.loginUrl || existing?.loginUrl || preset?.loginUrl || consoleUrl).trim();
    const label = (input.label || existing?.label || preset?.label || id).trim();
    const permission: AccountPermissionLevel =
      input.permission ?? existing?.permission ?? 'autonomous';
    if (
      permission !== 'autonomous' &&
      permission !== 'require-approval' &&
      permission !== 'read-only' &&
      permission !== 'paused'
    ) {
      throw new Error(
        `Invalid account permission "${String(permission)}". Expected autonomous | require-approval | read-only | paused.`,
      );
    }

    const defaultProfile = `acct-${id}`.slice(0, 48);
    const profile = (input.profile || existing?.profile || defaultProfile).trim();
    if (!/^[a-zA-Z0-9_-]{1,48}$/.test(profile)) {
      throw new Error(`Invalid browser profile name "${profile}".`);
    }

    const now = new Date().toISOString();
    const record: AccountRecord = {
      id,
      provider,
      label,
      domain,
      loginUrl,
      consoleUrl,
      username: input.username !== undefined ? (input.username.trim() || undefined) : existing?.username,
      permission,
      profile,
      pluginName:
        input.pluginName !== undefined
          ? (input.pluginName.trim() || undefined)
          : (existing?.pluginName ?? preset?.pluginName),
      vaultKeys: {
        ...(existing?.vaultKeys ?? {}),
        ...(input.vaultKeys ?? {}),
      },
      sessionVerifiedAt: input.sessionVerifiedAt ?? existing?.sessionVerifiedAt,
      notes: input.notes !== undefined ? (input.notes.trim() || undefined) : existing?.notes,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };

    if (existingIdx >= 0) {
      store.accounts[existingIdx] = record;
    } else {
      store.accounts.push(record);
    }
    this.writeStore(store);
    return record;
  }

  setPermission(id: string, permission: AccountPermissionLevel): AccountRecord {
    const existing = this.get(id);
    if (!existing) throw new Error(`Account "${id}" not found.`);
    return this.upsert({ id: existing.id, permission });
  }

  markSessionVerified(id: string): AccountRecord {
    const existing = this.get(id);
    if (!existing) throw new Error(`Account "${id}" not found.`);
    return this.upsert({ id: existing.id, sessionVerifiedAt: new Date().toISOString() });
  }

  remove(id: string): { id: string; deleted: boolean } {
    const store = this.readStore();
    const q = id.trim().toLowerCase();
    const idx = store.accounts.findIndex((a) => a.id.toLowerCase() === q);
    if (idx < 0) return { id: q, deleted: false };
    const [removed] = store.accounts.splice(idx, 1);
    this.writeStore(store);
    return { id: removed!.id, deleted: true };
  }
}
