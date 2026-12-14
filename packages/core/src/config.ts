import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import type { KurokoPaths } from './paths.js';

export type BrowserMode = 'parked' | 'headless';
export type BrowserEnginePreference = 'auto' | 'chromium' | 'lightpanda';
export type PermissionMode = 'standard' | 'yolo';
export type VaultProviderType =
  | 'os-keychain'
  | 'file-key'
  | 'memory'
  | '1password-cli'
  | 'bitwarden-cli';
export type MailProviderType = 'none' | 'imap' | 'gmail' | 'outlook' | 'local-dir';

export interface KurokoPermissionsConfig {
  mode: PermissionMode;
  yolo_bypass_policy: boolean;
  /** Global Kill-Switch: when true, all agent-facing browser/API/account operations are paused immediately. */
  agent_paused?: boolean;
  /** When true, require a valid KUROKO_AGENT_TOKEN even if zero agents are registered. */
  require_agent_token?: boolean;
  /** Default timeout for synchronous approval queue waits (e.g. "120s"). */
  approval_timeout?: string;
}

export interface KurokoVaultConfig {
  provider: VaultProviderType;
  onepassword: {
    bin: string;
    vault: string;
    account?: string;
    tag: string;
  };
  bitwarden: {
    bin: string;
    item_prefix: string;
    session_env: string;
  };
}

export interface KurokoMailConfig {
  provider: MailProviderType;
  imap: {
    host: string;
    port: number;
    tls: boolean;
    username: string;
    password_vault_key: string;
    mailbox: string;
  };
  gmail: {
    client_id: string;
    client_secret_vault_key: string;
    token_vault_key: string;
    scope: string;
    auth_base_url?: string;
    token_url?: string;
    api_base_url?: string;
  };
  outlook: {
    client_id: string;
    tenant: string;
    token_vault_key: string;
    scope: string;
    auth_base_url?: string;
    token_url?: string;
    api_base_url?: string;
  };
  local_dir?: string;
}

export interface KurokoConfig {
  permissions: KurokoPermissionsConfig;
  browser: {
    mode: BrowserMode;
    engine?: BrowserEnginePreference;
    executable: string;
    lightpanda_executable?: string;
    default_profile: string;
    mute_audio: boolean;
    ai_lite_mode?: boolean;
    stealth?: boolean;
    session_ttl?: string;
    idle_sleep_after: string;
    auto_focus_on_blocker: boolean;
    auto_hide_after_human: boolean;
    theme_color: string;
    watch_ttl: string;
  };
  host_bridge: {
    chrome_profile_path: string;
    chrome_profile_name: string;
    firefox_profile_path: string;
    history_max_days: number;
    strip_query_params: string[];
  };
  vault: KurokoVaultConfig;
  mail: KurokoMailConfig;
}

export const DEFAULT_CONFIG: KurokoConfig = {
  permissions: {
    mode: 'standard',
    yolo_bypass_policy: true,
    agent_paused: false,
    require_agent_token: false,
    approval_timeout: '120s',
  },
  browser: {
    mode: 'parked',
    engine: 'auto',
    executable: 'auto',
    lightpanda_executable: 'auto',
    default_profile: 'sandbox',
    mute_audio: true,
    ai_lite_mode: true,
    stealth: true,
    session_ttl: '30m',
    idle_sleep_after: '15m',
    auto_focus_on_blocker: false,
    auto_hide_after_human: true,
    theme_color: '#4c1d95',
    watch_ttl: '10m',
  },
  host_bridge: {
    chrome_profile_path: 'auto',
    chrome_profile_name: 'Default',
    firefox_profile_path: 'auto',
    history_max_days: 30,
    strip_query_params: [
      'token',
      'code',
      'key',
      'secret',
      'sig',
      'access_token',
      'id_token',
      'apikey',
      'api_key',
      'auth',
      'password',
      'session',
    ],
  },
  vault: {
    provider: 'os-keychain',
    onepassword: {
      bin: 'op',
      vault: 'kuroko',
      account: '',
      tag: 'kuroko',
    },
    bitwarden: {
      bin: 'bw',
      item_prefix: 'kuroko::',
      session_env: 'BW_SESSION',
    },
  },
  mail: {
    provider: 'none',
    imap: {
      host: '',
      port: 993,
      tls: true,
      username: '',
      password_vault_key: 'MAIL_IMAP_PASSWORD',
      mailbox: 'INBOX',
    },
    gmail: {
      client_id: '',
      client_secret_vault_key: 'GMAIL_CLIENT_SECRET',
      token_vault_key: 'GMAIL_OAUTH_TOKENS',
      scope: 'https://www.googleapis.com/auth/gmail.readonly',
    },
    outlook: {
      client_id: '',
      tenant: 'common',
      token_vault_key: 'OUTLOOK_OAUTH_TOKENS',
      scope: 'offline_access https://graph.microsoft.com/Mail.Read',
    },
  },
};

export function parseDurationMs(input: string | number): number {
  if (typeof input === 'number') return input;
  const trimmed = input.trim().toLowerCase();
  const match = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?$/.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid duration format: "${input}". Expected e.g. "15m", "30s", "2h".`);
  }
  const value = Number(match[1]);
  const unit = match[2] ?? 'ms';
  switch (unit) {
    case 'ms':
      return Math.round(value);
    case 's':
      return Math.round(value * 1000);
    case 'm':
      return Math.round(value * 60 * 1000);
    case 'h':
      return Math.round(value * 60 * 60 * 1000);
    case 'd':
      return Math.round(value * 24 * 60 * 60 * 1000);
    default:
      throw new Error(`Unknown duration unit: ${unit}`);
  }
}

export function loadConfig(paths: KurokoPaths): KurokoConfig {
  if (!fs.existsSync(paths.configFile)) {
    return structuredClone(DEFAULT_CONFIG);
  }
  const raw = fs.readFileSync(paths.configFile, 'utf8');
  const parsed = (YAML.parse(raw) ?? {}) as Partial<KurokoConfig>;
  return {
    permissions: {
      ...DEFAULT_CONFIG.permissions,
      ...(parsed.permissions ?? {}),
    },
    browser: {
      ...DEFAULT_CONFIG.browser,
      ...(parsed.browser ?? {}),
    },
    host_bridge: {
      ...DEFAULT_CONFIG.host_bridge,
      ...(parsed.host_bridge ?? {}),
    },
    vault: {
      provider: parsed.vault?.provider ?? DEFAULT_CONFIG.vault.provider,
      onepassword: {
        ...DEFAULT_CONFIG.vault.onepassword,
        ...(parsed.vault?.onepassword ?? {}),
      },
      bitwarden: {
        ...DEFAULT_CONFIG.vault.bitwarden,
        ...(parsed.vault?.bitwarden ?? {}),
      },
    },
    mail: {
      provider: parsed.mail?.provider ?? DEFAULT_CONFIG.mail.provider,
      local_dir: parsed.mail?.local_dir ?? DEFAULT_CONFIG.mail.local_dir,
      imap: {
        ...DEFAULT_CONFIG.mail.imap,
        ...(parsed.mail?.imap ?? {}),
      },
      gmail: {
        ...DEFAULT_CONFIG.mail.gmail,
        ...(parsed.mail?.gmail ?? {}),
      },
      outlook: {
        ...DEFAULT_CONFIG.mail.outlook,
        ...(parsed.mail?.outlook ?? {}),
      },
    },
  };
}

export function saveConfig(paths: KurokoPaths, config: KurokoConfig): void {
  fs.mkdirSync(path.dirname(paths.configFile), { recursive: true, mode: 0o700 });
  const content = `# kuroko runtime configuration\n${YAML.stringify(config)}`;
  fs.writeFileSync(paths.configFile, content, { encoding: 'utf8', mode: 0o600 });
}

export function ensureDefaultConfig(paths: KurokoPaths): boolean {
  if (fs.existsSync(paths.configFile)) return false;
  saveConfig(paths, DEFAULT_CONFIG);
  return true;
}
