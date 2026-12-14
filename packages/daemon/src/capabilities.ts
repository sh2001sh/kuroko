import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AccountManager,
  ContextManager,
  resolveEffectiveAccountPermission,
  type AccountPermissionLevel,
  type AccountRecord,
  type BrowserEnginePreference,
  type KurokoConfig,
  type KurokoPaths,
  type ResolvedCallerIdentity,
} from '@kuroko/core';
import type { ConnectorRegistry } from '@kuroko/connectors';
import type { VaultProvider } from '@kuroko/vault';

export interface EnrichedAccountCapability {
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
  sessionVerifiedAt?: string;
  hasPassword: boolean;
  hasTotp: boolean;
  hasApiKey: boolean;
  apiPluginInstalled: boolean;
  apiActions: Array<{ name: string; risk: 'read' | 'act'; summary: string }>;
  notes?: string;
}

export interface CapabilitiesSnapshot {
  agentPaused: boolean;
  permissionMode: 'standard' | 'yolo';
  caller?: {
    agentId: string;
    isRegistered: boolean;
    isAnonymous: boolean;
    isDefaultLocal: boolean;
    paused: boolean;
  };
  engines?: {
    defaultEngine: BrowserEnginePreference;
    aiLiteMode: boolean;
    stealth: boolean;
    lightpandaAvailable: boolean;
  };
  activeLeases?: number;
  accounts: EnrichedAccountCapability[];
  mailOtp: {
    enabled: boolean;
    provider: string;
  };
  mountedContexts: string[];
  standalonePlugins: Array<{
    name: string;
    summary: string;
    actions: string[];
  }>;
}

export interface HarnessStatus {
  id: string;
  name: string;
  rootDir: string;
  skillPath: string;
  detected: boolean;
  skillInstalled: boolean;
}

function findRepoSkillMd(): string | null {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '../skills/SKILL.md'),
    path.resolve(here, '../../../skills/SKILL.md'),
    path.resolve(here, '../../skills/SKILL.md'),
    path.resolve(process.cwd(), 'skills/SKILL.md'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

export function inspectHarnessInstallations(): HarnessStatus[] {
  const home = os.homedir();
  const targets = [
    { id: 'claude', name: 'Claude Code', rootDir: path.join(home, '.claude') },
    { id: 'codex', name: 'OpenAI Codex', rootDir: path.join(home, '.codex') },
    { id: 'dsh', name: 'DeepSeek Harness', rootDir: path.join(home, '.dsh') },
    { id: 'agents', name: 'Universal Agent Skills', rootDir: path.join(home, '.agents') },
  ];
  return targets.map((t) => {
    const skillPath = path.join(t.rootDir, 'skills', 'kuroko', 'SKILL.md');
    return {
      ...t,
      skillPath,
      detected: fs.existsSync(t.rootDir),
      skillInstalled: fs.existsSync(skillPath),
    };
  });
}

export function syncSkillToHarnesses(options?: { createIfMissing?: string[] }): {
  synced: string[];
  skipped: string[];
  sourceFound: boolean;
} {
  const src = findRepoSkillMd();
  if (!src) {
    return { synced: [], skipped: [], sourceFound: false };
  }
  const createSet = new Set(options?.createIfMissing ?? []);
  const statuses = inspectHarnessInstallations();
  const synced: string[] = [];
  const skipped: string[] = [];
  for (const s of statuses) {
    if (s.detected || createSet.has(s.id)) {
      fs.mkdirSync(path.dirname(s.skillPath), { recursive: true });
      fs.copyFileSync(src, s.skillPath);
      synced.push(s.skillPath);
    } else {
      skipped.push(s.name);
    }
  }
  return { synced, skipped, sourceFound: true };
}

export async function enrichAccount(
  acct: AccountRecord,
  vaultKeys: Set<string>,
  connectors: ConnectorRegistry,
): Promise<EnrichedAccountCapability> {
  const spec = acct.pluginName ? connectors.spec(acct.pluginName) : null;
  const apiKeyRef = acct.vaultKeys.apiKey;
  const pwRef = acct.vaultKeys.password;
  const totpRef = acct.vaultKeys.totp;
  return {
    id: acct.id,
    provider: acct.provider,
    label: acct.label,
    domain: acct.domain,
    loginUrl: acct.loginUrl,
    consoleUrl: acct.consoleUrl,
    username: acct.username,
    permission: acct.permission,
    profile: acct.profile,
    pluginName: acct.pluginName,
    sessionVerifiedAt: acct.sessionVerifiedAt,
    hasPassword: Boolean(pwRef && vaultKeys.has(pwRef)),
    hasTotp: Boolean(totpRef && vaultKeys.has(totpRef)),
    hasApiKey: Boolean(apiKeyRef && vaultKeys.has(apiKeyRef)),
    apiPluginInstalled: Boolean(spec),
    apiActions: spec
      ? spec.actions.map((a) => ({ name: a.name, risk: a.risk, summary: a.summary }))
      : [],
    notes: acct.notes,
  };
}

export async function buildCapabilitiesSnapshot(options: {
  paths: KurokoPaths;
  config: KurokoConfig;
  accounts: AccountManager;
  contexts: ContextManager;
  vault: VaultProvider;
  connectors: ConnectorRegistry;
  caller?: ResolvedCallerIdentity;
  lightpandaAvailable?: boolean;
  activeLeases?: number;
  cwd?: string;
  includePaused?: boolean;
}): Promise<CapabilitiesSnapshot> {
  const { config, accounts, contexts, vault, connectors, caller, cwd, includePaused } = options;
  const vaultMeta = await vault.listMeta();
  const vaultKeySet = new Set(vaultMeta.map((m) => m.key));

  const allAccounts = accounts.list();
  const enriched: EnrichedAccountCapability[] = [];
  const linkedPluginNames = new Set<string>();
  for (const a of allAccounts) {
    const effPerm = caller
      ? resolveEffectiveAccountPermission({
          globalPaused: Boolean(config.permissions.agent_paused),
          caller,
          account: a,
        })
      : a.permission;
    if (!includePaused && effPerm === 'paused') continue;
    if (a.pluginName) linkedPluginNames.add(a.pluginName);
    const item = await enrichAccount(a, vaultKeySet, connectors);
    item.permission = effPerm;
    enriched.push(item);
  }

  const effCtx = contexts.resolveEffectiveState(config.browser.default_profile, cwd);
  const mailProvider = process.env.KUROKO_MAIL_DIR ? 'local-dir' : config.mail.provider;

  const standalonePlugins = connectors
    .catalog()
    .filter((c) => !linkedPluginNames.has(c.name))
    .map((c) => ({ name: c.name, summary: c.summary, actions: c.actions }));

  return {
    agentPaused: Boolean(config.permissions.agent_paused),
    permissionMode: config.permissions.mode,
    caller: caller
      ? {
          agentId: caller.agentId,
          isRegistered: caller.isRegistered,
          isAnonymous: caller.isAnonymous,
          isDefaultLocal: caller.isDefaultLocal,
          paused: Boolean(caller.agent?.paused),
        }
      : undefined,
    engines: {
      defaultEngine: config.browser.engine ?? 'auto',
      aiLiteMode: config.browser.ai_lite_mode ?? true,
      stealth: config.browser.stealth ?? true,
      lightpandaAvailable: Boolean(options.lightpandaAvailable),
    },
    activeLeases: options.activeLeases,
    accounts: enriched,
    mailOtp: {
      enabled: mailProvider !== 'none',
      provider: mailProvider,
    },
    mountedContexts: effCtx.mounted.map((m) => m.name),
    standalonePlugins,
  };
}
