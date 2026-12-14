import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AgentManager,
  ContextManager,
  ensureDefaultConfig,
  ensureDefaultPolicy,
  ensureKurokoDirs,
  loadConfig,
  loadPolicy,
  saveConfig,
  type KurokoPaths,
  type PermissionMode,
} from '@kuroko/core';
import { detectBrowserExecutable, LightpandaEngineAdapter } from '@kuroko/daemon';
import {
  loadNodeSqlite,
  resolveHostChromeProfile,
  resolveHostFirefoxProfile,
} from '@kuroko/host-bridge';
import { createVaultProvider, getPolicyLockStatus } from '@kuroko/vault';
import { isDaemonRunning } from './ipc-client.js';

export const CLAUDE_PERMISSION_SNIPPET = {
  permissions: {
    allow: [
      'Bash(kuroko capabilities*)',
      'Bash(kuroko account list*)',
      'Bash(kuroko get *)',
      'Bash(kuroko read *)',
      'Bash(kuroko session list*)',
      'Bash(kuroko session snap*)',
      'Bash(kuroko session read*)',
      'Bash(kuroko webmcp list*)',
      'Bash(kuroko distill list*)',
      'Bash(kuroko approvals*)',
    ],
    deny: [
      'Read(.env)',
      'Read(.env.*)',
      'Edit(~/.kuroko/policy.yaml)',
      'Write(~/.kuroko/policy.yaml)',
      'Edit(~/.kuroko/config.yaml)',
      'Write(~/.kuroko/config.yaml)',
      'Edit(~/.kuroko/agents.json)',
      'Write(~/.kuroko/agents.json)',
      'Read(~/.kuroko/vault.enc.json)',
      'Read(~/.kuroko/.vault-master.key)',
    ],
  },
};

export const CLAUDE_YOLO_PERMISSION_SNIPPET = {
  permissions: {
    allow: ['Bash(kuroko *)'],
    deny: [
      'Read(.env)',
      'Read(.env.*)',
      'Read(~/.kuroko/vault.enc.json)',
      'Read(~/.kuroko/.vault-master.key)',
    ],
  },
};

function findRepoSkillMd(): string | null {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(currentDir, '../skills/SKILL.md'),
    path.resolve(currentDir, '../../../skills/SKILL.md'),
    path.resolve(currentDir, '../../skills/SKILL.md'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

export interface InitReport {
  home: string;
  permissionMode: PermissionMode;
  createdConfig: boolean;
  createdPolicy: boolean;
  createdStarterContexts: string[];
  detectedBrowser: string | null;
  installedSkills: string[];
  claudePermissionsSnippet: typeof CLAUDE_PERMISSION_SNIPPET | typeof CLAUDE_YOLO_PERMISSION_SNIPPET;
  claudeYoloPermissionsSnippet: typeof CLAUDE_YOLO_PERMISSION_SNIPPET;
}

export function runInit(
  paths: KurokoPaths,
  options: { installSkills?: boolean; yolo?: boolean } = {},
): InitReport {
  ensureKurokoDirs(paths);
  const createdConfig = ensureDefaultConfig(paths);
  const createdPolicy = ensureDefaultPolicy(paths);

  if (options.yolo) {
    const cfg = loadConfig(paths);
    cfg.permissions.mode = 'yolo';
    cfg.permissions.yolo_bypass_policy = true;
    saveConfig(paths, cfg);
  }

  const createdStarterContexts: string[] = [];
  const profileMdPath = path.join(paths.contextsDir, 'profile.md');
  if (!fs.existsSync(profileMdPath)) {
    fs.writeFileSync(
      profileMdPath,
      [
        '# Developer Profile',
        '',
        '- Preferred language: TypeScript',
        '- Timezone: Local',
        '- Notes: Edit ~/.kuroko/contexts/profile.md to share non-secret preferences with your coding harness.',
        '',
      ].join('\n'),
      { encoding: 'utf8', mode: 0o600 },
    );
    createdStarterContexts.push('profile');
  }

  const accountsYamlPath = path.join(paths.contextsDir, 'accounts-sandbox.yaml');
  if (!fs.existsSync(accountsYamlPath)) {
    fs.writeFileSync(
      accountsYamlPath,
      [
        '# Non-secret sandbox account aliases for AI-assisted signups (NEVER put passwords or API keys here)',
        'email: "your-ai-sandbox@example.com"',
        'display_name: "Dev Sandbox"',
        'preferred_sso: "google"',
        '',
      ].join('\n'),
      { encoding: 'utf8', mode: 0o600 },
    );
    createdStarterContexts.push('accounts-sandbox');
  }

  const ctxMgr = new ContextManager(paths);
  if (createdStarterContexts.includes('profile')) {
    ctxMgr.mount('profile');
  }

  const config = loadConfig(paths);
  let detectedBrowser: string | null = null;
  try {
    const det = detectBrowserExecutable(paths, config);
    detectedBrowser = det ? `${det.name} (${det.executablePath})` : null;
  } catch {
    detectedBrowser = null;
  }

  const shouldInstallSkills =
    options.installSkills ?? process.env.KUROKO_SKIP_SKILL_INSTALL !== '1';
  const installedSkills: string[] = [];
  const skillSrc = shouldInstallSkills ? findRepoSkillMd() : null;
  if (skillSrc) {
    const home = os.homedir();
    const targets = [
      { root: path.join(home, '.claude'), dest: path.join(home, '.claude', 'skills', 'kuroko', 'SKILL.md') },
      { root: path.join(home, '.codex'), dest: path.join(home, '.codex', 'skills', 'kuroko', 'SKILL.md') },
      { root: path.join(home, '.dsh'), dest: path.join(home, '.dsh', 'skills', 'kuroko', 'SKILL.md') },
      { root: path.join(home, '.agents'), dest: path.join(home, '.agents', 'skills', 'kuroko', 'SKILL.md') },
    ];
    for (const t of targets) {
      if (fs.existsSync(t.root)) {
        fs.mkdirSync(path.dirname(t.dest), { recursive: true });
        fs.copyFileSync(skillSrc, t.dest);
        installedSkills.push(t.dest);
      }
    }
  }

  const permissionMode = config.permissions.mode;
  return {
    home: paths.home,
    permissionMode,
    createdConfig,
    createdPolicy,
    createdStarterContexts,
    detectedBrowser,
    installedSkills,
    claudePermissionsSnippet:
      permissionMode === 'yolo' ? CLAUDE_YOLO_PERMISSION_SNIPPET : CLAUDE_PERMISSION_SNIPPET,
    claudeYoloPermissionsSnippet: CLAUDE_YOLO_PERMISSION_SNIPPET,
  };
}

export interface DoctorCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export async function runDoctor(paths: KurokoPaths): Promise<{ ok: boolean; checks: DoctorCheck[] }> {
  const checks: DoctorCheck[] = [];

  // 1. Node runtime + sqlite
  const major = Number(process.versions.node.split('.')[0]);
  let sqliteOk = false;
  try {
    await loadNodeSqlite();
    sqliteOk = true;
  } catch {
    sqliteOk = false;
  }
  checks.push({
    name: 'runtime',
    ok: major >= 22 && sqliteOk,
    detail: `Node.js ${process.version}, node:sqlite=${sqliteOk ? 'available' : 'missing'}, WebSocket=${typeof WebSocket}`,
  });

  // 2. Config, policy & lock status
  let config;
  try {
    config = loadConfig(paths);
    loadPolicy(paths);
    const lock = await getPolicyLockStatus(paths, config);
    checks.push({
      name: 'config_policy',
      ok: !lock.locked || lock.valid,
      detail: `Home=${paths.home} (mode=${config.permissions.mode}, policy_lock=${lock.locked ? (lock.valid ? `locked:${lock.backend}` : 'TAMPERED') : 'unlocked'})`,
    });
  } catch (err) {
    checks.push({
      name: 'config_policy',
      ok: false,
      detail: err instanceof Error ? err.message : String(err),
    });
    return { ok: false, checks };
  }

  // 3. Isolated browser engines (Chromium + optional Lightpanda)
  try {
    const browser = detectBrowserExecutable(paths, config);
    checks.push({
      name: 'browser',
      ok: Boolean(browser),
      detail: browser
        ? `${browser.name} [${browser.source}] at ${browser.executablePath} (engine=${config.browser.engine}, ai_lite=${config.browser.ai_lite_mode}, stealth=${config.browser.stealth})`
        : 'No Chromium-based browser found (run "kuroko browser install" or set browser.executable in config.yaml)',
    });
  } catch (err) {
    checks.push({
      name: 'browser',
      ok: false,
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  const lpAdapter = new LightpandaEngineAdapter();
  const lpAvail = lpAdapter.detect(paths, config);
  checks.push({
    name: 'lightpanda',
    ok: lpAvail.available,
    detail: lpAvail.detail,
  });

  // 3b. Multi-Agent registry status
  const agentsMgr = new AgentManager(paths);
  const registeredAgents = agentsMgr.listPublic();
  checks.push({
    name: 'agents',
    ok: true,
    detail:
      registeredAgents.length === 0
        ? `0 registered agents (adaptive single-user mode: default-local; require_agent_token=${config.permissions.require_agent_token})`
        : `${registeredAgents.length} registered agent(s): ${registeredAgents.map((a) => `${a.id}[${a.paused ? 'paused' : a.defaultPermission}]`).join(', ')}`,
  });

  // 4. Vault health
  const vault = createVaultProvider(paths, config);
  const vh = await vault.healthCheck();
  checks.push({
    name: 'vault',
    ok: vh.ok,
    detail: `[${vh.backend}] ${vh.detail}`,
  });

  // 5. Host Chrome & Firefox bridges
  const hostProfile = resolveHostChromeProfile(config);
  checks.push({
    name: 'host_bridge',
    ok: Boolean(hostProfile),
    detail: hostProfile
      ? `${hostProfile.browser} (${hostProfile.displayName}) at ${hostProfile.profilePath}`
      : 'No host Chrome/Edge/Brave profile detected (optional)',
  });

  const ffProfile = resolveHostFirefoxProfile(config);
  checks.push({
    name: 'firefox_bridge',
    ok: Boolean(ffProfile),
    detail: ffProfile
      ? `${ffProfile.browser} (${ffProfile.displayName}) at ${ffProfile.profilePath}`
      : 'No host Firefox/Zen/LibreWolf profile detected (optional)',
  });

  // 6. Mail provider status
  const mailProvider = process.env.KUROKO_MAIL_DIR ? 'local-dir' : config.mail.provider;
  let mailDetail =
    'Not configured (optional; run "kuroko mail setup imap", "kuroko mail auth gmail", or "kuroko mail auth outlook")';
  let mailOk = true;
  if (mailProvider === 'imap') {
    const hasPw = await vault.hasSecret(config.mail.imap.password_vault_key);
    mailOk = Boolean(config.mail.imap.host && config.mail.imap.username && hasPw);
    mailDetail = `IMAP (${config.mail.imap.username}@${config.mail.imap.host}:${config.mail.imap.port}, password=${hasPw ? 'vault-ready' : 'missing'})`;
  } else if (mailProvider === 'gmail') {
    const hasTok = await vault.hasSecret(config.mail.gmail.token_vault_key);
    mailOk = Boolean(config.mail.gmail.client_id && hasTok);
    mailDetail = `Gmail OAuth (client_id=${config.mail.gmail.client_id ? 'set' : 'missing'}, tokens=${hasTok ? 'vault-ready' : 'missing'})`;
  } else if (mailProvider === 'outlook') {
    const hasTok = await vault.hasSecret(config.mail.outlook.token_vault_key);
    mailOk = Boolean(config.mail.outlook.client_id && hasTok);
    mailDetail = `Outlook OAuth (tenant=${config.mail.outlook.tenant}, client_id=${config.mail.outlook.client_id ? 'set' : 'missing'}, tokens=${hasTok ? 'vault-ready' : 'missing'})`;
  } else if (mailProvider === 'local-dir') {
    mailDetail = `local-dir (${process.env.KUROKO_MAIL_DIR || config.mail.local_dir || 'unset'})`;
  }
  checks.push({
    name: 'mail',
    ok: mailOk,
    detail: mailDetail,
  });

  // 7. Daemon status
  const running = await isDaemonRunning(paths);
  checks.push({
    name: 'daemon',
    ok: true,
    detail: running
      ? `Running on ${paths.socketPath}`
      : `Not running (lazy-starts automatically on first command; socket=${paths.socketPath})`,
  });

  return {
    ok: checks.every(
      (c) =>
        c.ok ||
        c.name === 'lightpanda' ||
        c.name === 'host_bridge' ||
        c.name === 'firefox_bridge' ||
        c.name === 'mail',
    ),
    checks,
  };
}
