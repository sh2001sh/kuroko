import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import {
  AuditLogger,
  ContextManager,
  getKurokoPaths,
  loadConfig,
  parseDurationMs,
  saveConfig,
  type IpcResponse,
  type KurokoPaths,
  type PermissionMode,
} from '@kuroko/core';
import { ConnectorRegistry, runGmailPkceOAuthFlow, runOutlookPkceOAuthFlow } from '@kuroko/connectors';
import {
  installChromeForTesting,
  inspectHarnessInstallations,
  listBundledNativePlugins,
  syncSkillToHarnesses,
  type CapabilitiesSnapshot,
  type CftChannel,
  type EnrichedAccountCapability,
} from '@kuroko/daemon';
import {
  createVaultProvider,
  getPolicyLockStatus,
  lockPolicy,
  parseTotpInput,
  readControlTokenFromKeychain,
  siteCredentialKey,
  unlockPolicy,
} from '@kuroko/vault';
import { getBoolFlag, getNumberFlag, getStringFlag, parseArgv } from './argv.js';
import {
  CLAUDE_PERMISSION_SNIPPET,
  CLAUDE_YOLO_PERMISSION_SNIPPET,
  runDoctor,
  runInit,
} from './init-doctor.js';
import { callDaemon, isDaemonRunning, spawnDaemonProcess } from './ipc-client.js';
import { installBundledRecipe, listBundledRecipes } from './recipes.js';
import { installPluginTarget } from './plugins.js';
import { runWithSecrets, writeEnvSecret } from './runner.js';

function printOutput(jsonMode: boolean, payload: unknown, plainText: string): void {
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  } else {
    process.stdout.write(`${plainText.replace(/\n*$/, '')}\n`);
  }
}

async function readStdinTrimmed(): Promise<string> {
  if (process.stdin.isTTY) {
    throw new Error(
      'Refusing to read secret from CLI arguments. Pipe secret via stdin, e.g.: echo "$SECRET" | kuroko vault set MY_KEY',
    );
  }
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

async function confirmInteractiveHuman(actionLabel: string): Promise<boolean> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return false;
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    const answer = await new Promise<string>((resolve) => {
      rl.question(`[kuroko control-plane] Confirm "${actionLabel}"? [y/N]: `, resolve);
    });
    const clean = answer.trim().toLowerCase();
    return clean === 'y' || clean === 'yes';
  } finally {
    rl.close();
  }
}

/**
 * Resolves a human Control-Plane admin token for privileged mutations:
 * 1. Explicit KUROKO_ADMIN_TOKEN env (human scripts / CI / test harness).
 * 2. Interactive human TTY terminal (prompts y/N unless --yes, then loads token from OS Keychain).
 * 3. Non-TTY Agent subprocesses NEVER receive a token -> daemon rejects with ADMIN_AUTH_REQUIRED.
 */
async function resolveControlPlaneAdminToken(
  paths: KurokoPaths,
  actionLabel: string,
  autoYesFlag: boolean,
  options: { allowPipedStdinHuman?: boolean } = {},
): Promise<{ authorized: boolean; adminToken?: string }> {
  const envToken = (process.env.KUROKO_ADMIN_TOKEN ?? '').trim();
  if (envToken.length >= 16) {
    return { authorized: true, adminToken: envToken };
  }
  const isHumanTty = options.allowPipedStdinHuman
    ? Boolean(process.stdout.isTTY)
    : Boolean(process.stdin.isTTY && process.stdout.isTTY);
  if (!isHumanTty) {
    return { authorized: false };
  }
  if (!autoYesFlag && process.stdin.isTTY) {
    const ok = await confirmInteractiveHuman(actionLabel);
    if (!ok) {
      throw new Error(`Aborted control-plane operation "${actionLabel}".`);
    }
  }
  const kcToken = await readControlTokenFromKeychain(paths);
  return { authorized: true, adminToken: kcToken ?? undefined };
}

function assertIpcOk(res: IpcResponse, jsonMode: boolean): void {
  if (res.ok) return;
  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else {
    process.stderr.write(`[${res.status}] ${res.error ?? 'Command failed'}\n`);
  }
  process.exitCode = 1;
}

function openUrlInHostBrowser(url: string): void {
  if (process.platform === 'darwin') {
    spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
  } else if (process.platform === 'win32') {
    spawn('cmd.exe', ['/d', '/c', 'start', '', url], {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
    }).unref();
  } else {
    spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
  }
}

const HELP_TEXT = `kuroko v1.0 — Authenticated AI-Native Browser Runtime, Zero-Plaintext Vault & Multi-Agent Control Plane

AI-Native Browser Primitives (v1.0):
  kuroko session open [url] [--account <id>] [--engine auto|chromium|lightpanda] [--ttl 15m]
  kuroko session list [--all]               List active Per-Tab Session Leases
  kuroko session snap <sess_id> [--diff|--full|--compact]  ARIA Snapshot / Incremental Delta
  kuroko session read <sess_id> [--format markdown|snapshot]
  kuroko session close <sess_id>            Release Tab Lease & close tab
  kuroko exec <sess_id> (--plan '<JSON>' | --plan-file <file> | --macro <name> [--vars '<JSON>'])
                        [--return diff|full|markdown|none] [--snap <id>] [--no-wait]
                                            Atomic declarative batch execution returning compact Delta
  kuroko read <url> [--account <id>] [--engine auto|chromium|lightpanda] [--format markdown|snapshot]
                                            Fast Markdown content extraction (zero-pixel Lightpanda or Chromium)
  kuroko webmcp list <sess_id>              Discover native WebMCP tools & synthesized HTML <form> tools
  kuroko webmcp call <sess_id> <tool> [--args '<JSON>'] [--no-wait]
  kuroko distill start <sess_id>            Start same-origin XHR/Fetch + Macro recording
  kuroko distill stop <sess_id> --name <n> [--kind api|macro]
  kuroko distill list | read <name>         Inspect pending zero-plaintext API drafts & Macros
  kuroko distill approve <name> | discard <name> | delete-macro <name>   (Human Control Plane)
  kuroko watch <sess_id> [--ttl 10m] [--open]      On-demand per-Tab visual Screencast handoff
  kuroko wait-human <sess_id> [--timeout 2m]       Wait for CAPTCHA/2FA clearance on a session

Multi-Agent Governance & Approvals:
  kuroko agent list                         List registered Agents & resolved caller identity
  kuroko agent create <id> [--label "..."] [--permission autonomous|require-approval|read-only|paused]
  kuroko agent rotate-token <id>            Rotate KUROKO_AGENT_TOKEN (SHA-256 stored)
  kuroko agent pause <id> | resume <id>     Single-Agent Kill-Switch (revokes active leases)
  kuroko agent grant <agent> <account> <autonomous|require-approval|read-only|paused|default>
  kuroko agent set-default <agent> <autonomous|require-approval|read-only|paused>
  kuroko agent revoke <id>                  Revoke Agent token & delete registration
  kuroko approvals [--all]                  List pending (or historical) HITL approval requests
  kuroko approve <id> | deny <id> [--reason "..."]  Resolve a pending Agent write approval

Accounts, Vault, Plugins & Control Plane:
  kuroko init [--login] [--yolo]            Initialize ~/.kuroko, skills & permissions
  kuroko connect [--sync]                   Inspect Harnesses (Claude/Codex/DSH/Agents) & sync SKILL.md
  kuroko capabilities [--all]               Show authorized accounts, effective permissions, engines & plugins
  kuroko account <list|add|set-perm|login|mark-logged-in|open|auto-login|remove>
  kuroko pause | resume                     Global Kill-Switch: immediately pause/resume all Agents
  kuroko doctor                             Verify Node, Chromium/Lightpanda, Agents, Vault, Mail & Daemon
  kuroko mode <standard|yolo|status>        Switch between standard guardrails and YOLO mode
  kuroko policy <lock|unlock|status>        Lock policy.yaml SHA-256 into OS Keychain
  kuroko allow <host> [--ttl 15m]           Temporarily allow a host/port in daemon memory (list | remove)
  kuroko trust [path]                       Trust a project .kuroko.yaml (SHA-256 pinned)
  kuroko daemon <start|stop|status>         Manage local kuroko-daemon
  kuroko ctx <mount|unmount|status> [...]   Manage hot-pluggable context packs (--ttl 15m)
  kuroko plugin <store|list|install|remove|create>  Manage YAML API proxy & kuroko-exec-v1 plugins
  kuroko recipe <list|install <name>>       List or install bundled site navigation recipes
  kuroko vault <list|set|totp-set|delete>   Manage sealed vault metadata (set/totp-set read stdin)
  kuroko mail <setup|auth|status> [...]     Configure IMAP, Gmail PKCE OAuth, or Outlook PKCE OAuth
  kuroko browser <install|handoff|handoff-stop>     Install Chrome for Testing or pair Chrome extension
  kuroko ui [--ttl 30m] [--no-open]         Launch local Glass-Box Dashboard & AI Control Tower
  kuroko ui-stop                            Stop active Dashboard server
  kuroko audit [--tail 20]                  View structured audit log (with agentId & sessionId)

Read-only Data & Connectors:
  kuroko get ctx <list|read <name>>
  kuroko get <chrome-history|chrome-bookmarks|firefox-history|firefox-bookmarks> [--query <q>]
  kuroko get vault list | catalog | spec <connector>
  kuroko get api <connector> <action> [--<param> <val>...]

Non-Browser Actions & Secret Execution:
  kuroko act api <connector> <action> [--<param> <val>...] [--no-wait]
  kuroko act mail-otp --from <domain> [--since 5m]
  kuroko act mail-open-link --from <domain> [--since 5m]
  kuroko act vault-capture-download --as <KEY> [--file <name>] [--keep]
  kuroko act env-write --key <KEY> [--env <ENV_NAME>] --file .env
  kuroko act ctx-save <sites/name.md> (--content "..." | --file <path>)
  kuroko run --with <KEY1,KEY2> -- <command...>

Global flags:
  --json                                    Output structured JSON
  --profile <name>                          Override active browser profile
  --version                                 Print kuroko CLI version
`;

function getCliVersion(): string {
  try {
    const pkgPath = new URL('../package.json', import.meta.url);
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
    return pkg.version ?? '1.0.0';
  } catch {
    return '1.0.0';
  }
}

export async function runCli(argv: string[]): Promise<number> {
  const parsed = parseArgv(argv);
  const { positional, flags, passthrough } = parsed;
  const jsonMode = getBoolFlag(flags, 'json');
  const cwd = process.cwd();
  const paths = getKurokoPaths();
  const profile = getStringFlag(flags, 'profile') ?? 'auto';

  const cmd = positional[0];
  if (cmd === 'version' || getBoolFlag(flags, 'version')) {
    const version = getCliVersion();
    printOutput(jsonMode, { name: 'kuroko', version }, `kuroko v${version}`);
    return 0;
  }
  if (!cmd || cmd === 'help' || getBoolFlag(flags, 'help')) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  try {
    // --- Local / Operations ---
    if (cmd === 'init') {
      const yolo = getBoolFlag(flags, 'yolo');
      const report = runInit(paths, { yolo });
      let loginDetail = '';
      if (getBoolFlag(flags, 'login')) {
        const loginUrl = getStringFlag(flags, 'login-url') ?? 'https://accounts.google.com/';
        const openRes = await callDaemon(paths, 'browser.open', { url: loginUrl, cwd, profile });
        if (openRes.ok) {
          await callDaemon(paths, 'browser.focus', { cwd, profile }).catch(() => {});
          loginDetail = `Opened isolated sandbox browser at ${loginUrl} for initial account sign-in.`;
        } else {
          loginDetail = `Could not open login page (${openRes.error ?? 'unknown error'}).`;
        }
      }
      const lines = [
        `Initialized kuroko at ${report.home}`,
        `  mode: ${report.permissionMode}${report.permissionMode === 'yolo' ? ' (YOLO direct pass-through — switch anytime via "kuroko mode standard")' : ' (standard guardrails — switch to zero-prompt via "kuroko mode yolo")'}`,
        `  config.yaml: ${report.createdConfig ? 'created' : 'existing'}`,
        `  policy.yaml: ${report.createdPolicy ? 'created' : 'existing'}`,
        `  browser: ${report.detectedBrowser ?? 'not found (run "kuroko browser install" or set browser.executable in config.yaml)'}`,
        `  skills installed: ${report.installedSkills.length > 0 ? report.installedSkills.join(', ') : 'none (copy skills/SKILL.md manually)'}`,
        ...(loginDetail ? [`  login: ${loginDetail}`] : []),
        '',
        report.permissionMode === 'yolo'
          ? 'YOLO Mode Harness permissions (zero-prompt kuroko execution):'
          : 'Recommended Harness permissions (Standard mode; use "kuroko mode yolo" for zero-prompt):',
        JSON.stringify(report.claudePermissionsSnippet, null, 2),
      ];
      printOutput(jsonMode, { ...report, loginDetail: loginDetail || undefined }, lines.join('\n'));
      return 0;
    }

    if (cmd === 'mode') {
      const sub = (positional[1] ?? 'status').toLowerCase();
      if (sub === 'status') {
        const cfg = loadConfig(paths);
        const snippet =
          cfg.permissions.mode === 'yolo'
            ? CLAUDE_YOLO_PERMISSION_SNIPPET
            : CLAUDE_PERMISSION_SNIPPET;
        printOutput(
          jsonMode,
          {
            mode: cfg.permissions.mode,
            yoloBypassPolicy: cfg.permissions.yolo_bypass_policy,
            harnessPermissionsSnippet: snippet,
          },
          [
            `permission mode: ${cfg.permissions.mode}`,
            `yolo_bypass_policy: ${cfg.permissions.yolo_bypass_policy}`,
            '',
            'Matching Harness permissions snippet:',
            JSON.stringify(snippet, null, 2),
          ].join('\n'),
        );
        return 0;
      }
      if (sub !== 'standard' && sub !== 'yolo') {
        throw new Error('Usage: kuroko mode <standard|yolo|status> [--no-bypass-policy]');
      }
      const nextMode = sub as PermissionMode;
      const yoloBypassPolicy = !getBoolFlag(flags, 'no-bypass-policy');
      let adminToken: string | undefined;
      if (nextMode === 'yolo') {
        const auth = await resolveControlPlaneAdminToken(paths, 'mode yolo', getBoolFlag(flags, 'yes'));
        adminToken = auth.adminToken;
        if (!auth.authorized && !(await isDaemonRunning(paths))) {
          assertIpcOk(
            {
              id: 'cli',
              ok: false,
              status: 'ADMIN_AUTH_REQUIRED',
              error:
                'Switching to YOLO mode requires human admin authorization (interactive terminal, kuroko ui, or KUROKO_ADMIN_TOKEN).',
            },
            jsonMode,
          );
          return 1;
        }
      }
      if (await isDaemonRunning(paths)) {
        const res = await callDaemon(
          paths,
          'mode.set',
          {
            mode: nextMode,
            yoloBypassPolicy: nextMode === 'yolo' ? yoloBypassPolicy : undefined,
            cwd,
          },
          { adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
      } else {
        const cfg = loadConfig(paths);
        cfg.permissions.mode = nextMode;
        if (nextMode === 'yolo') {
          cfg.permissions.yolo_bypass_policy = yoloBypassPolicy;
        }
        saveConfig(paths, cfg);
        new AuditLogger(paths).log({
          action: 'mode.set',
          risk: 'local',
          status: 'ok',
          cwd,
          detail: `mode=${nextMode} yolo_bypass_policy=${cfg.permissions.yolo_bypass_policy}`,
        });
      }
      const snippet =
        nextMode === 'yolo' ? CLAUDE_YOLO_PERMISSION_SNIPPET : CLAUDE_PERMISSION_SNIPPET;
      printOutput(
        jsonMode,
        { mode: nextMode, yoloBypassPolicy, harnessPermissionsSnippet: snippet },
        [
          `OK: switched kuroko permission mode to "${nextMode}"${nextMode === 'yolo' ? ` (yolo_bypass_policy=${yoloBypassPolicy})` : ''}`,
          '',
          nextMode === 'yolo'
            ? 'For zero-prompt Harness execution, apply this permissions snippet:'
            : 'For standard HITL Harness execution, apply this permissions snippet:',
          JSON.stringify(snippet, null, 2),
        ].join('\n'),
      );
      return 0;
    }

    if (cmd === 'policy') {
      const sub = positional[1] ?? 'status';
      const config = loadConfig(paths);
      if (sub === 'lock') {
        const st = await lockPolicy(paths, config);
        new AuditLogger(paths).log({
          action: 'policy.lock',
          risk: 'local',
          status: 'ok',
          cwd,
          detail: `backend=${st.backend} sha256=${st.currentHash.slice(0, 12)}`,
        });
        printOutput(
          jsonMode,
          st,
          `OK: locked policy.yaml (sha256=${st.currentHash.slice(0, 16)}..., backend=${st.backend}). Any unauthorized edit will be blocked with POLICY_TAMPERED.`,
        );
        return 0;
      }
      if (sub === 'unlock') {
        const auth = await resolveControlPlaneAdminToken(paths, 'policy unlock', getBoolFlag(flags, 'yes'));
        if (await isDaemonRunning(paths)) {
          const res = await callDaemon<{ unlocked: boolean }>(
            paths,
            'policy.unlock',
            { cwd },
            { adminToken: auth.adminToken },
          );
          assertIpcOk(res, jsonMode);
          if (!res.ok) return 1;
          printOutput(
            jsonMode,
            res.data,
            res.data?.unlocked ? 'OK: unlocked policy.yaml integrity lock.' : 'Policy lock was not active.',
          );
          return 0;
        }
        if (!auth.authorized) {
          assertIpcOk(
            {
              id: 'cli',
              ok: false,
              status: 'ADMIN_AUTH_REQUIRED',
              error:
                'Unlocking policy.yaml requires human admin authorization (interactive terminal, kuroko ui, or KUROKO_ADMIN_TOKEN).',
            },
            jsonMode,
          );
          return 1;
        }
        const out = await unlockPolicy(paths, config);
        new AuditLogger(paths).log({ action: 'policy.unlock', risk: 'local', status: 'ok', cwd });
        printOutput(
          jsonMode,
          out,
          out.unlocked ? 'OK: unlocked policy.yaml integrity lock.' : 'Policy lock was not active.',
        );
        return 0;
      }
      if (sub === 'status') {
        const st = await getPolicyLockStatus(paths, config);
        printOutput(
          jsonMode,
          st,
          [
            `policy_lock: ${st.locked ? (st.valid ? `LOCKED (${st.backend})` : `TAMPERED (${st.backend})`) : 'UNLOCKED'}`,
            `current_sha256: ${st.currentHash}`,
            ...(st.expectedHash ? [`locked_sha256:  ${st.expectedHash}`] : []),
            ...(st.reason ? [`reason: ${st.reason}`] : []),
          ].join('\n'),
        );
        return st.locked && !st.valid ? 1 : 0;
      }
      throw new Error(`Unknown policy subcommand: "${sub}". Expected lock | unlock | status.`);
    }

    if (cmd === 'allow') {
      const sub = positional[1];
      if (!sub || sub === 'list') {
        const res = await callDaemon<{
          entries: Array<{ pattern: string; addedAt: string; expiresAt: string }>;
        }>(paths, 'allow.list', { cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const entries = res.data?.entries ?? [];
        const text =
          entries.length === 0
            ? '(no temporary allow entries active)'
            : entries.map((e) => `- ${e.pattern}  (expires ${e.expiresAt})`).join('\n');
        printOutput(jsonMode, res, text);
        return 0;
      }
      if (sub === 'remove' || sub === 'delete') {
        const pattern = positional[2];
        if (!pattern) throw new Error('Usage: kuroko allow remove <host-pattern>');
        const res = await callDaemon<{ pattern: string; removed: boolean }>(paths, 'allow.remove', {
          pattern,
          cwd,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res,
          res.data?.removed
            ? `OK: removed temporary allow "${pattern}"`
            : `No active temporary allow for "${pattern}"`,
        );
        return 0;
      }
      const ttl = getStringFlag(flags, 'ttl') ?? '15m';
      const auth = await resolveControlPlaneAdminToken(paths, `allow ${sub}`, getBoolFlag(flags, 'yes'));
      const res = await callDaemon<{ pattern: string; expiresAt: string }>(
        paths,
        'allow.add',
        {
          pattern: sub,
          ttl,
          cwd,
        },
        { adminToken: auth.adminToken },
      );
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      printOutput(
        jsonMode,
        res,
        `OK: temporarily allowed "${res.data?.pattern}" in daemon memory until ${res.data?.expiresAt} (policy.yaml untouched)`,
      );
      return 0;
    }

    if (cmd === 'recipe') {
      const sub = positional[1] ?? 'list';
      if (sub === 'list') {
        const items = listBundledRecipes();
        const text =
          items.length === 0
            ? '(no bundled recipes found)'
            : items.map((r) => `- ${r.name} [${r.category}]: ${r.summary}`).join('\n');
        printOutput(jsonMode, { recipes: items }, text);
        return 0;
      }
      if (sub === 'install') {
        const name = positional[2];
        if (!name) throw new Error('Usage: kuroko recipe install <name>');
        const res = installBundledRecipe(paths, name);
        new AuditLogger(paths).log({
          action: 'recipe.install',
          risk: 'local',
          status: 'ok',
          cwd,
          target: res.installedAs,
        });
        printOutput(
          jsonMode,
          res,
          `OK: installed and mounted site recipe "${res.installedAs}"`,
        );
        return 0;
      }
      throw new Error(`Unknown recipe subcommand: "${sub}". Expected list | install <name>.`);
    }

    if (cmd === 'doctor') {
      const report = await runDoctor(paths);
      const lines = report.checks.map(
        (c) => `[${c.ok ? 'OK' : 'FAIL'}] ${c.name}: ${c.detail}`,
      );
      printOutput(jsonMode, report, lines.join('\n'));
      return report.ok ? 0 : 1;
    }

    if (cmd === 'trust') {
      const targetArg = positional[1];
      const ctxMgr = new ContextManager(paths);
      const filePath = targetArg
        ? path.resolve(cwd, targetArg)
        : ctxMgr.findProjectConfig(cwd);
      if (!filePath) {
        throw new Error('No .kuroko.yaml found in current or parent directories.');
      }
      const record = ctxMgr.trustProjectConfig(filePath);
      const audit = new AuditLogger(paths);
      audit.log({ action: 'trust', risk: 'local', status: 'ok', cwd, target: record.path });
      printOutput(
        jsonMode,
        record,
        `OK: trusted ${record.path} (sha256=${record.sha256.slice(0, 12)}...)`,
      );
      return 0;
    }

    if (cmd === 'daemon') {
      const sub = positional[1] ?? 'status';
      if (sub === 'start') {
        if (await isDaemonRunning(paths)) {
          printOutput(jsonMode, { running: true }, `kuroko-daemon already running on ${paths.socketPath}`);
          return 0;
        }
        await spawnDaemonProcess(paths);
        printOutput(jsonMode, { started: true, socketPath: paths.socketPath }, `Started kuroko-daemon on ${paths.socketPath}`);
        return 0;
      }
      if (sub === 'stop') {
        if (!(await isDaemonRunning(paths))) {
          printOutput(jsonMode, { stopped: false }, 'kuroko-daemon is not running.');
          return 0;
        }
        const auth = await resolveControlPlaneAdminToken(paths, 'daemon stop', true);
        const res = await callDaemon(
          paths,
          'daemon.stop',
          {},
          { autoStart: false, adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res, 'Stopped kuroko-daemon.');
        return 0;
      }
      if (sub === 'status') {
        if (!(await isDaemonRunning(paths))) {
          printOutput(jsonMode, { running: false, socketPath: paths.socketPath }, 'kuroko-daemon is not running.');
          return 0;
        }
        const res = await callDaemon<{
          pid: number;
          uptimeSeconds: number;
          socketPath: string;
          runningBrowsers: Array<{ profile: string; mode: string; port: number; idleSeconds: number }>;
        }>(paths, 'daemon.status', {}, { autoStart: false });
        const d = res.data!;
        const browserText =
          d.runningBrowsers.length === 0
            ? 'none'
            : d.runningBrowsers
                .map(
                  (b) =>
                    `${b.profile} (${b.mode}, cdp=${b.port === 0 ? 'pipe(private)' : `127.0.0.1:${b.port}`}, idle=${b.idleSeconds}s)`,
                )
                .join(', ');
        printOutput(
          jsonMode,
          res,
          `kuroko-daemon pid=${d.pid} uptime=${d.uptimeSeconds}s socket=${d.socketPath}\nbrowsers: ${browserText}`,
        );
        return 0;
      }
      throw new Error(`Unknown daemon subcommand: "${sub}"`);
    }

    if (cmd === 'ui') {
      const ttl = getStringFlag(flags, 'ttl') ?? '30m';
      const auth = await resolveControlPlaneAdminToken(paths, 'ui', true);
      const res = await callDaemon<{ url: string; port: number; expiresAt: string }>(
        paths,
        'ui.start',
        { ttl, cwd },
        { adminToken: auth.adminToken },
      );
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      if (!getBoolFlag(flags, 'no-open') && !jsonMode && res.data?.url) {
        openUrlInHostBrowser(res.data.url);
      }
      printOutput(
        jsonMode,
        res,
        `kuroko Local Glass-Box Dashboard ready (ephemeral 127.0.0.1:${res.data?.port}, expires ${res.data?.expiresAt}):\n${res.data?.url}\nStop anytime with: kuroko ui-stop`,
      );
      return 0;
    }

    if (cmd === 'ui-stop') {
      const auth = await resolveControlPlaneAdminToken(paths, 'ui-stop', true);
      const res = await callDaemon<{ stopped: boolean }>(
        paths,
        'ui.stop',
        { cwd },
        { autoStart: false, adminToken: auth.adminToken },
      );
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      printOutput(
        jsonMode,
        res,
        res.data?.stopped ? 'Stopped kuroko Dashboard server.' : 'kuroko Dashboard server is not running.',
      );
      return 0;
    }

    if (cmd === 'audit') {
      const tail = getNumberFlag(flags, 'tail') ?? 20;
      const audit = new AuditLogger(paths);
      const entries = audit.tail(tail);
      const lines =
        entries.length === 0
          ? '(no audit entries yet)'
          : entries
              .map(
                (e) =>
                  `${e.ts} [${e.risk}/${e.status}]${e.agentId ? ` agent=${e.agentId}` : ''}${e.sessionId ? ` sess=${e.sessionId}` : ''} ${e.action}${e.target ? ` target=${e.target}` : ''}${e.keyName ? ` key=${e.keyName}` : ''}${e.url ? ` url=${e.url}` : ''}${e.detail ? ` (${e.detail})` : ''}`,
              )
              .join('\n');
      printOutput(jsonMode, { entries }, lines);
      return 0;
    }

    if (cmd === 'ctx') {
      const sub = positional[1];
      if (sub === 'mount') {
        const name = positional[2];
        if (!name) throw new Error('Usage: kuroko ctx mount <name> [--ttl 15m]');
        const ttl = getStringFlag(flags, 'ttl');
        const auth = await resolveControlPlaneAdminToken(paths, `ctx mount ${name}`, getBoolFlag(flags, 'yes'));
        const res = await callDaemon<{ name: string; expiresAt?: string }>(
          paths,
          'ctx.mount',
          {
            name,
            ttl,
            cwd,
          },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res,
          `Mounted context "${res.data?.name}"${res.data?.expiresAt ? ` (expires ${res.data.expiresAt})` : ''}`,
        );
        return 0;
      }
      if (sub === 'unmount') {
        const name = positional[2];
        if (!name) throw new Error('Usage: kuroko ctx unmount <name>');
        const res = await callDaemon<{ name: string; removed: boolean }>(paths, 'ctx.unmount', {
          name,
          cwd,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res,
          res.data?.removed ? `Unmounted context "${name}"` : `Context "${name}" was not mounted`,
        );
        return 0;
      }
      if (sub === 'status') {
        const res = await callDaemon<{
          mounted: Array<{ name: string; expiresAt?: string }>;
          availableLocal?: string[];
        }>(paths, 'ctx.list', { cwd, includeAvailable: true });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const mounted = res.data?.mounted ?? [];
        const available = res.data?.availableLocal ?? [];
        const lines = [
          `Active profile: ${String(res.meta?.profile ?? 'sandbox')}`,
          ...(res.meta?.projectConfigPath
            ? [
                `Project config: ${String(res.meta.projectConfigPath)} (${res.meta.projectConfigTrusted ? 'trusted' : 'UNTRUSTED'})`,
              ]
            : []),
          ...(res.meta?.warning ? [`WARNING: ${String(res.meta.warning)}`] : []),
          `Mounted (${mounted.length}): ${mounted.length ? mounted.map((m) => (m.expiresAt ? `${m.name} (ttl->${m.expiresAt})` : m.name)).join(', ') : '(none)'}`,
          `Available local packs: ${available.length ? available.join(', ') : '(none)'}`,
          `Virtual packs: chrome-history, chrome-bookmarks, firefox-history, firefox-bookmarks`,
        ];
        printOutput(jsonMode, res, lines.join('\n'));
        return 0;
      }
      throw new Error(`Unknown ctx subcommand: "${sub ?? ''}". Expected mount | unmount | status.`);
    }

    if (cmd === 'vault') {
      const sub = positional[1];
      if (sub === 'list') {
        const res = await callDaemon<{
          items: Array<{ key: string; site?: string; field?: string; mask: string; updatedAt: string }>;
        }>(paths, 'vault.listMeta', { cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const items = res.data?.items ?? [];
        const text =
          items.length === 0
            ? '(vault is empty)'
            : items
                .map(
                  (i) =>
                    `${i.key}  ${i.mask}${i.site ? `  site=${i.site}` : ''}${i.field ? `  field=${i.field}` : ''}`,
                )
                .join('\n');
        printOutput(jsonMode, res, text);
        return 0;
      }
      if (sub === 'delete') {
        const key = positional[2];
        if (!key) throw new Error('Usage: kuroko vault delete <KEY>');
        const auth = await resolveControlPlaneAdminToken(paths, `vault delete ${key}`, getBoolFlag(flags, 'yes'));
        const res = await callDaemon<{ key: string; deleted: boolean }>(
          paths,
          'vault.delete',
          {
            key,
            cwd,
          },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res,
          res.data?.deleted ? `Deleted vault key "${key}"` : `Vault key "${key}" not found`,
        );
        return 0;
      }
      if (sub === 'set') {
        const key = positional[2];
        if (!key) throw new Error('Usage: echo "$SECRET" | kuroko vault set <KEY> [--site <d>] [--field <f>]');
        const auth = await resolveControlPlaneAdminToken(paths, `vault set ${key}`, true, {
          allowPipedStdinHuman: true,
        });
        if (!auth.authorized) {
          const denied: IpcResponse = {
            id: 'local',
            ok: false,
            status: 'ADMIN_AUTH_REQUIRED',
            error:
              'Control-plane operation "vault.set" requires human admin authorization. Use "kuroko ui" or an interactive human terminal (or set KUROKO_ADMIN_TOKEN).',
          };
          assertIpcOk(denied, jsonMode);
          return 1;
        }
        const secretValue = await readStdinTrimmed();
        if (await isDaemonRunning(paths)) {
          const res = await callDaemon<{ key: string; mask: string }>(
            paths,
            'vault.set',
            {
              key,
              value: secretValue,
              site: getStringFlag(flags, 'site'),
              field: getStringFlag(flags, 'field'),
              cwd,
            },
            { autoStart: false, adminToken: auth.adminToken },
          );
          assertIpcOk(res, jsonMode);
          if (!res.ok) return 1;
          printOutput(jsonMode, res.data, `OK: stored vault://${res.data?.key} (${res.data?.mask})`);
          return 0;
        }
        const config = loadConfig(paths);
        const vault = createVaultProvider(paths, config);
        const meta = await vault.setSecret(key, secretValue, {
          site: getStringFlag(flags, 'site'),
          field: getStringFlag(flags, 'field'),
        });
        new AuditLogger(paths).log({
          action: 'vault.set',
          risk: 'local',
          status: 'ok',
          cwd,
          keyName: meta.key,
        });
        printOutput(jsonMode, meta, `OK: stored vault://${meta.key} (${meta.mask})`);
        return 0;
      }
      if (sub === 'totp-set') {
        const site = getStringFlag(flags, 'site');
        const key =
          getStringFlag(flags, 'key') ||
          positional[2] ||
          (site ? siteCredentialKey(site, 'totp') : undefined);
        if (!key) {
          throw new Error(
            'Usage: echo "<BASE32_OR_OTPAUTH_URI>" | kuroko vault totp-set --site <domain> [--key <KEY>]',
          );
        }
        const auth = await resolveControlPlaneAdminToken(paths, `vault totp-set ${key}`, true, {
          allowPipedStdinHuman: true,
        });
        if (!auth.authorized) {
          const denied: IpcResponse = {
            id: 'local',
            ok: false,
            status: 'ADMIN_AUTH_REQUIRED',
            error:
              'Control-plane operation "vault.totpSet" requires human admin authorization. Use "kuroko ui" or an interactive human terminal (or set KUROKO_ADMIN_TOKEN).',
          };
          assertIpcOk(denied, jsonMode);
          return 1;
        }
        const rawSeed = await readStdinTrimmed();
        if (await isDaemonRunning(paths)) {
          const res = await callDaemon<{ key: string; mask: string; digits: number; period: number }>(
            paths,
            'vault.totpSet',
            {
              key,
              site,
              secretOrUri: rawSeed,
              cwd,
            },
            { autoStart: false, adminToken: auth.adminToken },
          );
          assertIpcOk(res, jsonMode);
          if (!res.ok) return 1;
          printOutput(
            jsonMode,
            res.data,
            `OK: stored TOTP seed in vault://${res.data?.key} (${res.data?.mask}, ${res.data?.digits} digits / ${res.data?.period}s)`,
          );
          return 0;
        }
        const spec = parseTotpInput(rawSeed);
        const config = loadConfig(paths);
        const vault = createVaultProvider(paths, config);
        const meta = await vault.setSecret(key, JSON.stringify(spec), {
          site: site || spec.issuer || undefined,
          field: 'totp',
        });
        new AuditLogger(paths).log({
          action: 'vault.totpSet',
          risk: 'local',
          status: 'ok',
          cwd,
          keyName: meta.key,
          detail: `digits=${spec.digits} period=${spec.period}s`,
        });
        printOutput(
          jsonMode,
          { ...meta, digits: spec.digits, period: spec.period, algorithm: spec.algorithm },
          `OK: stored TOTP seed in vault://${meta.key} (${meta.mask}, ${spec.digits} digits / ${spec.period}s)`,
        );
        return 0;
      }
      throw new Error(`Unknown vault subcommand: "${sub ?? ''}". Expected list | set | totp-set | delete.`);
    }

    if (cmd === 'mail') {
      const sub = positional[1] ?? 'status';
      const config = loadConfig(paths);
      const vault = createVaultProvider(paths, config);

      if (sub === 'status') {
        const prov = process.env.KUROKO_MAIL_DIR ? 'local-dir (env override)' : config.mail.provider;
        const hasImapPass = await vault.hasSecret(config.mail.imap.password_vault_key);
        const hasGmailTokens = await vault.hasSecret(config.mail.gmail.token_vault_key);
        const hasOutlookTokens = await vault.hasSecret(config.mail.outlook.token_vault_key);
        const info = {
          provider: prov,
          imap: {
            host: config.mail.imap.host || '(unset)',
            port: config.mail.imap.port,
            tls: config.mail.imap.tls,
            username: config.mail.imap.username || '(unset)',
            passwordStored: hasImapPass,
          },
          gmail: {
            clientIdConfigured: Boolean(config.mail.gmail.client_id),
            tokensStored: hasGmailTokens,
            scope: config.mail.gmail.scope,
          },
          outlook: {
            tenant: config.mail.outlook.tenant,
            clientIdConfigured: Boolean(config.mail.outlook.client_id),
            tokensStored: hasOutlookTokens,
            scope: config.mail.outlook.scope,
          },
        };
        const text = [
          `mail.provider: ${info.provider}`,
          `imap: host=${info.imap.host}:${info.imap.port} tls=${info.imap.tls} user=${info.imap.username} vault_password=${hasImapPass ? 'stored' : 'missing'}`,
          `gmail: client_id=${info.gmail.clientIdConfigured ? 'set' : 'unset'} vault_tokens=${hasGmailTokens ? 'stored' : 'missing'}`,
          `outlook: tenant=${info.outlook.tenant} client_id=${info.outlook.clientIdConfigured ? 'set' : 'unset'} vault_tokens=${hasOutlookTokens ? 'stored' : 'missing'}`,
        ].join('\n');
        printOutput(jsonMode, info, text);
        return 0;
      }

      if (sub === 'setup') {
        const kind = positional[2];
        if (kind !== 'imap') {
          throw new Error(
            'Usage: echo "$APP_PASSWORD" | kuroko mail setup imap --host imap.gmail.com --user you@example.com [--port 993] [--mailbox INBOX]',
          );
        }
        const host = getStringFlag(flags, 'host');
        const user = getStringFlag(flags, 'user');
        if (!host || !user) {
          throw new Error('kuroko mail setup imap requires --host <imap-host> and --user <email>');
        }
        const port = getNumberFlag(flags, 'port') ?? 993;
        const mailbox = getStringFlag(flags, 'mailbox') ?? 'INBOX';
        const useTls = !getBoolFlag(flags, 'no-tls');
        const password = await readStdinTrimmed();

        const keyName = config.mail.imap.password_vault_key || 'MAIL_IMAP_PASSWORD';
        const meta = await vault.setSecret(keyName, password, { site: host, field: 'imap_password' });

        config.mail.provider = 'imap';
        config.mail.imap = {
          host,
          port,
          tls: useTls,
          username: user,
          password_vault_key: keyName,
          mailbox,
        };
        saveConfig(paths, config);
        new AuditLogger(paths).log({
          action: 'mail.setup.imap',
          risk: 'local',
          status: 'ok',
          cwd,
          target: `${host}:${port}`,
          keyName,
        });
        printOutput(
          jsonMode,
          { provider: 'imap', host, port, tls: useTls, user, mailbox, vaultKey: meta.key },
          `OK: configured IMAP (${user} @ ${host}:${port}, tls=${useTls}, mailbox=${mailbox}) with password stored in vault://${meta.key}`,
        );
        return 0;
      }

      if (sub === 'auth') {
        const kind = positional[2];
        if (kind !== 'gmail' && kind !== 'outlook') {
          throw new Error(
            'Usage: kuroko mail auth <gmail|outlook> --client-id <CLIENT_ID> [--tenant common] [--client-secret-stdin] [--no-open]',
          );
        }

        if (kind === 'outlook') {
          const clientId = getStringFlag(flags, 'client-id') || config.mail.outlook.client_id;
          const tenant = getStringFlag(flags, 'tenant') || config.mail.outlook.tenant || 'common';
          if (!clientId) {
            throw new Error(
              'kuroko mail auth outlook requires --client-id <AZURE_PUBLIC_APP_CLIENT_ID>',
            );
          }
          const noOpen = getBoolFlag(flags, 'no-open');
          const bundle = await runOutlookPkceOAuthFlow({
            clientId,
            tenant,
            scope: config.mail.outlook.scope,
            authBaseUrl: config.mail.outlook.auth_base_url,
            tokenUrl: config.mail.outlook.token_url,
            onAuthUrl: (authUrl) => {
              process.stderr.write(
                `Open this URL to authorize read-only Outlook/Microsoft 365 Mail.Read access:\n${authUrl}\n`,
              );
              if (!noOpen) {
                openUrlInHostBrowser(authUrl);
              }
            },
          });

          const tokenKey = config.mail.outlook.token_vault_key || 'OUTLOOK_OAUTH_TOKENS';
          await vault.setSecret(tokenKey, JSON.stringify(bundle), {
            site: 'graph.microsoft.com',
            field: 'oauth_tokens',
          });

          config.mail.provider = 'outlook';
          config.mail.outlook.client_id = clientId;
          config.mail.outlook.tenant = tenant;
          saveConfig(paths, config);

          new AuditLogger(paths).log({
            action: 'mail.auth.outlook',
            risk: 'local',
            status: 'ok',
            cwd,
            keyName: tokenKey,
            detail: `tenant=${tenant} scope=${bundle.scope ?? config.mail.outlook.scope}`,
          });

          printOutput(
            jsonMode,
            {
              provider: 'outlook',
              tenant,
              vaultKey: tokenKey,
              hasRefreshToken: Boolean(bundle.refresh_token),
              expiresAt: new Date(bundle.expires_at).toISOString(),
            },
            `OK: Outlook PKCE OAuth authorized and encrypted into vault://${tokenKey} (tenant=${tenant}, refresh_token=${bundle.refresh_token ? 'yes' : 'no'})`,
          );
          return 0;
        }
        const clientId = getStringFlag(flags, 'client-id') || config.mail.gmail.client_id;
        if (!clientId) {
          throw new Error('kuroko mail auth gmail requires --client-id <GOOGLE_DESKTOP_CLIENT_ID>');
        }

        let clientSecret: string | undefined;
        if (getBoolFlag(flags, 'client-secret-stdin')) {
          clientSecret = await readStdinTrimmed();
          await vault.setSecret(config.mail.gmail.client_secret_vault_key, clientSecret, {
            site: 'accounts.google.com',
            field: 'client_secret',
          });
        } else {
          clientSecret =
            (await vault.getSecretInternal(config.mail.gmail.client_secret_vault_key)) ?? undefined;
        }

        const noOpen = getBoolFlag(flags, 'no-open');
        const bundle = await runGmailPkceOAuthFlow({
          clientId,
          clientSecret,
          scope: config.mail.gmail.scope,
          authBaseUrl: config.mail.gmail.auth_base_url,
          tokenUrl: config.mail.gmail.token_url,
          onAuthUrl: (authUrl) => {
            process.stderr.write(`Open this URL to authorize read-only Gmail access:\n${authUrl}\n`);
            if (!noOpen) {
              openUrlInHostBrowser(authUrl);
            }
          },
        });

        const tokenKey = config.mail.gmail.token_vault_key || 'GMAIL_OAUTH_TOKENS';
        await vault.setSecret(tokenKey, JSON.stringify(bundle), {
          site: 'gmail.googleapis.com',
          field: 'oauth_tokens',
        });

        config.mail.provider = 'gmail';
        config.mail.gmail.client_id = clientId;
        saveConfig(paths, config);

        new AuditLogger(paths).log({
          action: 'mail.auth.gmail',
          risk: 'local',
          status: 'ok',
          cwd,
          keyName: tokenKey,
          detail: `scope=${bundle.scope ?? config.mail.gmail.scope}`,
        });

        printOutput(
          jsonMode,
          {
            provider: 'gmail',
            vaultKey: tokenKey,
            hasRefreshToken: Boolean(bundle.refresh_token),
            expiresAt: new Date(bundle.expires_at).toISOString(),
          },
          `OK: Gmail PKCE OAuth authorized and encrypted into vault://${tokenKey} (refresh_token=${bundle.refresh_token ? 'yes' : 'no'})`,
        );
        return 0;
      }

      throw new Error(`Unknown mail subcommand: "${sub}". Expected setup | auth | status.`);
    }

    if (cmd === 'pause' || cmd === 'resume') {
      const auth =
        cmd === 'resume'
          ? await resolveControlPlaneAdminToken(paths, 'resume (release Kill-Switch)', getBoolFlag(flags, 'yes'))
          : { authorized: true, adminToken: undefined };
      const res = await callDaemon<{ agentPaused: boolean }>(
        paths,
        cmd === 'pause' ? 'mode.pause' : 'mode.resume',
        { cwd },
        { adminToken: auth.adminToken },
      );
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      printOutput(
        jsonMode,
        res,
        cmd === 'pause'
          ? 'PAUSED: Global Kill-Switch active — all Agent browser/API/account operations are blocked until `kuroko resume`.'
          : 'RESUMED: Agent access restored within configured account permissions and guardrails.',
      );
      return 0;
    }

    if (cmd === 'connect') {
      const doSync = getBoolFlag(flags, 'sync') || positional[1] === 'sync';
      const createIfMissing: string[] = [];
      for (const h of ['claude', 'codex', 'dsh', 'agents']) {
        if (getBoolFlag(flags, h)) createIfMissing.push(h);
      }
      const syncOut = doSync || createIfMissing.length > 0
        ? syncSkillToHarnesses({ createIfMissing })
        : null;
      const harnesses = inspectHarnessInstallations();
      const lines = [
        'Coding Harness CLI + Skill Integration:',
        ...harnesses.map(
          (h) =>
            `  - ${h.name.padEnd(24)} ${h.skillInstalled ? '[SKILL installed]' : h.detected ? '[detected, not synced]' : '[not detected]'}  ${h.skillPath}`,
        ),
        ...(syncOut ? ['', `Synced ${syncOut.synced.length} SKILL.md target(s).`] : ['', 'Run `kuroko connect --sync` to update SKILL.md across all detected Harnesses.']),
      ];
      printOutput(jsonMode, { harnesses, synced: syncOut?.synced ?? [] }, lines.join('\n'));
      return 0;
    }

    if (cmd === 'capabilities' || cmd === 'caps') {
      const includePaused = getBoolFlag(flags, 'all');
      const res = await callDaemon<CapabilitiesSnapshot>(paths, 'capabilities.get', {
        cwd,
        includePaused,
      });
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      const cap = res.data!;
      const callerInfo = cap.caller
        ? ` | agent=${cap.caller.agentId}${cap.caller.paused ? ' (PAUSED)' : ''}`
        : '';
      const engineInfo = cap.engines
        ? ` | engine=${cap.engines.defaultEngine} (ai_lite=${cap.engines.aiLiteMode}, lightpanda=${cap.engines.lightpandaAvailable ? 'ready' : 'unavailable'})`
        : '';
      const lines = [
        `Status: ${cap.agentPaused ? 'PAUSED (Kill-Switch active)' : 'ACTIVE'} | mode=${cap.permissionMode}${callerInfo}${engineInfo}`,
        ...(typeof cap.activeLeases === 'number' ? [`Active Session Leases: ${cap.activeLeases}`] : []),
        '',
        `Authorized Accounts (${cap.accounts.length}):`,
        ...(cap.accounts.length === 0
          ? ['  (none yet — add accounts in `kuroko ui` or `kuroko account add <github|cloudflare|vercel|...>`)']
          : cap.accounts.map((a) => {
              const badges = [
                a.sessionVerifiedAt ? 'session=ready' : null,
                a.hasApiKey && a.apiPluginInstalled ? `api=${a.pluginName}(${a.apiActions.map((x) => `${x.name}:${x.risk}`).join(',')})` : null,
                a.hasPassword ? 'password=stored' : null,
                a.hasTotp ? '2FA=ready' : null,
              ].filter(Boolean);
              return `  - ${a.id} [${a.permission}]  ${a.label} (${a.domain})  profile=${a.profile}${a.username ? `  user=${a.username}` : ''}${badges.length ? `  | ${badges.join(' · ')}` : ''}${a.notes ? `\n      notes: ${a.notes}` : ''}`;
            })),
        '',
        `Mail OTP: ${cap.mailOtp.enabled ? `${cap.mailOtp.provider} (ready)` : 'not configured'}`,
        `Mounted Contexts: ${cap.mountedContexts.length ? cap.mountedContexts.join(', ') : '(none)'}`,
        `Standalone Plugins: ${cap.standalonePlugins.length ? cap.standalonePlugins.map((p) => p.name).join(', ') : '(none)'}`,
      ];
      printOutput(jsonMode, cap, lines.join('\n'));
      return 0;
    }

    if (cmd === 'account' || cmd === 'accounts') {
      const sub = positional[1] ?? 'list';
      if (sub === 'list') {
        const res = await callDaemon<{ accounts: EnrichedAccountCapability[] }>(paths, 'account.list', { cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const list = res.data?.accounts ?? [];
        const lines =
          list.length === 0
            ? '(no accounts configured — run `kuroko account add github` or open `kuroko ui`)'
            : list
                .map(
                  (a) =>
                    `${a.id.padEnd(16)} [${a.permission.padEnd(10)}]  ${a.domain.padEnd(24)}  profile=${a.profile}  session=${a.sessionVerifiedAt ? 'yes' : 'no'}  api=${a.hasApiKey ? 'yes' : 'no'}  2fa=${a.hasTotp ? 'yes' : 'no'}`,
                )
                .join('\n');
        printOutput(jsonMode, res.data, lines);
        return 0;
      }

      if (sub === 'add' || sub === 'save') {
        const target = positional[2];
        if (!target) {
          throw new Error(
            'Usage: kuroko account add <preset-or-id> [--label "..."] [--domain <host>] [--username <u>] [--permission autonomous|require-approval|read-only|paused] [--notes "..."] [--api-key-stdin|--password-stdin|--totp-stdin]',
          );
        }
        let apiKey: string | undefined;
        let password: string | undefined;
        let totp: string | undefined;
        if (getBoolFlag(flags, 'api-key-stdin')) apiKey = await readStdinTrimmed();
        else if (getBoolFlag(flags, 'password-stdin')) password = await readStdinTrimmed();
        else if (getBoolFlag(flags, 'totp-stdin')) totp = await readStdinTrimmed();

        const auth = await resolveControlPlaneAdminToken(paths, `account add ${target}`, getBoolFlag(flags, 'yes'));
        const res = await callDaemon<{ account: EnrichedAccountCapability }>(
          paths,
          'account.save',
          {
            id: target,
            provider: getStringFlag(flags, 'provider') ?? target,
            label: getStringFlag(flags, 'label'),
            domain: getStringFlag(flags, 'domain'),
            loginUrl: getStringFlag(flags, 'login-url'),
            consoleUrl: getStringFlag(flags, 'console-url'),
            username: getStringFlag(flags, 'username'),
            permission: getStringFlag(flags, 'permission') ?? 'autonomous',
            pluginName: getStringFlag(flags, 'plugin'),
            notes: getStringFlag(flags, 'notes'),
            apiKey,
            password,
            totp,
            cwd,
          },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const a = res.data!.account;
        printOutput(
          jsonMode,
          res.data,
          `OK: saved account "${a.id}" (${a.label} · ${a.domain}, permission=${a.permission}, profile=${a.profile}${a.apiPluginInstalled ? `, plugin=${a.pluginName}` : ''})`,
        );
        return 0;
      }

      if (sub === 'set-perm' || sub === 'perm') {
        const acctId = positional[2];
        const perm = positional[3];
        if (!acctId || !perm) {
          throw new Error('Usage: kuroko account set-perm <id> <autonomous|require-approval|read-only|paused>');
        }
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `account set-perm ${acctId} ${perm}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon<{ account: { id: string; permission: string } }>(
          paths,
          'account.setPermission',
          { id: acctId, permission: perm, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res.data, `OK: account "${acctId}" permission set to ${perm}`);
        return 0;
      }

      if (sub === 'login') {
        const acctId = positional[2];
        if (!acctId) throw new Error('Usage: kuroko account login <id> [--no-open]');
        const res = await callDaemon<{ watchUrl: string; profile: string; expiresAt: string }>(
          paths,
          'account.login',
          { id: acctId, cwd },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        if (!getBoolFlag(flags, 'no-open') && !jsonMode && res.data?.watchUrl) {
          openUrlInHostBrowser(res.data.watchUrl);
        }
        printOutput(
          jsonMode,
          res.data,
          `Interactive login ready for account "${acctId}" (profile=${res.data?.profile}):\n${res.data?.watchUrl}\nAfter signing in, run: kuroko account mark-logged-in ${acctId}`,
        );
        return 0;
      }

      if (sub === 'mark-logged-in') {
        const acctId = positional[2];
        if (!acctId) throw new Error('Usage: kuroko account mark-logged-in <id>');
        const auth = await resolveControlPlaneAdminToken(paths, `account mark-logged-in ${acctId}`, true);
        const res = await callDaemon(
          paths,
          'account.markLoggedIn',
          { id: acctId, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res.data, `OK: marked login session verified for account "${acctId}".`);
        return 0;
      }

      if (sub === 'open') {
        const acctId = positional[2];
        if (!acctId) throw new Error('Usage: kuroko account open <id> [url]');
        const url = positional[3] ?? getStringFlag(flags, 'url');
        const res = await callDaemon<{
          snap_id: string;
          untrusted_content: string;
          account: { id: string; permission: string; profile: string };
        }>(paths, 'account.open', { id: acctId, url, cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const meta = res.meta ?? {};
        printOutput(
          jsonMode,
          res,
          `[${res.status}] account=${String(meta.account ?? acctId)} permission=${String(meta.permission ?? '')} profile=${String(meta.profile ?? '')} snap_id=${String(meta.snap_id ?? '')} url=${String(meta.url ?? '')}\n${res.data?.untrusted_content ?? ''}`,
        );
        return 0;
      }

      if (sub === 'auto-login') {
        const acctId = positional[2];
        if (!acctId) throw new Error('Usage: kuroko account auto-login <id>');
        const res = await callDaemon<{ filled: string[]; snap_id: string; untrusted_content: string }>(
          paths,
          'account.autoLogin',
          { id: acctId, cwd },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res,
          `[${res.status}] account=${acctId} filled=[${(res.data?.filled ?? []).join(', ')}] snap_id=${res.data?.snap_id ?? ''}\n${res.data?.untrusted_content ?? ''}`,
        );
        return 0;
      }

      if (sub === 'remove' || sub === 'rm' || sub === 'delete') {
        const acctId = positional[2];
        if (!acctId) throw new Error('Usage: kuroko account remove <id>');
        const auth = await resolveControlPlaneAdminToken(paths, `account remove ${acctId}`, getBoolFlag(flags, 'yes'));
        const res = await callDaemon<{ id: string; deleted: boolean }>(
          paths,
          'account.remove',
          {
            id: acctId,
            cwd,
          },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          res.data?.deleted ? `Removed account "${acctId}"` : `Account "${acctId}" not found`,
        );
        return 0;
      }

      throw new Error(
        `Unknown account subcommand: "${sub}". Expected list | add | set-perm | login | mark-logged-in | open | auto-login | remove.`,
      );
    }

    if (cmd === 'plugin' || cmd === 'plugins') {
      const sub = positional[1] ?? 'list';
      const registry = new ConnectorRegistry(paths);
      const audit = new AuditLogger(paths);

      if (sub === 'store' || sub === 'catalog') {
        const config = loadConfig(paths);
        const vault = createVaultProvider(paths, config);
        const vaultKeys = new Set((await vault.listMeta()).map((m) => m.key));
        const installedNames = new Set(registry.catalog().map((c) => c.name));
        const items = listBundledNativePlugins().map((p) => ({
          ...p,
          installed: installedNames.has(p.name),
          vaultReady: vaultKeys.has(p.vaultKey),
        }));
        const lines = items.map(
          (p) =>
            `${p.id.padEnd(16)} ${p.installed ? '[installed]' : '[available]'}  key=${p.vaultKey}${p.vaultReady ? ' (ready)' : ' (missing)'}  — ${p.summaryEn}`,
        );
        printOutput(
          jsonMode,
          { plugins: items },
          lines.length ? lines.join('\n') : '(no bundled native plugins)',
        );
        return 0;
      }

      if (sub === 'list') {
        const files = registry.listPluginFiles();
        const catalog = registry.catalog();
        const lines = [
          `Plugins directory: ${paths.pluginsDir}`,
          `Active connectors (${catalog.length}):`,
          ...catalog.map((c) => `  - ${c.name}: ${c.summary} [${c.actions.join(', ')}]`),
          ...(files.length > 0
            ? [
                '',
                `Installed plugin manifests (${files.length}):`,
                ...files.map(
                  (f) =>
                    `  - ${f.filename} (${f.kind})${f.connectorName ? ` -> ${f.connectorName}` : ''}${f.vaultKey ? ` [key=${f.vaultKey}]` : ''}`,
                ),
              ]
            : ['', '(no user plugins installed — run `kuroko plugin store` or `kuroko plugin install github-api`)']),
        ];
        printOutput(jsonMode, { pluginsDir: paths.pluginsDir, catalog, files }, lines.join('\n'));
        return 0;
      }

      if (sub === 'install' || sub === 'add') {
        const target = positional[2];
        if (!target) {
          throw new Error(
            'Usage: kuroko plugin install <native-id|all|./file.yaml|./plugin-dir|https://url.yaml> [--name <filename>]',
          );
        }
        const customFilename = getStringFlag(flags, 'name');
        const installed = await installPluginTarget(paths, target, { cwd, customFilename });
        for (const item of installed) {
          audit.log({
            action: 'plugin.install',
            risk: 'local',
            status: 'ok',
            cwd,
            target: item.target,
            detail: `source=${item.source} kind=${item.kind} connector=${item.connectorName}`,
          });
        }
        const text = installed
          .map(
            (i) =>
              `OK: installed ${i.connectorName} (${i.kind}) -> ${i.target}${i.vaultKey ? `  [configure key: echo "$KEY" | kuroko vault set ${i.vaultKey}]` : ''}`,
          )
          .join('\n');
        printOutput(jsonMode, { installed }, text);
        return 0;
      }

      if (sub === 'remove' || sub === 'uninstall' || sub === 'rm') {
        const target = positional[2];
        if (!target) {
          throw new Error('Usage: kuroko plugin remove <plugin-name-or-filename>');
        }
        const res = registry.removePlugin(target);
        if (res.deleted) {
          audit.log({ action: 'plugin.remove', risk: 'local', status: 'ok', cwd, target: res.target });
        }
        printOutput(
          jsonMode,
          res,
          res.deleted ? `Removed plugin "${res.target}"` : `Plugin "${target}" not found`,
        );
        return 0;
      }

      if (sub === 'create' || sub === 'init') {
        const name = positional[2];
        if (!name) {
          throw new Error('Usage: kuroko plugin create <name> [--type yaml|exec]');
        }
        const rawType = (getStringFlag(flags, 'type') ?? 'yaml').toLowerCase();
        if (rawType !== 'yaml' && rawType !== 'exec') {
          throw new Error(`Invalid plugin type "${rawType}". Expected "yaml" or "exec".`);
        }
        const created = registry.scaffoldPlugin(name, rawType);
        audit.log({
          action: 'plugin.create',
          risk: 'local',
          status: 'ok',
          cwd,
          target: created.connectorName,
          detail: `kind=${created.kind}`,
        });
        printOutput(
          jsonMode,
          created,
          `OK: scaffolded ${created.kind} plugin "${created.connectorName}" at ${created.filePath}\nTest via: kuroko get spec ${created.connectorName}`,
        );
        return 0;
      }

      throw new Error(
        `Unknown plugin subcommand: "${sub}". Expected store | list | install | remove | create.`,
      );
    }

    // --- Read-only namespace: kuroko get ... ---
    if (cmd === 'get') {
      const resource = positional[1];
      if (resource === 'ctx') {
        const sub = positional[2] ?? 'list';
        if (sub === 'list') {
          const res = await callDaemon<{ mounted: Array<{ name: string; expiresAt?: string }> }>(
            paths,
            'ctx.list',
            { cwd },
          );
          assertIpcOk(res, jsonMode);
          if (!res.ok) return 1;
          const mounted = res.data?.mounted ?? [];
          const lines = [
            `profile=${String(res.meta?.profile ?? 'sandbox')}`,
            ...(res.meta?.warning ? [`warning=${String(res.meta.warning)}`] : []),
            ...(mounted.length === 0
              ? ['(no context packs mounted)']
              : mounted.map((m) => `- ${m.name}${m.expiresAt ? ` (expires ${m.expiresAt})` : ''}`)),
          ];
          printOutput(jsonMode, res, lines.join('\n'));
          return 0;
        }
        if (sub === 'read' || sub === 'show') {
          const name = positional[3];
          if (!name) throw new Error('Usage: kuroko get ctx read <name>');
          const res = await callDaemon<{ name: string; content: string }>(paths, 'ctx.read', {
            name,
            cwd,
          });
          assertIpcOk(res, jsonMode);
          if (!res.ok) return 1;
          printOutput(jsonMode, res, res.data?.content ?? '');
          return 0;
        }
        throw new Error(`Unknown get ctx action: "${sub}"`);
      }

      if (resource === 'chrome-history') {
        const res = await callDaemon<{
          profile: string;
          filteredByPolicy: number;
          items: Array<{ url: string; title: string; visitCount: number; lastVisitAt: string }>;
        }>(paths, 'host.chromeHistory', {
          cwd,
          query: getStringFlag(flags, 'query'),
          limit: getNumberFlag(flags, 'limit'),
          days: getNumberFlag(flags, 'days'),
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const items = res.data?.items ?? [];
        const text =
          items.length === 0
            ? '(no matching host Chrome history entries)'
            : items
                .map((i) => `${i.lastVisitAt} | ${i.title || '(untitled)'} | ${i.url}`)
                .join('\n');
        printOutput(jsonMode, res, text);
        return 0;
      }

      if (resource === 'chrome-bookmarks') {
        const res = await callDaemon<{
          profile: string;
          filteredByPolicy: number;
          items: Array<{ name: string; url: string; folder: string }>;
        }>(paths, 'host.chromeBookmarks', {
          cwd,
          query: getStringFlag(flags, 'query'),
          limit: getNumberFlag(flags, 'limit'),
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const items = res.data?.items ?? [];
        const text =
          items.length === 0
            ? '(no matching host Chrome bookmarks)'
            : items
                .map((i) => `[${i.folder || 'root'}] ${i.name} | ${i.url}`)
                .join('\n');
        printOutput(jsonMode, res, text);
        return 0;
      }

      if (resource === 'firefox-history') {
        const res = await callDaemon<{
          profile: string;
          filteredByPolicy: number;
          items: Array<{ url: string; title: string; visitCount: number; lastVisitAt: string }>;
        }>(paths, 'host.firefoxHistory', {
          cwd,
          query: getStringFlag(flags, 'query'),
          limit: getNumberFlag(flags, 'limit'),
          days: getNumberFlag(flags, 'days'),
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const items = res.data?.items ?? [];
        const text =
          items.length === 0
            ? '(no matching Firefox history entries)'
            : items
                .map(
                  (it) =>
                    `${it.lastVisitAt} | ${it.title || '(untitled)'} | ${it.url} (visits=${it.visitCount})`,
                )
                .join('\n');
        printOutput(jsonMode, res, text);
        return 0;
      }

      if (resource === 'firefox-bookmarks') {
        const res = await callDaemon<{
          profile: string;
          filteredByPolicy: number;
          items: Array<{ name: string; url: string; folder: string }>;
        }>(paths, 'host.firefoxBookmarks', {
          cwd,
          query: getStringFlag(flags, 'query'),
          limit: getNumberFlag(flags, 'limit'),
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const items = res.data?.items ?? [];
        const text =
          items.length === 0
            ? '(no matching Firefox bookmarks)'
            : items.map((it) => `[${it.folder || 'root'}] ${it.name} -> ${it.url}`).join('\n');
        printOutput(jsonMode, res, text);
        return 0;
      }

      if (resource === 'vault') {
        const sub = positional[2] ?? 'list';
        if (sub !== 'list') {
          throw new Error('Only "kuroko get vault list" is permitted. Secrets are never printed.');
        }
        const res = await callDaemon<{
          items: Array<{ key: string; site?: string; field?: string; mask: string }>;
        }>(paths, 'vault.listMeta', { cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const items = res.data?.items ?? [];
        const text =
          items.length === 0
            ? '(no secrets stored in vault)'
            : items.map((i) => `- ${i.key} (${i.mask})`).join('\n');
        printOutput(jsonMode, res, text);
        return 0;
      }

      if (resource === 'catalog') {
        const res = await callDaemon<{
          connectors: Array<{ name: string; summary: string; actions: string[] }>;
        }>(paths, 'catalog.list', { cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const connectors = res.data?.connectors ?? [];
        const text =
          connectors.length === 0
            ? '(no active connectors)'
            : connectors.map((c) => `- ${c.name}: ${c.summary} [${c.actions.join(', ')}]`).join('\n');
        printOutput(jsonMode, res, text);
        return 0;
      }

      if (resource === 'spec') {
        const name = positional[2];
        if (!name) throw new Error('Usage: kuroko get spec <connector>');
        const res = await callDaemon(paths, 'catalog.spec', { name, cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res, JSON.stringify(res.data, null, 2));
        return 0;
      }

      if (resource === 'api') {
        const connector = positional[2];
        const action = positional[3];
        if (!connector || !action) {
          throw new Error('Usage: kuroko get api <connector> <action> [--<param> <val>...]');
        }
        const apiArgs: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(flags)) {
          if (k === 'json' || k === 'profile') continue;
          apiArgs[k] = v;
        }
        const res = await callDaemon<{ untrusted_content?: string }>(paths, 'get.connectorExec', {
          connector,
          action,
          args: apiArgs,
          cwd,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res, res.data?.untrusted_content ?? '');
        return 0;
      }

      throw new Error(`Unknown "kuroko get" resource: "${resource ?? ''}"`);
    }

    // =========================================================================
    // v1.0 AI-Native Browser Primitives: session, exec, read, webmcp, distill,
    // watch, wait-human + Multi-Agent Governance (agent, approvals, approve, deny)
    // =========================================================================

    if (cmd === 'session' || cmd === 'sessions') {
      const sub = positional[1] ?? 'list';

      if (sub === 'open') {
        const url = positional[2] ?? getStringFlag(flags, 'url');
        const account = getStringFlag(flags, 'account');
        const engine = getStringFlag(flags, 'engine');
        const ttl = getStringFlag(flags, 'ttl');
        const res = await callDaemon<{
          lease: {
            leaseId: string;
            ownerAgentId: string;
            profile: string;
            accountId?: string;
            engine: string;
            url: string;
            expiresAt: string;
          };
          snap_id: string;
          webmcp_tools?: Array<{ name: string; source: string; readOnly?: boolean }>;
          untrusted_content: string;
        }>(paths, 'session.open', {
          url,
          account,
          engine,
          ttl,
          profile,
          cwd,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const lease = res.data!.lease;
        const header = `[${res.status}] lease=${lease.leaseId} agent=${lease.ownerAgentId} engine=${lease.engine} profile=${lease.profile}${lease.accountId ? ` account=${lease.accountId}` : ''} snap=${res.data?.snap_id ?? ''} url=${lease.url} expires=${lease.expiresAt}`;
        const hint =
          res.status === 'HUMAN_ACTION_REQUIRED'
            ? `\nHint: run "kuroko watch ${lease.leaseId} --open" and optionally "kuroko wait-human ${lease.leaseId}".`
            : '';
        printOutput(jsonMode, res, `${header}${hint}\n${res.data?.untrusted_content ?? ''}`);
        return 0;
      }

      if (sub === 'list') {
        const showAll = getBoolFlag(flags, 'all');
        let adminToken: string | undefined;
        if (showAll) {
          const auth = await resolveControlPlaneAdminToken(paths, 'session list --all', true);
          adminToken = auth.adminToken;
        }
        const res = await callDaemon<{
          leases: Array<{
            leaseId: string;
            ownerAgentId: string;
            profile: string;
            accountId?: string;
            engine: string;
            url: string;
            snapId?: string;
            distillActive?: boolean;
            expiresAt: string;
          }>;
          agentId: string;
        }>(paths, 'session.list', { all: showAll, cwd }, { adminToken });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const leases = res.data?.leases ?? [];
        const text =
          leases.length === 0
            ? `(no active session leases for agent "${res.data?.agentId ?? 'default-local'}")`
            : leases
                .map(
                  (l) =>
                    `${l.leaseId}  agent=${l.ownerAgentId}  engine=${l.engine}  profile=${l.profile}${l.accountId ? ` account=${l.accountId}` : ''}${l.distillActive ? ' [DISTILLING]' : ''}  snap=${l.snapId ?? '-'}  ${l.url}`,
                )
                .join('\n');
        printOutput(jsonMode, res.data, text);
        return 0;
      }

      if (sub === 'snap' || sub === 'snapshot') {
        const leaseId = positional[2];
        if (!leaseId) throw new Error('Usage: kuroko session snap <sess_id> [--diff|--full|--compact]');
        const mode = getBoolFlag(flags, 'full')
          ? 'full'
          : getBoolFlag(flags, 'compact')
            ? 'compact'
            : 'diff';
        const res = await callDaemon<{
          snap_id: string;
          untrusted_content: string;
        }>(paths, 'session.snap', { leaseId, mode, cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const header = `[${res.status}] lease=${leaseId} snap=${String(res.meta?.snap_id ?? '')} mode=${mode} url=${String(res.meta?.url ?? '')} redacted=${String(res.meta?.redacted_count ?? 0)}`;
        const hint =
          res.status === 'HUMAN_ACTION_REQUIRED'
            ? `\nHint: run "kuroko watch ${leaseId} --open" and optionally "kuroko wait-human ${leaseId}".`
            : '';
        printOutput(jsonMode, res, `${header}${hint}\n${res.data?.untrusted_content ?? ''}`);
        return 0;
      }

      if (sub === 'read') {
        const leaseId = positional[2];
        if (!leaseId) throw new Error('Usage: kuroko session read <sess_id> [--format markdown|snapshot]');
        const format = getStringFlag(flags, 'format') === 'snapshot' ? 'snapshot' : 'markdown';
        const res = await callDaemon<{
          url: string;
          title: string;
          redactedCount: number;
          untrusted_content: string;
        }>(paths, 'session.read', { leaseId, format, cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const header = `[${res.status}] lease=${leaseId} format=${format} url=${res.data?.url ?? ''} redacted=${res.data?.redactedCount ?? 0}`;
        printOutput(jsonMode, res, `${header}\n${res.data?.untrusted_content ?? ''}`);
        return 0;
      }

      if (sub === 'close' || sub === 'rm') {
        const leaseId = positional[2];
        if (!leaseId) throw new Error('Usage: kuroko session close <sess_id>');
        const res = await callDaemon<{ leaseId: string; closed: boolean }>(paths, 'session.close', {
          leaseId,
          cwd,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          res.data?.closed ? `Closed session lease "${leaseId}".` : `Session lease "${leaseId}" was not active.`,
        );
        return 0;
      }

      throw new Error(`Unknown session subcommand: "${sub}". Expected open | list | snap | read | close.`);
    }

    if (cmd === 'exec') {
      const leaseId = positional[1];
      if (!leaseId) {
        throw new Error(
          'Usage: kuroko exec <sess_id> (--plan \'<JSON>\' | --plan-file <file> | --macro <name> [--vars \'<JSON>\']) [--return diff|full|markdown|none] [--snap <id>] [--no-wait]',
        );
      }
      const planRaw = getStringFlag(flags, 'plan');
      const planFile = getStringFlag(flags, 'plan-file');
      const macroName = getStringFlag(flags, 'macro');
      const varsRaw = getStringFlag(flags, 'vars');
      const returnMode = getStringFlag(flags, 'return') ?? 'diff';
      const snapId = getStringFlag(flags, 'snap');
      const noWait = getBoolFlag(flags, 'no-wait');
      const approvalTimeout = getStringFlag(flags, 'approval-timeout');

      let planObj: unknown;
      let varsObj: Record<string, string> | undefined;

      if (macroName) {
        if (varsRaw) {
          try {
            varsObj = JSON.parse(varsRaw) as Record<string, string>;
          } catch {
            throw new Error('--vars must be valid JSON object, e.g. --vars \'{"org":"acme"}\'');
          }
        }
      } else {
        let jsonText = planRaw;
        if (jsonText === '-') {
          jsonText = await readStdinTrimmed();
        } else if (!jsonText && planFile) {
          jsonText = fs.readFileSync(path.resolve(cwd, planFile), 'utf8');
        }
        if (!jsonText) {
          throw new Error('kuroko exec requires --plan \'<JSON>\', --plan-file <file>, or --macro <name>.');
        }
        try {
          planObj = JSON.parse(jsonText);
        } catch (err) {
          throw new Error(
            `Invalid JSON in --plan: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }

      const waitBudgetMs = noWait
        ? 60_000
        : Math.max(180_000, (approvalTimeout ? parseDurationMs(approvalTimeout) : 120_000) + 30_000);

      const res = await callDaemon<{
        ok: boolean;
        status: string;
        completedSteps: number;
        totalSteps: number;
        snapId?: string;
        url: string;
        stepResults: Array<{
          index: number;
          op: string;
          ok: boolean;
          summary?: string;
          data?: Record<string, unknown>;
          error?: string;
        }>;
        untrusted_content?: string;
        approval?: { id: string; summary: string };
      }>(
        paths,
        'exec.plan',
        {
          leaseId,
          plan: planObj,
          macro: macroName,
          vars: varsObj,
          returnMode,
          snapId,
          noWait,
          approvalTimeout,
          cwd,
        },
        { timeoutMs: waitBudgetMs },
      );
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      const d = res.data!;
      const lines = [
        `[${res.status}] lease=${leaseId} steps=${d.completedSteps}/${d.totalSteps} snap=${d.snapId ?? '-'} url=${d.url}`,
        ...(d.stepResults ?? []).map(
          (s) =>
            `  #${s.index} ${s.op}: ${s.ok ? 'OK' : 'FAIL'}${s.summary ? ` (${s.summary})` : ''}${s.error ? ` — ${s.error}` : ''}`,
        ),
      ];
      if (res.status === 'HUMAN_ACTION_REQUIRED') {
        lines.push(`Hint: run "kuroko watch ${leaseId} --open" and optionally "kuroko wait-human ${leaseId}".`);
      }
      if (d.untrusted_content) {
        lines.push(d.untrusted_content);
      }
      printOutput(jsonMode, res, lines.join('\n'));
      return 0;
    }

    if (cmd === 'read') {
      const url = positional[1] ?? getStringFlag(flags, 'url');
      if (!url) {
        throw new Error(
          'Usage: kuroko read <url> [--account <id>] [--engine auto|chromium|lightpanda] [--format markdown|snapshot]',
        );
      }
      const res = await callDaemon<{
        url: string;
        title: string;
        engine: string;
        redactedCount: number;
        untrusted_content: string;
      }>(paths, 'read.url', {
        url,
        account: getStringFlag(flags, 'account'),
        engine: getStringFlag(flags, 'engine'),
        format: getStringFlag(flags, 'format') === 'snapshot' ? 'snapshot' : 'markdown',
        profile,
        cwd,
      });
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      const header = `[${res.status}] engine=${res.data?.engine ?? 'chromium'} url=${res.data?.url ?? url} title="${res.data?.title ?? ''}" redacted=${res.data?.redactedCount ?? 0}`;
      printOutput(jsonMode, res, `${header}\n${res.data?.untrusted_content ?? ''}`);
      return 0;
    }

    if (cmd === 'webmcp') {
      const sub = positional[1];
      const leaseId = positional[2];
      if (sub === 'list') {
        if (!leaseId) throw new Error('Usage: kuroko webmcp list <sess_id>');
        const res = await callDaemon<{
          url: string;
          nativeAvailable: boolean;
          tools: Array<{
            name: string;
            description: string;
            source: string;
            readOnly?: boolean;
            inputSchema?: Record<string, unknown>;
          }>;
        }>(paths, 'webmcp.list', { leaseId, cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const tools = res.data?.tools ?? [];
        const lines = [
          `WebMCP tools on ${res.data?.url ?? leaseId} (native=${res.data?.nativeAvailable ? 'yes' : 'no'}, count=${tools.length}):`,
          ...(tools.length === 0
            ? ['  (no native WebMCP tools or HTML forms discovered on current page)']
            : tools.map(
                (t) =>
                  `  - ${t.name} [${t.source}${t.readOnly ? '/readOnly' : '/write'}]  ${t.description}`,
              )),
        ];
        printOutput(jsonMode, res.data, lines.join('\n'));
        return 0;
      }
      if (sub === 'call') {
        const tool = positional[3];
        if (!leaseId || !tool) {
          throw new Error('Usage: kuroko webmcp call <sess_id> <tool> [--args \'<JSON>\'] [--no-wait]');
        }
        let parsedArgs: Record<string, unknown> = {};
        const argsRaw = getStringFlag(flags, 'args');
        if (argsRaw) {
          try {
            parsedArgs = JSON.parse(argsRaw) as Record<string, unknown>;
          } catch {
            throw new Error('--args must be valid JSON object.');
          }
        }
        const noWait = getBoolFlag(flags, 'no-wait');
        const res = await callDaemon<{
          ok: boolean;
          source: string;
          snapId?: string;
          untrusted_content: string;
        }>(
          paths,
          'webmcp.call',
          { leaseId, tool, args: parsedArgs, noWait, cwd },
          { timeoutMs: noWait ? 60_000 : 180_000 },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const header = `[${res.status}] webmcp.${tool} (${res.data?.source ?? 'native'}) snap=${res.data?.snapId ?? '-'}`;
        printOutput(jsonMode, res, `${header}\n${res.data?.untrusted_content ?? ''}`);
        return 0;
      }
      throw new Error(`Unknown webmcp subcommand: "${sub ?? ''}". Expected list | call.`);
    }

    if (cmd === 'distill') {
      const sub = positional[1] ?? 'list';

      if (sub === 'start') {
        const leaseId = positional[2];
        if (!leaseId) throw new Error('Usage: kuroko distill start <sess_id>');
        const res = await callDaemon<{ lease: { leaseId: string; url: string }; startedAt: string }>(
          paths,
          'distill.start',
          { leaseId, cwd },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          `OK: recording same-origin JSON XHR/Fetch + Macro steps on lease ${leaseId} (url=${res.data?.lease.url ?? ''})`,
        );
        return 0;
      }

      if (sub === 'stop') {
        const leaseId = positional[2];
        const name = getStringFlag(flags, 'name') ?? positional[3];
        const kind = getStringFlag(flags, 'kind') === 'macro' ? 'macro' : 'api';
        if (!leaseId || !name) {
          throw new Error('Usage: kuroko distill stop <sess_id> --name <name> [--kind api|macro]');
        }
        const res = await callDaemon<{
          kind: 'api' | 'macro';
          draft?: { name: string; actionCount: number; filePath: string; origin: string };
          macro?: { name: string; steps: unknown[] };
          capturedExchanges: number;
          recordedSteps: number;
        }>(paths, 'distill.stop', { leaseId, name, kind, cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const d = res.data!;
        const msg =
          d.kind === 'api' && d.draft
            ? `OK: distilled "${d.draft.name}" (${d.draft.actionCount} actions from ${d.capturedExchanges} same-origin JSON exchanges) -> ${d.draft.filePath}\nReview via "kuroko distill read ${d.draft.name}" and approve via "kuroko distill approve ${d.draft.name}" (or kuroko ui).`
            : `OK: saved deterministic Macro "${d.macro?.name ?? name}" (${d.recordedSteps} steps)\nReplay anytime via: kuroko exec <sess_id> --macro ${d.macro?.name ?? name}`;
        printOutput(jsonMode, res.data, msg);
        return 0;
      }

      if (sub === 'list') {
        const res = await callDaemon<{
          drafts: Array<{ name: string; origin: string; actionCount: number; createdAt: string }>;
          macros: Array<{ name: string; steps: unknown[]; createdAt: string }>;
        }>(paths, 'distill.list', { cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const drafts = res.data?.drafts ?? [];
        const macros = res.data?.macros ?? [];
        const lines = [
          `Pending API Drafts (${drafts.length}):`,
          ...(drafts.length === 0
            ? ['  (none)']
            : drafts.map((d) => `  - ${d.name}  (${d.origin}, ${d.actionCount} actions, created ${d.createdAt})`)),
          '',
          `Saved Macros (${macros.length}):`,
          ...(macros.length === 0
            ? ['  (none)']
            : macros.map((m) => `  - ${m.name}  (${m.steps.length} steps, created ${m.createdAt})`)),
        ];
        printOutput(jsonMode, res.data, lines.join('\n'));
        return 0;
      }

      if (sub === 'read' || sub === 'show') {
        const name = positional[2];
        if (!name) throw new Error('Usage: kuroko distill read <draft-name>');
        const res = await callDaemon<{ name: string; content: string }>(paths, 'distill.readDraft', {
          name,
          cwd,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res.data, res.data?.content ?? '');
        return 0;
      }

      if (sub === 'approve') {
        const name = positional[2];
        if (!name) throw new Error('Usage: kuroko distill approve <draft-name> [--file <override.yaml>] [--yes]');
        const overrideFile = getStringFlag(flags, 'file');
        const content = overrideFile ? fs.readFileSync(path.resolve(cwd, overrideFile), 'utf8') : undefined;
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `distill approve ${name}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon<{ connectorName: string; filename: string }>(
          paths,
          'distill.approveDraft',
          { name, content, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          `OK: promoted distilled draft "${name}" into active YAML API plugin "${res.data?.connectorName}" (${res.data?.filename}).\nInspect via: kuroko get spec ${res.data?.connectorName}`,
        );
        return 0;
      }

      if (sub === 'discard') {
        const name = positional[2];
        if (!name) throw new Error('Usage: kuroko distill discard <draft-name> [--yes]');
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `distill discard ${name}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon<{ name: string; deleted: boolean }>(
          paths,
          'distill.discardDraft',
          { name, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          res.data?.deleted ? `Discarded API draft "${name}".` : `Draft "${name}" not found.`,
        );
        return 0;
      }

      if (sub === 'delete-macro') {
        const name = positional[2];
        if (!name) throw new Error('Usage: kuroko distill delete-macro <macro-name> [--yes]');
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `distill delete-macro ${name}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon<{ name: string; deleted: boolean }>(
          paths,
          'distill.deleteMacro',
          { name, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          res.data?.deleted ? `Deleted Macro "${name}".` : `Macro "${name}" not found.`,
        );
        return 0;
      }

      throw new Error(
        `Unknown distill subcommand: "${sub}". Expected start | stop | list | read | approve | discard | delete-macro.`,
      );
    }

    if (cmd === 'watch') {
      const leaseId = positional[1];
      if (!leaseId) throw new Error('Usage: kuroko watch <sess_id> [--ttl 10m] [--open]');
      const ttl = getStringFlag(flags, 'ttl');
      const res = await callDaemon<{
        profile: string;
        url: string;
        port: number;
        expiresAt: string;
      }>(paths, 'session.watch', { leaseId, ttl, cwd });
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      if (getBoolFlag(flags, 'open') && !jsonMode && res.data?.url) {
        openUrlInHostBrowser(res.data.url);
      }
      printOutput(
        jsonMode,
        res,
        `On-demand Live Watch ready for lease "${leaseId}" (expires ${res.data?.expiresAt}):\n${res.data?.url}`,
      );
      return 0;
    }

    if (cmd === 'wait-human') {
      const leaseId = positional[1];
      if (!leaseId) throw new Error('Usage: kuroko wait-human <sess_id> [--timeout 2m] [--poll-ms 1200]');
      const timeout = getStringFlag(flags, 'timeout') ?? '120s';
      const pollMs = getNumberFlag(flags, 'poll-ms');
      const res = await callDaemon<{
        cleared: boolean;
        status: string;
        url: string;
        waitedMs: number;
      }>(
        paths,
        'session.waitHuman',
        { leaseId, timeout, pollMs, cwd },
        { timeoutMs: 310_000 },
      );
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      printOutput(
        jsonMode,
        res,
        `[${res.status}] human blocker cleared on ${leaseId} in ${res.data?.waitedMs}ms (url=${res.data?.url})`,
      );
      return 0;
    }

    if (cmd === 'agent' || cmd === 'agents') {
      const sub = positional[1] ?? 'list';

      if (sub === 'list') {
        const res = await callDaemon<{
          agents: Array<{
            id: string;
            label: string;
            tokenPrefix: string;
            paused: boolean;
            defaultPermission: string;
            accountPermissions: Record<string, string>;
            maxConcurrentSessions: number;
          }>;
          caller: { agentId: string; isRegistered: boolean; isAnonymous: boolean; isDefaultLocal: boolean };
        }>(paths, 'agent.list', { cwd });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const agents = res.data?.agents ?? [];
        const callerStr = res.data?.caller
          ? `Current caller: ${res.data.caller.agentId} (${res.data.caller.isRegistered ? 'authenticated' : res.data.caller.isAnonymous ? 'anonymous' : 'default-local'})`
          : '';
        const lines = [
          callerStr,
          ...(agents.length === 0
            ? ['(no registered agents — running in adaptive single-user mode; run `kuroko agent create <id>` to enable multi-agent governance)']
            : agents.map(
                (a) =>
                  `${a.id.padEnd(18)} [${a.paused ? 'PAUSED' : a.defaultPermission}]  token=${a.tokenPrefix}...  max_sessions=${a.maxConcurrentSessions}${Object.keys(a.accountPermissions).length ? `  overrides=${JSON.stringify(a.accountPermissions)}` : ''}`,
              )),
        ];
        printOutput(jsonMode, res.data, lines.join('\n'));
        return 0;
      }

      if (sub === 'create') {
        const agentId = positional[2];
        if (!agentId) {
          throw new Error(
            'Usage: kuroko agent create <id> [--label "..."] [--permission autonomous|require-approval|read-only|paused] [--max-sessions 6] [--notes "..."]',
          );
        }
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `agent create ${agentId}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon<{
          record: { id: string; label: string; defaultPermission: string };
          token: string;
        }>(
          paths,
          'agent.create',
          {
            id: agentId,
            label: getStringFlag(flags, 'label'),
            defaultPermission: getStringFlag(flags, 'permission') ?? 'require-approval',
            maxConcurrentSessions: getNumberFlag(flags, 'max-sessions'),
            notes: getStringFlag(flags, 'notes'),
            cwd,
          },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          [
            `OK: created agent "${res.data?.record.id}" (defaultPermission=${res.data?.record.defaultPermission})`,
            'One-time KUROKO_AGENT_TOKEN (save now — only SHA-256 hash is stored):',
            `KUROKO_AGENT_TOKEN=${res.data?.token}`,
          ].join('\n'),
        );
        return 0;
      }

      if (sub === 'rotate-token') {
        const agentId = positional[2];
        if (!agentId) throw new Error('Usage: kuroko agent rotate-token <id>');
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `agent rotate-token ${agentId}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon<{ record: { id: string }; token: string }>(
          paths,
          'agent.rotateToken',
          { id: agentId, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          `OK: rotated token for agent "${agentId}".\nKUROKO_AGENT_TOKEN=${res.data?.token}`,
        );
        return 0;
      }

      if (sub === 'pause' || sub === 'resume') {
        const agentId = positional[2];
        if (!agentId) throw new Error(`Usage: kuroko agent ${sub} <id>`);
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `agent ${sub} ${agentId}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon<{ agent: { id: string; paused: boolean }; revokedLeases?: number }>(
          paths,
          sub === 'pause' ? 'agent.pause' : 'agent.resume',
          { id: agentId, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          sub === 'pause'
            ? `PAUSED agent "${agentId}" (revoked ${res.data?.revokedLeases ?? 0} active lease(s)).`
            : `RESUMED agent "${agentId}".`,
        );
        return 0;
      }

      if (sub === 'grant') {
        const agentId = positional[2];
        const accountId = positional[3];
        const perm = positional[4];
        if (!agentId || !accountId || !perm) {
          throw new Error(
            'Usage: kuroko agent grant <agent_id> <account_id> <autonomous|require-approval|read-only|paused|default>',
          );
        }
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `agent grant ${agentId} ${accountId} ${perm}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon(
          paths,
          'agent.grant',
          { agentId, accountId, permission: perm, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          `OK: set agent "${agentId}" permission on account "${accountId}" -> ${perm}`,
        );
        return 0;
      }

      if (sub === 'set-default') {
        const agentId = positional[2];
        const perm = positional[3];
        if (!agentId || !perm) {
          throw new Error(
            'Usage: kuroko agent set-default <agent_id> <autonomous|require-approval|read-only|paused>',
          );
        }
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `agent set-default ${agentId} ${perm}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon(
          paths,
          'agent.setDefaultPermission',
          { id: agentId, permission: perm, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res.data, `OK: agent "${agentId}" default permission -> ${perm}`);
        return 0;
      }

      if (sub === 'revoke' || sub === 'remove' || sub === 'rm') {
        const agentId = positional[2];
        if (!agentId) throw new Error('Usage: kuroko agent revoke <id>');
        const auth = await resolveControlPlaneAdminToken(
          paths,
          `agent revoke ${agentId}`,
          getBoolFlag(flags, 'yes'),
        );
        const res = await callDaemon<{ id: string; deleted: boolean; revokedLeases: number }>(
          paths,
          'agent.revoke',
          { id: agentId, cwd },
          { adminToken: auth.adminToken },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res.data,
          res.data?.deleted
            ? `Revoked agent "${agentId}" (closed ${res.data.revokedLeases} lease(s)).`
            : `Agent "${agentId}" not found.`,
        );
        return 0;
      }

      throw new Error(
        `Unknown agent subcommand: "${sub}". Expected list | create | rotate-token | pause | resume | grant | set-default | revoke.`,
      );
    }

    if (cmd === 'approvals') {
      const includeHistory = getBoolFlag(flags, 'all');
      const res = await callDaemon<{
        pending: Array<{
          id: string;
          agentId: string;
          accountId?: string;
          action: string;
          summary: string;
          expiresAt: string;
        }>;
        recent?: Array<{
          id: string;
          status: string;
          agentId: string;
          action: string;
          summary: string;
          decidedAt?: string;
        }>;
      }>(paths, 'approval.list', { includeHistory, cwd });
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      const pending = res.data?.pending ?? [];
      const history = res.data?.recent ?? [];
      const lines = [
        `Pending Approvals (${pending.length}):`,
        ...(pending.length === 0
          ? ['  (none)']
          : pending.map(
              (p) =>
                `  - ${p.id}  agent=${p.agentId}${p.accountId ? ` account=${p.accountId}` : ''}  ${p.action} — ${p.summary}  (expires ${p.expiresAt})`,
            )),
        ...(includeHistory && history.length > 0
          ? [
              '',
              `History (${history.length}):`,
              ...history.map(
                (h) => `  - ${h.id} [${h.status}] agent=${h.agentId} ${h.action} — ${h.summary}`,
              ),
            ]
          : []),
      ];
      printOutput(jsonMode, res.data, lines.join('\n'));
      return 0;
    }

    if (cmd === 'approve' || cmd === 'deny') {
      const approvalId = positional[1];
      if (!approvalId) {
        throw new Error(
          cmd === 'approve'
            ? 'Usage: kuroko approve <approval_id>'
            : 'Usage: kuroko deny <approval_id> [--reason "..."]',
        );
      }
      const auth = await resolveControlPlaneAdminToken(
        paths,
        `${cmd} ${approvalId}`,
        getBoolFlag(flags, 'yes'),
      );
      const res = await callDaemon<{ approval: { id: string; status: string; summary: string } }>(
        paths,
        cmd === 'approve' ? 'approval.approve' : 'approval.deny',
        { id: approvalId, reason: getStringFlag(flags, 'reason'), cwd },
        { adminToken: auth.adminToken },
      );
      assertIpcOk(res, jsonMode);
      if (!res.ok) return 1;
      printOutput(
        jsonMode,
        res.data,
        `OK: ${cmd === 'approve' ? 'approved' : 'denied'} ${res.data?.approval.id} (${res.data?.approval.summary})`,
      );
      return 0;
    }

    // --- Browser Lifecycle (v1.0: install & extension handoff) ---
    if (cmd === 'browser') {
      const sub = positional[1];
      if (sub === 'install') {
        const channel = (getStringFlag(flags, 'channel') ?? 'Stable') as CftChannel;
        const dryRun = getBoolFlag(flags, 'dry-run');
        const metadataUrl = getStringFlag(flags, 'metadata-url');
        const res = await installChromeForTesting({
          paths,
          channel,
          metadataUrl,
          dryRun,
          onStatus: (msg) => {
            if (!jsonMode) process.stderr.write(`${msg}\n`);
          },
        });
        if (!dryRun && getBoolFlag(flags, 'use-managed')) {
          const cfg = loadConfig(paths);
          cfg.browser.executable = 'managed';
          saveConfig(paths, cfg);
        }
        new AuditLogger(paths).log({
          action: 'browser.install',
          risk: 'local',
          status: 'ok',
          cwd,
          target: `${res.channel}/${res.version}/${res.platform}`,
          detail: dryRun ? 'dry_run' : res.executablePath,
        });
        const text = dryRun
          ? `Dry run: Chrome for Testing ${res.version} (${res.channel}, ${res.platform})\n  url: ${res.downloadUrl}\n  target: ${res.installDir}`
          : `OK: installed Chrome for Testing ${res.version} (${res.platform})\n  executable: ${res.executablePath}`;
        printOutput(jsonMode, res, text);
        return 0;
      }

      if (sub === 'handoff') {
        const ttl = getStringFlag(flags, 'ttl') ?? '2m';
        const res = await callDaemon<{
          profile: string;
          port: number;
          pairingCode: string;
          endpointUrl: string;
          expiresAt: string;
        }>(paths, 'browser.handoff', { cwd, profile, ttl });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        const lines = [
          `Single-use session handoff receiver ready for profile "${res.data?.profile}" (expires ${res.data?.expiresAt})`,
          'Paste this one-time pairing code into the kuroko Session Handoff Chrome extension:',
          res.data?.pairingCode ?? '',
        ];
        printOutput(jsonMode, res, lines.join('\n'));
        return 0;
      }

      if (sub === 'handoff-stop') {
        const res = await callDaemon<{ stopped: boolean }>(paths, 'browser.handoffStop', {
          cwd,
          profile,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res,
          res.data?.stopped ? 'Stopped session handoff receiver.' : 'No active handoff receiver.',
        );
        return 0;
      }

      throw new Error(
        `Browser subcommand "${sub ?? ''}" was consolidated in kuroko v1.0. Use "kuroko session <open|list|snap|read|close>", "kuroko exec <sess_id> --plan '...'", "kuroko read <url>", or "kuroko watch <sess_id>". (Kept under "kuroko browser": install | handoff | handoff-stop)`,
      );
    }

    // --- Non-Browser State-changing Actions: kuroko act ... ---
    if (cmd === 'act') {
      const action = positional[1];

      if (action && (action.startsWith('browser-') || action === 'vault-capture')) {
        throw new Error(
          `"kuroko act ${action}" was replaced in kuroko v1.0 by atomic batch execution. Open a Tab Lease with "kuroko session open [url] [--account <id>]" and execute steps via "kuroko exec <sess_id> --plan '[...]'" (supports click, type, select, press, scroll, wait, fill_secret, fill_totp, fill_form, upload, capture, read).`,
        );
      }

      if (action === 'vault-capture-download') {
        const asKey = getStringFlag(flags, 'as');
        if (!asKey) {
          throw new Error(
            'Usage: kuroko act vault-capture-download --as <KEY_NAME> [--file <filename>] [--keep]',
          );
        }
        const res = await callDaemon<{
          vaultKey: string;
          filename: string;
          bytes: number;
          mask: string;
          shredded: boolean;
        }>(paths, 'act.vaultCaptureDownload', {
          asKey,
          filename: getStringFlag(flags, 'file'),
          keep: getBoolFlag(flags, 'keep'),
          cwd,
          profile,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res,
          `OK: stored download "${res.data?.filename}" (${res.data?.bytes} bytes) into vault://${res.data?.vaultKey} (mask=${res.data?.mask}, shredded=${res.data?.shredded})`,
        );
        return 0;
      }

      if (action === 'env-write') {
        const key = getStringFlag(flags, 'key');
        const file = getStringFlag(flags, 'file') ?? '.env';
        if (!key) throw new Error('Usage: kuroko act env-write --key <VAULT_KEY> [--env <ENV_VAR>] --file <path>');
        const result = await writeEnvSecret({
          paths,
          vaultKey: key,
          envName: getStringFlag(flags, 'env'),
          file,
          cwd,
        });
        printOutput(
          jsonMode,
          result,
          `OK: wrote ${result.envName} from vault://${result.vaultKey} to ${result.file} (verified gitignored)`,
        );
        return 0;
      }

      if (action === 'ctx-save') {
        const relPath = positional[2];
        let content = getStringFlag(flags, 'content');
        const fromFile = getStringFlag(flags, 'file');
        if (!content && fromFile) {
          content = fs.readFileSync(path.resolve(cwd, fromFile), 'utf8');
        }
        if (!relPath || !content) {
          throw new Error('Usage: kuroko act ctx-save sites/<name>.md --content "..."');
        }
        const res = await callDaemon<{ saved: string }>(paths, 'act.ctxSave', {
          path: relPath,
          content,
          cwd,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res, `OK: saved and mounted site recipe "${res.data?.saved}"`);
        return 0;
      }

      if (action === 'mail-otp') {
        const from = getStringFlag(flags, 'from');
        if (!from) throw new Error('Usage: kuroko act mail-otp --from <domain> [--since 5m]');
        const res = await callDaemon<{ untrusted_content?: string }>(paths, 'act.connectorExec', {
          connector: 'mail-otp',
          action: 'fetch',
          args: { from, since: getStringFlag(flags, 'since') ?? '5m' },
          cwd,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res, res.data?.untrusted_content ?? '');
        return 0;
      }

      if (action === 'mail-open-link') {
        const from = getStringFlag(flags, 'from');
        if (!from) throw new Error('Usage: kuroko act mail-open-link --from <domain> [--since 5m]');
        const res = await callDaemon<{
          provider: string;
          openedHost: string;
          pageUrl: string;
          pageTitle: string;
        }>(paths, 'act.mailOpenLink', {
          from,
          since: getStringFlag(flags, 'since') ?? '5m',
          cwd,
          profile,
        });
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(
          jsonMode,
          res,
          `[${res.status}] blindly opened activation link on ${res.data?.openedHost} (provider=${res.data?.provider}, page="${res.data?.pageTitle || 'untitled'}")`,
        );
        return 0;
      }

      if (action === 'api') {
        const connector = positional[2];
        const apiAction = positional[3];
        if (!connector || !apiAction) {
          throw new Error('Usage: kuroko act api <connector> <action> [--<param> <val>...] [--no-wait]');
        }
        const noWait = getBoolFlag(flags, 'no-wait');
        const approvalTimeout = getStringFlag(flags, 'approval-timeout');
        const apiArgs: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(flags)) {
          if (k === 'json' || k === 'profile' || k === 'no-wait' || k === 'approval-timeout') continue;
          apiArgs[k] = v;
        }
        const waitBudgetMs = noWait
          ? 60_000
          : Math.max(180_000, (approvalTimeout ? parseDurationMs(approvalTimeout) : 120_000) + 30_000);
        const res = await callDaemon<{ untrusted_content?: string }>(
          paths,
          'act.connectorExec',
          {
            connector,
            action: apiAction,
            args: apiArgs,
            noWait,
            approvalTimeout,
            cwd,
          },
          { timeoutMs: waitBudgetMs },
        );
        assertIpcOk(res, jsonMode);
        if (!res.ok) return 1;
        printOutput(jsonMode, res, res.data?.untrusted_content ?? '');
        return 0;
      }

      throw new Error(`Unknown "kuroko act" command: "${action ?? ''}"`);
    }

    // --- Safe Secret Execution: kuroko run --with K1,K2 -- <cmd...> ---
    if (cmd === 'run') {
      const withFlag = getStringFlag(flags, 'with');
      if (!withFlag) {
        throw new Error('Usage: kuroko run --with <KEY1,KEY2> -- <command...>');
      }
      const keys = withFlag
        .split(',')
        .map((k) => k.trim())
        .filter(Boolean);
      const commandArgs = passthrough.length > 0 ? passthrough : positional.slice(1);
      return await runWithSecrets({ paths, keys, commandArgs, cwd });
    }

    throw new Error(`Unknown command: "${cmd}". Run "kuroko --help" for usage.`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (jsonMode) {
      process.stdout.write(`${JSON.stringify({ ok: false, status: 'ERROR', error: message }, null, 2)}\n`);
    } else {
      process.stderr.write(`ERROR: ${message}\n`);
    }
    return 1;
  }
}
