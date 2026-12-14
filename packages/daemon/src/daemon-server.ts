import fs from 'node:fs';
import net from 'node:net';
import {
  AccountManager,
  AgentManager,
  AuditLogger,
  ContextManager,
  encodeNdjson,
  ensureKurokoDirs,
  EphemeralAllowStore,
  findAccountPreset,
  loadConfig,
  loadPolicy,
  parseDurationMs,
  resolveEffectiveAccountPermission,
  saveConfig,
  wrapUntrustedContent,
  type AccountPermissionLevel,
  type AccountRecord,
  type AgentAccountPermission,
  type BrowserEnginePreference,
  type IpcRequest,
  type IpcResponse,
  type KurokoConfig,
  type KurokoPaths,
  type KurokoPolicy,
  type PermissionMode,
  type ResolvedCallerIdentity,
} from '@kuroko/core';
import { ConnectorRegistry, resolveActivationLinkInternal } from '@kuroko/connectors';
import {
  queryHostChromeBookmarks,
  queryHostChromeHistory,
  queryHostFirefoxBookmarks,
  queryHostFirefoxHistory,
} from '@kuroko/host-bridge';
import {
  createVaultProvider,
  getPolicyLockStatus,
  initDaemonControlToken,
  lockPolicy,
  parseTotpInput,
  siteCredentialKey,
  unlockPolicy,
  verifyControlToken,
  type VaultProvider,
} from '@kuroko/vault';
import { ApprovalQueue } from './approval-queue.js';
import { BrowserManager, PolicyBlockedError } from './browser-manager.js';
import { readBundledNativePluginYaml } from './bundled-catalog.js';
import { buildCapabilitiesSnapshot, enrichAccount } from './capabilities.js';
import { instantiateMacroSteps } from './distiller.js';
import {
  planContainsWriteStep,
  summarizeExecPlanForApproval,
  validateExecPlan,
  type ExecPlanStep,
  type PlanReturnMode,
} from './plan-types.js';
import { DashboardUiServer } from './ui-server.js';

export class KurokoDaemonServer {
  private server: net.Server | null = null;
  private config: KurokoConfig;
  private policy: KurokoPolicy;
  private readonly audit: AuditLogger;
  private readonly contexts: ContextManager;
  private readonly accounts: AccountManager;
  private readonly agents: AgentManager;
  private readonly approvals: ApprovalQueue;
  private readonly vault: VaultProvider;
  private readonly connectors: ConnectorRegistry;
  private readonly allowStore: EphemeralAllowStore;
  private readonly browsers: BrowserManager;
  private uiServer: DashboardUiServer | null = null;
  private ttlTimer?: NodeJS.Timeout;
  private startedAt = Date.now();
  private controlToken = '';
  private controlTokenSource: 'env' | 'os-keychain' | 'ephemeral-memory' = 'ephemeral-memory';

  constructor(private readonly paths: KurokoPaths, vaultOverride?: VaultProvider) {
    ensureKurokoDirs(paths);
    this.config = loadConfig(paths);
    this.policy = loadPolicy(paths);
    this.audit = new AuditLogger(paths);
    this.contexts = new ContextManager(paths);
    this.accounts = new AccountManager(paths);
    this.agents = new AgentManager(paths);
    this.approvals = new ApprovalQueue();
    this.vault = vaultOverride ?? createVaultProvider(paths, this.config);
    this.connectors = new ConnectorRegistry(paths);
    this.allowStore = new EphemeralAllowStore();
    this.browsers = new BrowserManager(paths, this.config, this.policy, this.vault, this.allowStore);
  }

  /** Returns the active in-memory 256-bit Control-Plane token (for in-process UI & tests). */
  getControlToken(): string {
    return this.controlToken;
  }

  private requiresControlPlaneAuth(method: string, params: Record<string, unknown>): boolean {
    if (method === 'mode.set') {
      // Tightening back to standard is fail-safe; switching to YOLO requires human admin auth
      return String(params.mode ?? '').toLowerCase() === 'yolo';
    }
    return (
      method === 'mode.resume' ||
      method === 'policy.unlock' ||
      method === 'allow.add' ||
      method === 'account.save' ||
      method === 'account.setPermission' ||
      method === 'account.remove' ||
      method === 'account.markLoggedIn' ||
      method === 'vault.set' ||
      method === 'vault.totpSet' ||
      method === 'vault.delete' ||
      method === 'ctx.mount' ||
      method === 'ui.start' ||
      method === 'ui.stop' ||
      method === 'daemon.stop' ||
      method === 'agent.create' ||
      method === 'agent.rotateToken' ||
      method === 'agent.revoke' ||
      method === 'agent.pause' ||
      method === 'agent.resume' ||
      method === 'agent.grant' ||
      method === 'agent.setDefaultPermission' ||
      method === 'approval.approve' ||
      method === 'approval.deny' ||
      method === 'distill.approveDraft' ||
      method === 'distill.discardDraft' ||
      method === 'distill.deleteMacro'
    );
  }

  private refreshConfigs(): void {
    this.config = loadConfig(this.paths);
    this.policy = loadPolicy(this.paths);
    this.browsers.reloadConfigAndPolicy(this.config, this.policy);
  }

  async start(): Promise<void> {
    const ctrl = await initDaemonControlToken(this.paths, this.config);
    this.controlToken = ctrl.token;
    this.controlTokenSource = ctrl.source;

    if (process.platform !== 'win32' && fs.existsSync(this.paths.socketPath)) {
      try {
        fs.unlinkSync(this.paths.socketPath);
      } catch {
        // ignore
      }
    }

    const server = net.createServer((socket) => {
      let buffer = '';
      socket.setEncoding('utf8');
      socket.on('data', (chunk: string) => {
        buffer += chunk;
        let idx: number;
        while ((idx = buffer.indexOf('\n')) !== -1) {
          const line = buffer.slice(0, idx).trim();
          buffer = buffer.slice(idx + 1);
          if (!line) continue;
          void this.handleRawLine(line).then((resp) => {
            if (!socket.destroyed) {
              socket.write(encodeNdjson(resp));
            }
          });
        }
      });
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.paths.socketPath, () => {
        server.off('error', reject);
        resolve();
      });
    });

    if (process.platform !== 'win32') {
      try {
        fs.chmodSync(this.paths.socketPath, 0o600);
      } catch {
        // ignore
      }
    }

    fs.writeFileSync(this.paths.pidFile, `${process.pid}\n`, { encoding: 'utf8', mode: 0o600 });
    this.server = server;
    this.startedAt = Date.now();

    // Background TTL expiration sweeper every 30s
    this.ttlTimer = setInterval(() => {
      this.contexts.pruneExpired();
    }, 30_000);
    this.ttlTimer.unref();
  }

  async stop(): Promise<void> {
    if (this.ttlTimer) clearInterval(this.ttlTimer);
    this.approvals.clearAll();
    if (this.uiServer) {
      await this.uiServer.stop().catch(() => {});
      this.uiServer = null;
    }
    await this.browsers.closeAll();
    if (this.server) {
      await new Promise<void>((resolve) => {
        this.server!.close(() => resolve());
      });
      this.server = null;
    }
    if (process.platform !== 'win32' && fs.existsSync(this.paths.socketPath)) {
      try {
        fs.unlinkSync(this.paths.socketPath);
      } catch {
        // ignore
      }
    }
    if (fs.existsSync(this.paths.pidFile)) {
      try {
        fs.unlinkSync(this.paths.pidFile);
      } catch {
        // ignore
      }
    }
  }

  private async handleRawLine(line: string): Promise<IpcResponse> {
    let req: IpcRequest;
    try {
      req = JSON.parse(line) as IpcRequest;
    } catch {
      return { id: 'invalid', ok: false, status: 'ERROR', error: 'Malformed JSON-RPC request' };
    }

    try {
      this.refreshConfigs();
      return await this.dispatch(req);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isPolicyBlock = err instanceof PolicyBlockedError;
      this.audit.log({
        action: req.method,
        risk: req.method.startsWith('act.') ? 'write' : 'read',
        status: isPolicyBlock ? 'blocked' : 'error',
        cwd: typeof req.params?.cwd === 'string' ? req.params.cwd : undefined,
        detail: msg,
      });
      return {
        id: req.id,
        ok: false,
        status: isPolicyBlock ? 'BLOCKED_BY_POLICY' : 'ERROR',
        error: msg,
      };
    }
  }

  private resolveProfile(params: Record<string, unknown>): {
    profile: string;
    cwd?: string;
    untrustedProjectWarning?: string;
  } {
    const cwd = typeof params.cwd === 'string' ? params.cwd : undefined;
    const explicitProfile =
      typeof params.profile === 'string' && params.profile !== 'auto' ? params.profile : undefined;
    const eff = this.contexts.resolveEffectiveState(this.config.browser.default_profile, cwd);
    return {
      profile: explicitProfile ?? eff.profile,
      cwd,
      untrustedProjectWarning: eff.untrustedProjectWarning,
    };
  }

  private async enforceAccountAccess(options: {
    id: string;
    caller: ResolvedCallerIdentity;
    account: AccountRecord | null;
    isWrite: boolean;
    action: string;
    target: string;
    summary: string;
    preview?: string;
    sessionId?: string;
    cwd?: string;
    profile?: string;
    noWait?: boolean;
    approvalTimeoutMs?: number;
  }): Promise<IpcResponse | null> {
    const { id, caller, account, isWrite, action, target, summary, preview, sessionId, cwd, profile } = options;
    if (!account) return null;

    const effPerm = resolveEffectiveAccountPermission({
      globalPaused: Boolean(this.config.permissions.agent_paused),
      caller,
      account,
    });

    if (effPerm === 'paused') {
      const detail = caller.isAnonymous
        ? `Anonymous caller denied access to registered account "${account.id}". Set KUROKO_AGENT_TOKEN.`
        : `Effective permission=paused (agent=${caller.agentId}, account=${account.id})`;
      this.audit.log({
        action,
        risk: isWrite ? 'write' : 'read',
        status: 'blocked',
        agentId: caller.agentId,
        sessionId,
        cwd,
        profile,
        target: account.id,
        detail,
      });
      return {
        id,
        ok: false,
        status: caller.isAnonymous ? 'AGENT_AUTH_REQUIRED' : 'BLOCKED_BY_POLICY',
        error: caller.isAnonymous
          ? `Registered agents exist: accessing account "${account.id}" requires a valid KUROKO_AGENT_TOKEN.`
          : `Access denied for agent "${caller.agentId}" on account "${account.label}" (${account.id}): effective permission is "paused".`,
      };
    }

    if (isWrite && effPerm === 'read-only') {
      this.audit.log({
        action,
        risk: 'write',
        status: 'blocked',
        agentId: caller.agentId,
        sessionId,
        cwd,
        profile,
        target: account.id,
        detail: `Effective permission=read-only (agent=${caller.agentId}, account=${account.id})`,
      });
      return {
        id,
        ok: false,
        status: 'BLOCKED_BY_POLICY',
        error: `Agent "${caller.agentId}" has read-only permission on account "${account.label}" (${account.id}). Write action "${action}" blocked.`,
      };
    }

    if (isWrite && effPerm === 'require-approval') {
      const timeoutMs =
        options.approvalTimeoutMs ?? parseDurationMs(this.config.permissions.approval_timeout || '120s');
      const approvalReq = this.approvals.create({
        agentId: caller.agentId,
        accountId: account.id,
        sessionId,
        action,
        target,
        summary,
        preview,
        timeoutMs,
      });
      this.audit.log({
        action,
        risk: 'write',
        status: 'pending_approval',
        agentId: caller.agentId,
        sessionId,
        cwd,
        profile,
        target: account.id,
        detail: `approvalId=${approvalReq.id} summary=${summary.slice(0, 120)}`,
      });

      if (options.noWait) {
        return {
          id,
          ok: false,
          status: 'PENDING_APPROVAL',
          data: { approval: approvalReq },
          error: `Action requires human approval (${approvalReq.id}). Approve via "kuroko approve ${approvalReq.id}" or kuroko ui.`,
        };
      }

      const decision = await this.approvals.waitForDecision(approvalReq.id);
      if (decision.status !== 'approved') {
        this.audit.log({
          action,
          risk: 'write',
          status: 'blocked',
          agentId: caller.agentId,
          sessionId,
          cwd,
          profile,
          target: account.id,
          detail: `approval=${decision.status} id=${decision.id} reason=${decision.reason ?? ''}`,
        });
        return {
          id,
          ok: false,
          status: 'BLOCKED_BY_POLICY',
          data: { approval: decision },
          error: `Approval ${decision.id} ${decision.status}${decision.reason ? `: ${decision.reason}` : ''}`,
        };
      }
    }

    return null;
  }

  private async dispatch(req: IpcRequest): Promise<IpcResponse> {
    const { id, method, params = {} } = req;
    const { profile, cwd, untrustedProjectWarning } = this.resolveProfile(params);
    const isAdminAuthenticated = verifyControlToken(this.controlToken, req.adminToken);

    // Resolve caller agent identity from KUROKO_AGENT_TOKEN (unforgeable SHA-256 hash match)
    const caller = this.agents.resolveCallerIdentity(
      req.agentToken,
      Boolean(this.config.permissions.require_agent_token),
    );

    // Control-Plane vs Data-Plane separation: reject unauthenticated IPC calls for human-only mutations
    if (this.requiresControlPlaneAuth(method, params)) {
      if (!isAdminAuthenticated) {
        this.audit.log({
          action: method,
          risk: 'write',
          status: 'blocked',
          agentId: caller.agentId,
          cwd,
          profile,
          detail: `ADMIN_AUTH_REQUIRED (control-plane IPC rejected; tokenSource=${this.controlTokenSource})`,
        });
        return {
          id,
          ok: false,
          status: 'ADMIN_AUTH_REQUIRED',
          error:
            `Control-plane operation "${method}" requires human admin authorization. Perform it in "kuroko ui" or from an interactive human terminal (or set KUROKO_ADMIN_TOKEN).`,
        };
      }
    }

    // Reject explicitly supplied invalid/revoked KUROKO_AGENT_TOKEN on non-admin requests
    if (caller.authError && !isAdminAuthenticated) {
      this.audit.log({
        action: method,
        risk: 'read',
        status: 'blocked',
        agentId: 'anonymous',
        cwd,
        detail: caller.authError,
      });
      return {
        id,
        ok: false,
        status: 'AGENT_AUTH_REQUIRED',
        error: caller.authError,
      };
    }

    // Enforce OS Keychain / HMAC policy lock integrity before executing agent-facing operations
    const bypassIntegrityCheck =
      method.startsWith('daemon.') ||
      method.startsWith('policy.') ||
      method.startsWith('ui.') ||
      method.startsWith('mode.') ||
      method.startsWith('allow.') ||
      method.startsWith('agent.') ||
      method.startsWith('approval.') ||
      method === 'capabilities.get' ||
      method === 'account.list' ||
      method === 'account.save' ||
      method === 'account.setPermission' ||
      method === 'account.remove' ||
      method === 'account.login' ||
      method === 'account.markLoggedIn' ||
      method === 'distill.approveDraft' ||
      method === 'distill.discardDraft' ||
      method === 'distill.deleteMacro';
    if (!bypassIntegrityCheck) {
      // Global Kill-Switch check
      if (this.config.permissions.agent_paused) {
        this.audit.log({
          action: method,
          risk: method.startsWith('act.') || method === 'exec.plan' ? 'write' : 'read',
          status: 'blocked',
          agentId: caller.agentId,
          cwd,
          profile,
          detail: 'AGENT_PAUSED (Global Kill-Switch active)',
        });
        return {
          id,
          ok: false,
          status: 'BLOCKED_BY_POLICY',
          error:
            'Agent access is currently paused by the user (Kill-Switch active). Ask the user to run "kuroko resume" or resume in kuroko ui.',
        };
      }

      // Per-Agent Kill-Switch check
      if (caller.agent?.paused) {
        this.audit.log({
          action: method,
          risk: method.startsWith('act.') || method === 'exec.plan' ? 'write' : 'read',
          status: 'blocked',
          agentId: caller.agentId,
          cwd,
          profile,
          detail: `AGENT_INDIVIDUALLY_PAUSED (agent=${caller.agentId})`,
        });
        return {
          id,
          ok: false,
          status: 'BLOCKED_BY_POLICY',
          error: `Agent "${caller.agentId}" is individually paused by the user. Resume via "kuroko agent resume ${caller.agentId}" or kuroko ui.`,
        };
      }

      const lockStatus = await getPolicyLockStatus(this.paths, this.config);
      if (lockStatus.locked && !lockStatus.valid) {
        this.audit.log({
          action: method,
          risk: method.startsWith('act.') ? 'write' : 'read',
          status: 'blocked',
          agentId: caller.agentId,
          cwd,
          profile,
          detail: `POLICY_TAMPERED: ${lockStatus.reason ?? 'policy.yaml hash mismatch'}`,
        });
        return {
          id,
          ok: false,
          status: 'POLICY_TAMPERED',
          error:
            lockStatus.reason ??
            'policy.yaml was modified while locked. Run "kuroko policy lock" to re-sign or restore policy.yaml.',
        };
      }

      // Per-account permission guard for legacy browser profile reads & mutations
      const isBrowserRead =
        method === 'browser.open' ||
        method === 'browser.snapshot' ||
        method === 'browser.screenshot' ||
        method === 'browser.tabs' ||
        method === 'browser.network' ||
        method === 'browser.downloads' ||
        method === 'browser.switchTab' ||
        method === 'browser.waitHuman';
      const isBrowserMutation =
        method.startsWith('act.browser') ||
        method === 'act.vaultCapture' ||
        method === 'act.vaultCaptureDownload' ||
        method === 'act.mailOpenLink';

      if (isBrowserRead || isBrowserMutation) {
        const linkedAcct = this.accounts.findByProfile(profile);
        if (linkedAcct) {
          const denied = await this.enforceAccountAccess({
            id,
            caller,
            account: linkedAcct,
            isWrite: isBrowserMutation,
            action: method,
            target: linkedAcct.id,
            summary: `${method} on profile ${profile}`,
            cwd,
            profile,
            noWait: Boolean(params.noWait),
          });
          if (denied) return denied;
        }
      }
    }

    switch (method) {
      case 'daemon.ping':
        return { id, ok: true, status: 'READY', data: { pong: true, pid: process.pid } };

      case 'daemon.status':
        return {
          id,
          ok: true,
          status: 'READY',
          data: {
            pid: process.pid,
            uptimeSeconds: Math.round((Date.now() - this.startedAt) / 1000),
            socketPath: this.paths.socketPath,
            permissionMode: this.config.permissions.mode,
            runningBrowsers: this.browsers.getRunningProfiles(),
          },
        };

      case 'mode.get':
        return {
          id,
          ok: true,
          status: 'READY',
          data: {
            mode: this.config.permissions.mode,
            yoloBypassPolicy: this.config.permissions.yolo_bypass_policy,
          },
        };

      case 'mode.set': {
        const nextMode = String(params.mode ?? '') as PermissionMode;
        if (nextMode !== 'standard' && nextMode !== 'yolo') {
          throw new Error(`Invalid permission mode "${nextMode}". Expected "standard" or "yolo".`);
        }
        const cfg = loadConfig(this.paths);
        cfg.permissions.mode = nextMode;
        if (typeof params.yoloBypassPolicy === 'boolean') {
          cfg.permissions.yolo_bypass_policy = params.yoloBypassPolicy;
        }
        saveConfig(this.paths, cfg);
        this.refreshConfigs();
        this.audit.log({
          action: 'mode.set',
          risk: 'local',
          status: 'ok',
          cwd,
          detail: `mode=${nextMode} yolo_bypass_policy=${cfg.permissions.yolo_bypass_policy}`,
        });
        return {
          id,
          ok: true,
          status: 'READY',
          data: {
            mode: cfg.permissions.mode,
            yoloBypassPolicy: cfg.permissions.yolo_bypass_policy,
          },
        };
      }

      case 'mode.pause':
      case 'mode.resume': {
        const paused = method === 'mode.pause';
        const cfg = loadConfig(this.paths);
        cfg.permissions.agent_paused = paused;
        saveConfig(this.paths, cfg);
        this.refreshConfigs();
        this.audit.log({
          action: method,
          risk: 'local',
          status: 'ok',
          cwd,
          detail: `agent_paused=${paused}`,
        });
        return { id, ok: true, status: 'READY', data: { agentPaused: paused } };
      }

      case 'capabilities.get': {
        const engineStatus = this.browsers.getEngineAvailability();
        const snap = await buildCapabilitiesSnapshot({
          paths: this.paths,
          config: this.config,
          accounts: this.accounts,
          contexts: this.contexts,
          vault: this.vault,
          connectors: this.connectors,
          caller,
          lightpandaAvailable: engineStatus.lightpandaAvailable,
          activeLeases: this.browsers.listLeases(caller.agentId).length,
          cwd,
          includePaused: Boolean(params.includePaused),
        });
        this.audit.log({
          action: 'capabilities.get',
          risk: 'read',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          detail: `accounts=${snap.accounts.length} paused=${snap.agentPaused}`,
        });
        return { id, ok: true, status: 'READY', data: snap };
      }

      case 'account.list': {
        const vaultKeys = new Set((await this.vault.listMeta()).map((m) => m.key));
        const all = this.accounts.list();
        const items = [];
        for (const a of all) {
          items.push(await enrichAccount(a, vaultKeys, this.connectors));
        }
        return { id, ok: true, status: 'READY', data: { accounts: items } };
      }

      case 'account.save': {
        const idArg = typeof params.id === 'string' ? params.id : undefined;
        const providerArg = typeof params.provider === 'string' ? params.provider : undefined;
        const domainArg = typeof params.domain === 'string' ? params.domain : undefined;
        const preset = findAccountPreset(providerArg || idArg || domainArg || '');
        const existing = idArg ? this.accounts.get(idArg) : null;
        const domain = domainArg || existing?.domain || preset?.domain || '';
        const vaultKeys = { ...(existing?.vaultKeys ?? {}) };

        if (typeof params.password === 'string' && params.password.length > 0 && domain) {
          const pwKey = vaultKeys.password || siteCredentialKey(domain, 'password');
          await this.vault.setSecret(pwKey, params.password, { site: domain, field: 'password' });
          vaultKeys.password = pwKey;
        }
        if (typeof params.totp === 'string' && params.totp.trim().length > 0 && domain) {
          const totpKey = vaultKeys.totp || siteCredentialKey(domain, 'totp');
          const spec = parseTotpInput(params.totp.trim());
          await this.vault.setSecret(totpKey, JSON.stringify(spec), { site: domain, field: 'totp' });
          vaultKeys.totp = totpKey;
        }
        if (typeof params.apiKey === 'string' && params.apiKey.length > 0) {
          const apiKeyName =
            (typeof params.apiKeyName === 'string' && params.apiKeyName.trim()) ||
            vaultKeys.apiKey ||
            preset?.defaultApiKeyName ||
            `${(idArg || providerArg || 'CUSTOM').toUpperCase().replace(/[^A-Z0-9]+/g, '_')}_API_KEY`;
          await this.vault.setSecret(apiKeyName, params.apiKey, {
            site: domain || undefined,
            field: 'api_key',
          });
          vaultKeys.apiKey = apiKeyName;
        }

        const record = this.accounts.upsert({
          id: idArg,
          provider: providerArg,
          label: typeof params.label === 'string' ? params.label : undefined,
          domain: domain || undefined,
          loginUrl: typeof params.loginUrl === 'string' ? params.loginUrl : undefined,
          consoleUrl: typeof params.consoleUrl === 'string' ? params.consoleUrl : undefined,
          username: typeof params.username === 'string' ? params.username : undefined,
          permission: typeof params.permission === 'string' ? (params.permission as AccountPermissionLevel) : undefined,
          profile: typeof params.profile === 'string' ? params.profile : undefined,
          pluginName: typeof params.pluginName === 'string' ? params.pluginName : undefined,
          notes: typeof params.notes === 'string' ? params.notes : undefined,
          vaultKeys,
        });

        // Auto-install matching bundled native API plugin if not yet installed
        if (params.autoInstallPlugin !== false && record.pluginName && !this.connectors.spec(record.pluginName)) {
          try {
            const { meta, content } = readBundledNativePluginYaml(record.pluginName);
            this.connectors.saveYamlPlugin(meta.filename, content);
          } catch {
            // Optional if custom pluginName isn't bundled
          }
        }

        this.audit.log({
          action: 'account.save',
          risk: 'local',
          status: 'ok',
          cwd,
          target: record.id,
          detail: `domain=${record.domain} perm=${record.permission}`,
        });
        const vKeys = new Set((await this.vault.listMeta()).map((m) => m.key));
        return {
          id,
          ok: true,
          status: 'READY',
          data: { account: await enrichAccount(record, vKeys, this.connectors) },
        };
      }

      case 'account.setPermission': {
        const acctId = String(params.id ?? '');
        const perm = String(params.permission ?? '') as AccountPermissionLevel;
        const record = this.accounts.setPermission(acctId, perm);
        this.audit.log({
          action: 'account.setPermission',
          risk: 'local',
          status: 'ok',
          cwd,
          target: record.id,
          detail: `permission=${record.permission}`,
        });
        return { id, ok: true, status: 'READY', data: { account: record } };
      }

      case 'account.remove': {
        const acctId = String(params.id ?? '');
        const res = this.accounts.remove(acctId);
        this.audit.log({ action: 'account.remove', risk: 'local', status: 'ok', cwd, target: res.id });
        return { id, ok: true, status: 'READY', data: res };
      }

      case 'account.login': {
        const acctId = String(params.id ?? '');
        const acct = this.accounts.get(acctId);
        if (!acct) throw new Error(`Account "${acctId}" not found.`);
        await this.browsers.open(acct.profile, acct.loginUrl);
        const watch = await this.browsers.startWatch(acct.profile, 15 * 60 * 1000, {
          accountLabel: acct.label,
          onDone: () => {
            this.accounts.markSessionVerified(acct.id);
            this.audit.log({
              action: 'account.sessionVerified',
              risk: 'local',
              status: 'ok',
              cwd,
              profile: acct.profile,
              target: acct.id,
              detail: 'auto-verified on watch done',
            });
          },
        });
        this.audit.log({
          action: 'account.login',
          risk: 'local',
          status: 'ok',
          cwd,
          profile: acct.profile,
          target: acct.id,
          url: acct.loginUrl,
        });
        return {
          id,
          ok: true,
          status: 'READY',
          data: {
            account: acct,
            profile: acct.profile,
            watchUrl: watch.url,
            expiresAt: watch.expiresAt,
          },
        };
      }

      case 'account.markLoggedIn': {
        const acctId = String(params.id ?? '');
        const record = this.accounts.markSessionVerified(acctId);
        this.audit.log({
          action: 'account.markLoggedIn',
          risk: 'local',
          status: 'ok',
          cwd,
          target: record.id,
        });
        return { id, ok: true, status: 'READY', data: { account: record } };
      }

      case 'account.open': {
        const acctId = String(params.id ?? '');
        const acct = this.accounts.get(acctId);
        if (!acct) throw new Error(`Account "${acctId}" not found. Run "kuroko capabilities" to see authorized accounts.`);
        const denied = await this.enforceAccountAccess({
          id,
          caller,
          account: acct,
          isWrite: false,
          action: 'account.open',
          target: acct.id,
          summary: `Open account ${acct.id}`,
          cwd,
          profile: acct.profile,
        });
        if (denied) return denied;
        const targetUrl =
          typeof params.url === 'string' && params.url.trim() ? params.url.trim() : acct.consoleUrl;
        const openRes = await this.browsers.open(acct.profile, targetUrl);
        if (openRes.status === 'BLOCKED_BY_POLICY') {
          return {
            id,
            ok: false,
            status: 'BLOCKED_BY_POLICY',
            error: openRes.blockedReason,
            meta: { profile: acct.profile, account: acct.id },
          };
        }
        const snap = await this.browsers.snapshot(acct.profile);
        this.audit.log({
          action: 'account.open',
          risk: 'read',
          status: 'ok',
          cwd,
          profile: acct.profile,
          target: acct.id,
          url: snap.url,
          redactedCount: snap.redactedCount,
        });
        return {
          id,
          ok: true,
          status: snap.status,
          meta: {
            account: acct.id,
            permission: acct.permission,
            profile: acct.profile,
            snap_id: snap.snapId,
            url: snap.url,
            title: snap.title,
            redacted_count: snap.redactedCount,
          },
          data: {
            account: {
              id: acct.id,
              label: acct.label,
              domain: acct.domain,
              permission: acct.permission,
              profile: acct.profile,
              pluginName: acct.pluginName,
              notes: acct.notes,
            },
            snap_id: snap.snapId,
            blocker: snap.blocker,
            oauth: snap.oauthSummary,
            untrusted_content: wrapUntrustedContent(snap.content, `account:${acct.id}:${snap.url}`),
          },
        };
      }

      case 'account.autoLogin': {
        const acctId = String(params.id ?? '');
        const acct = this.accounts.get(acctId);
        if (!acct) throw new Error(`Account "${acctId}" not found.`);
        const denied = await this.enforceAccountAccess({
          id,
          caller,
          account: acct,
          isWrite: true,
          action: 'account.autoLogin',
          target: acct.id,
          summary: `Auto-login on account ${acct.label} (${acct.id})`,
          cwd,
          profile: acct.profile,
          noWait: Boolean(params.noWait),
        });
        if (denied) return denied;
        const snap = await this.browsers.snapshot(acct.profile);
        if (snap.status === 'HUMAN_ACTION_REQUIRED') {
          return {
            id,
            ok: true,
            status: 'HUMAN_ACTION_REQUIRED',
            meta: { account: acct.id, profile: acct.profile, url: snap.url, snap_id: snap.snapId },
            data: { filled: [], blocker: snap.blocker, untrusted_content: wrapUntrustedContent(snap.content, `account:${acct.id}`) },
          };
        }
        const filled: string[] = [];
        const lines = snap.content.split(/\r?\n/);
        const findRef = (re: RegExp): string | null => {
          for (const line of lines) {
            const m = /(@(?:f\d+:)?e\d+)\s+\[textbox[^\]]*\]\s+"([^"]*)"/i.exec(line);
            if (m && re.test(m[2] ?? '')) return m[1]!;
          }
          return null;
        };
        const userRef = findRef(/email|user|login|account|phone/i);
        const pwRef = findRef(/password|passcode/i);
        const otpRef = findRef(/totp|authenticator|2fa|verification code|one-time|otp/i);

        if (userRef && acct.username) {
          await this.browsers.type(acct.profile, userRef, acct.username, { clear: true, snapId: snap.snapId });
          filled.push(`username->${userRef}`);
        }
        if (pwRef && acct.vaultKeys.password) {
          await this.browsers.fillSecret(acct.profile, pwRef, {
            key: acct.vaultKeys.password,
            snapId: snap.snapId,
          });
          filled.push(`password->${pwRef}`);
        }
        if (otpRef && acct.vaultKeys.totp) {
          await this.browsers.fillTotp(acct.profile, otpRef, {
            key: acct.vaultKeys.totp,
            snapId: snap.snapId,
          });
          filled.push(`totp->${otpRef}`);
        }
        this.audit.log({
          action: 'account.autoLogin',
          risk: 'write',
          status: 'ok',
          cwd,
          profile: acct.profile,
          target: acct.id,
          detail: `filled=${filled.join(',') || 'none'}`,
        });
        const afterSnap = await this.browsers.snapshot(acct.profile);
        return {
          id,
          ok: true,
          status: afterSnap.status,
          meta: { account: acct.id, profile: acct.profile, snap_id: afterSnap.snapId, url: afterSnap.url },
          data: {
            filled,
            snap_id: afterSnap.snapId,
            untrusted_content: wrapUntrustedContent(afterSnap.content, `account:${acct.id}:${afterSnap.url}`),
          },
        };
      }

      case 'policy.lock': {
        const status = await lockPolicy(this.paths, this.config);
        this.audit.log({
          action: 'policy.lock',
          risk: 'local',
          status: 'ok',
          cwd,
          detail: `backend=${status.backend} sha256=${status.currentHash.slice(0, 12)}`,
        });
        return { id, ok: true, status: 'READY', data: status };
      }

      case 'policy.unlock': {
        const res = await unlockPolicy(this.paths, this.config);
        this.audit.log({ action: 'policy.unlock', risk: 'local', status: 'ok', cwd });
        return { id, ok: true, status: 'READY', data: res };
      }

      case 'policy.status': {
        const status = await getPolicyLockStatus(this.paths, this.config);
        return { id, ok: true, status: 'READY', data: status };
      }

      case 'allow.add': {
        const pattern = String(params.pattern ?? '');
        const ttlMs = params.ttl ? parseDurationMs(String(params.ttl)) : 15 * 60 * 1000;
        const entry = this.allowStore.allow(pattern, ttlMs);
        this.audit.log({
          action: 'allow.add',
          risk: 'local',
          status: 'ok',
          cwd,
          target: entry.pattern,
          detail: `expires=${entry.expiresAt}`,
        });
        return { id, ok: true, status: 'READY', data: entry };
      }

      case 'allow.remove': {
        const pattern = String(params.pattern ?? '');
        const removed = this.allowStore.remove(pattern);
        this.audit.log({ action: 'allow.remove', risk: 'local', status: 'ok', cwd, target: pattern });
        return { id, ok: true, status: 'READY', data: { pattern, removed } };
      }

      case 'allow.list': {
        return { id, ok: true, status: 'READY', data: { entries: this.allowStore.list() } };
      }

      case 'daemon.stop': {
        setTimeout(() => {
          void this.stop().finally(() => process.exit(0));
        }, 50);
        return { id, ok: true, status: 'READY', data: { stopping: true } };
      }

      case 'ui.start': {
        if (this.uiServer) {
          return { id, ok: true, status: 'READY', data: this.uiServer.getInfo() };
        }
        const ttlMs = params.ttl ? parseDurationMs(String(params.ttl)) : 30 * 60 * 1000;
        const ui = new DashboardUiServer({
          paths: this.paths,
          audit: this.audit,
          contexts: this.contexts,
          accounts: this.accounts,
          agents: this.agents,
          approvals: this.approvals,
          vault: this.vault,
          connectors: this.connectors,
          browsers: this.browsers,
          allowStore: this.allowStore,
          getDaemonInfo: () => ({
            pid: process.pid,
            uptimeSeconds: Math.round((Date.now() - this.startedAt) / 1000),
            socketPath: this.paths.socketPath,
          }),
          onConfigOrPolicyChanged: () => this.refreshConfigs(),
          ttlMs,
          onStopped: () => {
            if (this.uiServer === ui) this.uiServer = null;
          },
        });
        this.uiServer = ui;
        const info = await ui.start();
        this.audit.log({
          action: 'ui.start',
          risk: 'local',
          status: 'ok',
          cwd,
          detail: `port=${info.port} expires=${info.expiresAt}`,
        });
        return { id, ok: true, status: 'READY', data: info };
      }

      case 'ui.stop': {
        if (!this.uiServer) {
          return { id, ok: true, status: 'READY', data: { stopped: false } };
        }
        const ui = this.uiServer;
        this.uiServer = null;
        await ui.stop();
        this.audit.log({ action: 'ui.stop', risk: 'local', status: 'ok', cwd });
        return { id, ok: true, status: 'READY', data: { stopped: true } };
      }

      // --- Context Packs ---
      case 'ctx.mount': {
        const name = String(params.name ?? '');
        const ttlMs = params.ttl ? parseDurationMs(String(params.ttl)) : undefined;
        const entry = this.contexts.mount(name, ttlMs);
        this.audit.log({ action: 'ctx.mount', risk: 'local', status: 'ok', cwd, target: entry.name });
        return { id, ok: true, status: 'READY', data: entry };
      }

      case 'ctx.unmount': {
        const name = String(params.name ?? '');
        const removed = this.contexts.unmount(name);
        this.audit.log({ action: 'ctx.unmount', risk: 'local', status: 'ok', cwd, target: name });
        return { id, ok: true, status: 'READY', data: { name, removed } };
      }

      case 'ctx.list': {
        const eff = this.contexts.resolveEffectiveState(this.config.browser.default_profile, cwd);
        this.audit.log({ action: 'ctx.list', risk: 'read', status: 'ok', cwd, profile: eff.profile });
        return {
          id,
          ok: true,
          status: 'READY',
          meta: {
            profile: eff.profile,
            projectConfigPath: eff.projectConfigPath,
            projectConfigTrusted: eff.projectConfigTrusted,
            warning: eff.untrustedProjectWarning,
          },
          data: {
            mounted: eff.mounted,
            availableLocal: params.includeAvailable ? this.contexts.listAvailableLocalPacks() : undefined,
          },
        };
      }

      case 'ctx.read': {
        const name = String(params.name ?? '');
        const content = this.contexts.readMountedContext(name, this.config.browser.default_profile, cwd);
        this.audit.log({ action: 'ctx.read', risk: 'read', status: 'ok', cwd, target: name });
        return { id, ok: true, status: 'READY', data: { name, content } };
      }

      case 'act.ctxSave': {
        const relPath = String(params.path ?? '');
        const content = String(params.content ?? '');
        const savedName = this.contexts.saveSiteRecipe(relPath, content);
        this.contexts.mount(savedName);
        this.audit.log({ action: 'act.ctxSave', risk: 'write', status: 'ok', cwd, target: savedName });
        return { id, ok: true, status: 'READY', data: { saved: savedName } };
      }

      // --- Host Chrome Bridge (Read-only, requires mounted virtual pack) ---
      case 'host.chromeHistory': {
        if (!this.contexts.isMounted('chrome-history', this.config.browser.default_profile, cwd)) {
          throw new Error(
            'Context pack "chrome-history" is not mounted. Mount it first via "kuroko ctx mount chrome-history".',
          );
        }
        const res = await queryHostChromeHistory(this.config, this.policy, {
          query: typeof params.query === 'string' ? params.query : undefined,
          limit: typeof params.limit === 'number' ? params.limit : undefined,
          days: typeof params.days === 'number' ? params.days : undefined,
        });
        this.audit.log({
          action: 'host.chromeHistory',
          risk: 'read',
          status: 'ok',
          cwd,
          detail: `query=${String(params.query ?? '')} count=${res.items.length}`,
        });
        return { id, ok: true, status: 'READY', data: res };
      }

      case 'host.chromeBookmarks': {
        if (!this.contexts.isMounted('chrome-bookmarks', this.config.browser.default_profile, cwd)) {
          throw new Error(
            'Context pack "chrome-bookmarks" is not mounted. Mount it first via "kuroko ctx mount chrome-bookmarks".',
          );
        }
        const res = queryHostChromeBookmarks(this.config, this.policy, {
          query: typeof params.query === 'string' ? params.query : undefined,
          limit: typeof params.limit === 'number' ? params.limit : undefined,
        });
        this.audit.log({
          action: 'host.chromeBookmarks',
          risk: 'read',
          status: 'ok',
          cwd,
          detail: `query=${String(params.query ?? '')} count=${res.items.length}`,
        });
        return { id, ok: true, status: 'READY', data: res };
      }

      case 'host.firefoxHistory': {
        if (!this.contexts.isMounted('firefox-history', this.config.browser.default_profile, cwd)) {
          throw new Error(
            'Context pack "firefox-history" is not mounted. Mount it first via "kuroko ctx mount firefox-history".',
          );
        }
        const res = await queryHostFirefoxHistory(this.config, this.policy, {
          query: typeof params.query === 'string' ? params.query : undefined,
          limit: typeof params.limit === 'number' ? params.limit : undefined,
          days: typeof params.days === 'number' ? params.days : undefined,
        });
        this.audit.log({
          action: 'host.firefoxHistory',
          risk: 'read',
          status: 'ok',
          cwd,
          detail: `query=${String(params.query ?? '')} count=${res.items.length}`,
        });
        return { id, ok: true, status: 'READY', data: res };
      }

      case 'host.firefoxBookmarks': {
        if (!this.contexts.isMounted('firefox-bookmarks', this.config.browser.default_profile, cwd)) {
          throw new Error(
            'Context pack "firefox-bookmarks" is not mounted. Mount it first via "kuroko ctx mount firefox-bookmarks".',
          );
        }
        const res = await queryHostFirefoxBookmarks(this.config, this.policy, {
          query: typeof params.query === 'string' ? params.query : undefined,
          limit: typeof params.limit === 'number' ? params.limit : undefined,
        });
        this.audit.log({
          action: 'host.firefoxBookmarks',
          risk: 'read',
          status: 'ok',
          cwd,
          detail: `query=${String(params.query ?? '')} count=${res.items.length}`,
        });
        return { id, ok: true, status: 'READY', data: res };
      }

      // --- Vault metadata (NEVER exposes plaintext secret over IPC) ---
      case 'vault.listMeta': {
        const items = await this.vault.listMeta();
        this.audit.log({ action: 'vault.listMeta', risk: 'read', status: 'ok', cwd });
        return { id, ok: true, status: 'READY', data: { items } };
      }

      case 'vault.delete': {
        const key = String(params.key ?? '');
        const deleted = await this.vault.deleteSecret(key);
        this.audit.log({ action: 'vault.delete', risk: 'local', status: 'ok', cwd, keyName: key });
        return { id, ok: true, status: 'READY', data: { key, deleted } };
      }

      // --- Progressive Discovery & Connectors ---
      case 'catalog.list':
        return { id, ok: true, status: 'READY', data: { connectors: this.connectors.catalog() } };

      case 'catalog.spec': {
        const name = String(params.name ?? '');
        const spec = this.connectors.spec(name);
        if (!spec) throw new Error(`Unknown connector: "${name}"`);
        return { id, ok: true, status: 'READY', data: spec };
      }

      case 'get.connectorExec': {
        const name = String(params.connector ?? '');
        const action = String(params.action ?? '');
        const linkedAcct = this.accounts.findByPlugin(name);
        if (linkedAcct) {
          const denied = await this.enforceAccountAccess({
            id,
            caller,
            account: linkedAcct,
            isWrite: false,
            action: `connector.${name}.${action}`,
            target: linkedAcct.id,
            summary: `API read ${name}.${action}`,
            cwd,
          });
          if (denied) return denied;
        }
        const risk = this.connectors.getActionRisk(name, action);
        if (!risk) throw new Error(`Unknown connector or action: "${name}.${action}"`);
        if (risk !== 'read') {
          this.audit.log({
            action: `connector.${name}.${action}`,
            risk: 'read',
            status: 'blocked',
            cwd,
            detail: 'Refused write/act action via read-only get namespace',
          });
          return {
            id,
            ok: false,
            status: 'BLOCKED_BY_POLICY',
            error: `Action "${name}.${action}" has risk="${risk}" and cannot run under "kuroko get". Use "kuroko act api ${name} ${action} ...".`,
          };
        }
        const connector = this.connectors.getConnector(name);
        if (!connector) throw new Error(`Connector not found: "${name}"`);
        const execParams = (params.args ?? {}) as Record<string, unknown>;
        const result = await connector.execute(action, execParams, {
          paths: this.paths,
          config: this.config,
          policy: this.policy,
          vault: this.vault,
        });
        this.audit.log({
          action: `connector.${name}.${action}`,
          risk: 'read',
          status: result.ok ? 'ok' : 'error',
          cwd,
        });
        if (!result.ok) {
          return { id, ok: false, status: 'ERROR', error: result.error ?? 'Connector failed' };
        }
        return {
          id,
          ok: true,
          status: 'READY',
          data: {
            ...((result.data as Record<string, unknown>) ?? {}),
            untrusted_content:
              result.untrusted && result.text
                ? wrapUntrustedContent(result.text, `connector:${name}`)
                : result.text,
          },
        };
      }

      case 'act.connectorExec': {
        const name = String(params.connector ?? '');
        const action = String(params.action ?? '');
        const linkedAcct = this.accounts.findByPlugin(name);
        if (linkedAcct) {
          const denied = await this.enforceAccountAccess({
            id,
            caller,
            account: linkedAcct,
            isWrite: true,
            action: `connector.${name}.${action}`,
            target: linkedAcct.id,
            summary: `API write ${name}.${action}`,
            preview: JSON.stringify(params.args ?? {}),
            cwd,
            noWait: Boolean(params.noWait),
            approvalTimeoutMs:
              typeof params.approvalTimeout === 'string'
                ? parseDurationMs(params.approvalTimeout)
                : undefined,
          });
          if (denied) return denied;
        }
        const connector = this.connectors.getConnector(name);
        if (!connector) throw new Error(`Connector not found or not executable: "${name}"`);
        const execParams = (params.args ?? {}) as Record<string, unknown>;
        const result = await connector.execute(action, execParams, {
          paths: this.paths,
          config: this.config,
          policy: this.policy,
          vault: this.vault,
        });
        this.audit.log({
          action: `connector.${name}.${action}`,
          risk: 'write',
          status: result.ok ? 'ok' : 'error',
          cwd,
          target: typeof execParams.from === 'string' ? execParams.from : undefined,
        });
        if (!result.ok) {
          return { id, ok: false, status: 'ERROR', error: result.error ?? 'Connector failed' };
        }
        return {
          id,
          ok: true,
          status: 'READY',
          data: {
            ...((result.data as Record<string, unknown>) ?? {}),
            untrusted_content:
              result.untrusted && result.text
                ? wrapUntrustedContent(result.text, `connector:${name}`)
                : result.text,
          },
        };
      }

      // --- Browser Engine ---
      case 'browser.open': {
        const url = String(params.url ?? '');
        const res = await this.browsers.open(profile, url);
        this.audit.log({
          action: 'browser.open',
          risk: 'read',
          status: res.status === 'BLOCKED_BY_POLICY' ? 'blocked' : 'ok',
          cwd,
          profile,
          url: res.url,
          detail: res.blockedReason,
        });
        return {
          id,
          ok: res.status !== 'BLOCKED_BY_POLICY',
          status: res.status,
          meta: {
            url: res.url,
            title: res.title,
            profile,
            mode: this.config.browser.mode,
            warning: untrustedProjectWarning,
          },
          data: res,
          error: res.blockedReason,
        };
      }

      case 'browser.snapshot': {
        const snap = await this.browsers.snapshot(profile);
        this.audit.log({
          action: 'browser.snapshot',
          risk: 'read',
          status:
            snap.status === 'HUMAN_ACTION_REQUIRED'
              ? 'human_required'
              : snap.status === 'OAUTH_CONSENT'
                ? 'oauth_consent'
                : 'ok',
          cwd,
          profile,
          url: snap.url,
          redactedCount: snap.redactedCount,
        });
        return {
          id,
          ok: true,
          status: snap.status,
          meta: {
            snap_id: snap.snapId,
            url: snap.url,
            title: snap.title,
            profile,
            mode: this.config.browser.mode,
            redacted_count: snap.redactedCount,
            auto_focused: snap.autoFocused ?? false,
            warning: untrustedProjectWarning,
          },
          data: {
            snap_id: snap.snapId,
            oauth: snap.oauthSummary,
            blocker: snap.blocker,
            untrusted_content: wrapUntrustedContent(snap.content, `browser:${snap.url}`),
          },
        };
      }

      case 'browser.screenshot': {
        const res = await this.browsers.screenshot(profile, {
          fullPage: Boolean(params.fullPage),
          outputPath: typeof params.outputPath === 'string' ? params.outputPath : undefined,
        });
        this.audit.log({
          action: 'browser.screenshot',
          risk: 'read',
          status: 'ok',
          cwd,
          profile,
          url: res.url,
          redactedCount: res.redactedMasksApplied,
          detail: `file=${res.filePath} masks=${res.redactedMasksApplied}`,
        });
        return {
          id,
          ok: true,
          status: 'READY',
          meta: {
            profile,
            snap_id: res.snapId,
            url: res.url,
            redacted_masks_applied: res.redactedMasksApplied,
          },
          data: res,
        };
      }

      case 'browser.tabs': {
        const tabs = await this.browsers.tabs(profile);
        return { id, ok: true, status: 'READY', meta: { profile }, data: { tabs } };
      }

      case 'browser.network': {
        const res = this.browsers.getNetworkLog(profile, {
          limit: typeof params.limit === 'number' ? params.limit : undefined,
          errorsOnly: Boolean(params.errorsOnly),
          filter: typeof params.filter === 'string' ? params.filter : undefined,
          clear: Boolean(params.clear),
        });
        this.audit.log({
          action: 'browser.network',
          risk: 'read',
          status: 'ok',
          cwd,
          profile,
          detail: `count=${res.items.length} total=${res.totalRecorded}`,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'browser.downloads': {
        const res = this.browsers.listDownloads(profile);
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'browser.switchTab': {
        const targetId = String(params.targetId ?? '');
        const res = await this.browsers.switchTab(profile, targetId);
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'browser.focus': {
        const res = await this.browsers.focus(profile);
        this.audit.log({ action: 'browser.focus', risk: 'local', status: 'ok', cwd, profile });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'browser.watch': {
        const ttlMs = params.ttl ? parseDurationMs(String(params.ttl)) : undefined;
        const linkedAcct = this.accounts.findByProfile(profile);
        const info = await this.browsers.startWatch(
          profile,
          ttlMs,
          linkedAcct
            ? {
                accountLabel: linkedAcct.label,
                onDone: () => {
                  this.accounts.markSessionVerified(linkedAcct.id);
                  this.audit.log({
                    action: 'account.sessionVerified',
                    risk: 'local',
                    status: 'ok',
                    cwd,
                    profile: linkedAcct.profile,
                    target: linkedAcct.id,
                    detail: 'auto-verified on watch done',
                  });
                },
              }
            : undefined,
        );
        this.audit.log({
          action: 'browser.watch',
          risk: 'local',
          status: 'ok',
          cwd,
          profile,
          target: linkedAcct?.id,
          detail: `port=${info.port} expires=${info.expiresAt}`,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: info };
      }

      case 'browser.watchStop': {
        const stopped = await this.browsers.stopWatch(profile);
        this.audit.log({ action: 'browser.watchStop', risk: 'local', status: 'ok', cwd, profile });
        return { id, ok: true, status: 'READY', meta: { profile }, data: { stopped } };
      }

      case 'browser.handoff': {
        const ttlMs = params.ttl ? parseDurationMs(String(params.ttl)) : undefined;
        const info = await this.browsers.startSessionHandoff(profile, {
          ttlMs,
          onCompleted: (result) => {
            this.audit.log({
              action: 'browser.handoff.import',
              risk: 'local',
              status: 'ok',
              cwd,
              profile,
              url: result.safeUrl,
              target: result.host,
              detail: `cookies=${result.cookiesImported} rejected=${result.cookiesRejectedDomain} ls=${result.localStorageImported}`,
            });
          },
        });
        this.audit.log({
          action: 'browser.handoff.start',
          risk: 'local',
          status: 'ok',
          cwd,
          profile,
          detail: `port=${info.port} expires=${info.expiresAt}`,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: info };
      }

      case 'browser.handoffStop': {
        const stopped = await this.browsers.stopSessionHandoff(profile);
        return { id, ok: true, status: 'READY', meta: { profile }, data: { stopped } };
      }

      case 'browser.waitHuman': {
        const timeoutMs = params.timeout ? parseDurationMs(String(params.timeout)) : undefined;
        const pollMs = params.pollMs ? Number(params.pollMs) : undefined;
        const res = await this.browsers.waitHumanClear(profile, { timeoutMs, pollMs });
        this.audit.log({
          action: 'browser.waitHuman',
          risk: 'read',
          status: res.cleared ? 'ok' : 'human_required',
          cwd,
          profile,
          url: res.url,
          detail: `cleared=${res.cleared} autoHidden=${res.autoHidden} waitedMs=${res.waitedMs}`,
        });
        return {
          id,
          ok: res.cleared,
          status: res.status,
          meta: { profile, url: res.url, title: res.title },
          data: res,
        };
      }

      case 'act.mailOpenLink': {
        const from = String(params.from ?? '');
        const since = typeof params.since === 'string' ? params.since : '5m';
        const resolved = await resolveActivationLinkInternal({
          config: this.config,
          vault: this.vault,
          from,
          since,
        });
        const openRes = await this.browsers.open(profile, resolved.url);
        this.audit.log({
          action: 'act.mailOpenLink',
          risk: 'write',
          status: openRes.status === 'BLOCKED_BY_POLICY' ? 'blocked' : 'ok',
          cwd,
          profile,
          target: resolved.host,
          detail: `from=${from} provider=${resolved.provider}`,
        });
        return {
          id,
          ok: openRes.status !== 'BLOCKED_BY_POLICY',
          status: openRes.status,
          meta: { profile, url: openRes.url, title: openRes.title },
          data: {
            provider: resolved.provider,
            from: resolved.from,
            subject: resolved.subject,
            openedHost: resolved.host,
            pageUrl: openRes.url,
            pageTitle: openRes.title,
          },
          error: openRes.blockedReason,
        };
      }

      case 'browser.close': {
        const closed = await this.browsers.closeProfile(profile);
        return { id, ok: true, status: 'READY', meta: { profile }, data: { closed } };
      }

      case 'act.browserClick': {
        const res = await this.browsers.click(profile, String(params.ref ?? ''), {
          snapId: typeof params.snapId === 'string' ? params.snapId : undefined,
          expect: typeof params.expect === 'string' ? params.expect : undefined,
          host: typeof params.host === 'string' ? params.host : undefined,
        });
        this.audit.log({
          action: 'act.browserClick',
          risk: 'write',
          status: 'ok',
          cwd,
          profile,
          url: res.url,
          target: res.clicked,
        });
        return { id, ok: true, status: 'READY', meta: { profile, url: res.url }, data: res };
      }

      case 'act.browserType': {
        const res = await this.browsers.type(
          profile,
          String(params.ref ?? ''),
          String(params.text ?? ''),
          {
            clear: params.clear === false ? false : true,
            snapId: typeof params.snapId === 'string' ? params.snapId : undefined,
            expect: typeof params.expect === 'string' ? params.expect : undefined,
          },
        );
        this.audit.log({
          action: 'act.browserType',
          risk: 'write',
          status: 'ok',
          cwd,
          profile,
          target: res.typedRef,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'act.browserSelect': {
        const res = await this.browsers.select(
          profile,
          String(params.ref ?? ''),
          String(params.value ?? ''),
          { snapId: typeof params.snapId === 'string' ? params.snapId : undefined },
        );
        this.audit.log({
          action: 'act.browserSelect',
          risk: 'write',
          status: 'ok',
          cwd,
          profile,
          target: res.selectedRef,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'act.browserPress': {
        const res = await this.browsers.press(profile, String(params.key ?? 'Enter'));
        this.audit.log({
          action: 'act.browserPress',
          risk: 'write',
          status: 'ok',
          cwd,
          profile,
          target: res.key,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'act.browserScroll': {
        const dir = params.direction === 'up' ? 'up' : 'down';
        const amount = typeof params.amount === 'number' ? params.amount : 600;
        const res = await this.browsers.scroll(profile, dir, amount);
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'act.browserWait': {
        const res = await this.browsers.wait(profile, {
          ms: typeof params.ms === 'number' ? params.ms : undefined,
          text: typeof params.text === 'string' ? params.text : undefined,
          timeoutMs: typeof params.timeoutMs === 'number' ? params.timeoutMs : undefined,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'act.browserFillSecret': {
        const res = await this.browsers.fillSecret(profile, String(params.ref ?? ''), {
          site: typeof params.site === 'string' ? params.site : undefined,
          field: typeof params.field === 'string' ? params.field : 'password',
          key: typeof params.key === 'string' ? params.key : undefined,
          createIfMissing: Boolean(params.createIfMissing),
          snapId: typeof params.snapId === 'string' ? params.snapId : undefined,
          expect: typeof params.expect === 'string' ? params.expect : undefined,
        });
        this.audit.log({
          action: 'act.browserFillSecret',
          risk: 'write',
          status: 'ok',
          cwd,
          profile,
          keyName: res.vaultKey,
          detail: res.created ? 'generated_and_filled' : 'filled_existing',
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'act.vaultCapture': {
        const res = await this.browsers.vaultCapture(profile, {
          asKey: String(params.asKey ?? ''),
          fromRef: typeof params.fromRef === 'string' ? params.fromRef : undefined,
          clickCopyRef: typeof params.clickCopyRef === 'string' ? params.clickCopyRef : undefined,
          snapId: typeof params.snapId === 'string' ? params.snapId : undefined,
          expect: typeof params.expect === 'string' ? params.expect : undefined,
          timeoutMs: typeof params.timeoutMs === 'number' ? params.timeoutMs : undefined,
        });
        this.audit.log({
          action: 'act.vaultCapture',
          risk: 'write',
          status: 'ok',
          cwd,
          profile,
          keyName: res.vaultKey,
          detail: `mode=${res.mode} length=${res.length}`,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'act.browserFillTotp': {
        const res = await this.browsers.fillTotp(profile, String(params.ref ?? ''), {
          site: typeof params.site === 'string' ? params.site : undefined,
          key: typeof params.key === 'string' ? params.key : undefined,
          snapId: typeof params.snapId === 'string' ? params.snapId : undefined,
          expect: typeof params.expect === 'string' ? params.expect : undefined,
        });
        this.audit.log({
          action: 'act.browserFillTotp',
          risk: 'write',
          status: 'ok',
          cwd,
          profile,
          keyName: res.vaultKey,
          detail: `digits=${res.digits} remaining=${res.remainingSeconds}s`,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'act.browserUpload': {
        const res = await this.browsers.uploadFile(profile, String(params.ref ?? ''), {
          filePath: String(params.file ?? ''),
          cwd,
          snapId: typeof params.snapId === 'string' ? params.snapId : undefined,
          expect: typeof params.expect === 'string' ? params.expect : undefined,
        });
        this.audit.log({
          action: 'act.browserUpload',
          risk: 'write',
          status: 'ok',
          cwd,
          profile,
          target: `${res.uploadedRef} <- ${res.filename}`,
          detail: `bytes=${res.bytes}`,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      case 'act.vaultCaptureDownload': {
        const res = await this.browsers.captureDownloadToVault(profile, {
          asKey: String(params.asKey ?? ''),
          filename: typeof params.filename === 'string' ? params.filename : undefined,
          keep: Boolean(params.keep),
        });
        this.audit.log({
          action: 'act.vaultCaptureDownload',
          risk: 'write',
          status: 'ok',
          cwd,
          profile,
          keyName: res.vaultKey,
          target: res.filename,
          detail: `bytes=${res.bytes} shredded=${res.shredded}`,
        });
        return { id, ok: true, status: 'READY', meta: { profile }, data: res };
      }

      // =====================================================================
      // v1.0.0 Multi-Agent Governance, Approvals, Tab Leases, Plan Exec,
      // Fast Markdown Reader, WebMCP Bridge & Web-to-API/Macro Distiller
      // =====================================================================

      case 'agent.list': {
        return {
          id,
          ok: true,
          status: 'READY',
          data: {
            agents: this.agents.listPublic(),
            caller: {
              agentId: caller.agentId,
              isRegistered: caller.isRegistered,
              isAnonymous: caller.isAnonymous,
              isDefaultLocal: caller.isDefaultLocal,
            },
          },
        };
      }

      case 'agent.create': {
        const created = this.agents.create({
          id: String(params.id ?? ''),
          label: typeof params.label === 'string' ? params.label : undefined,
          defaultPermission:
            typeof params.defaultPermission === 'string'
              ? (params.defaultPermission as AgentAccountPermission)
              : undefined,
          accountPermissions:
            params.accountPermissions && typeof params.accountPermissions === 'object'
              ? (params.accountPermissions as Record<string, AgentAccountPermission>)
              : undefined,
          maxConcurrentSessions:
            typeof params.maxConcurrentSessions === 'number'
              ? params.maxConcurrentSessions
              : undefined,
          notes: typeof params.notes === 'string' ? params.notes : undefined,
        });
        this.audit.log({
          action: 'agent.create',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          target: created.record.id,
          detail: `defaultPerm=${created.record.defaultPermission}`,
        });
        return { id, ok: true, status: 'READY', data: created };
      }

      case 'agent.rotateToken': {
        const targetId = String(params.id ?? '');
        const rotated = this.agents.rotateToken(targetId);
        this.audit.log({
          action: 'agent.rotateToken',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          target: rotated.record.id,
        });
        return { id, ok: true, status: 'READY', data: rotated };
      }

      case 'agent.revoke': {
        const targetId = String(params.id ?? '');
        const closedLeases = await this.browsers.revokeAgentLeases(targetId);
        const res = this.agents.revoke(targetId);
        this.audit.log({
          action: 'agent.revoke',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          target: res.id,
          detail: `deleted=${res.deleted} revokedLeases=${closedLeases}`,
        });
        return { id, ok: true, status: 'READY', data: { ...res, revokedLeases: closedLeases } };
      }

      case 'agent.pause': {
        const targetId = String(params.id ?? '');
        const rec = this.agents.setPaused(targetId, true);
        const closedLeases = await this.browsers.revokeAgentLeases(rec.id);
        this.audit.log({
          action: 'agent.pause',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          target: rec.id,
          detail: `revokedLeases=${closedLeases}`,
        });
        return { id, ok: true, status: 'READY', data: { agent: rec, revokedLeases: closedLeases } };
      }

      case 'agent.resume': {
        const targetId = String(params.id ?? '');
        const rec = this.agents.setPaused(targetId, false);
        this.audit.log({
          action: 'agent.resume',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          target: rec.id,
        });
        return { id, ok: true, status: 'READY', data: { agent: rec } };
      }

      case 'agent.grant': {
        const agentId = String(params.agentId ?? '');
        const accountId = String(params.accountId ?? '');
        const rawPerm = params.permission;
        const perm =
          rawPerm === null || rawPerm === 'default' || rawPerm === 'clear'
            ? null
            : (String(rawPerm) as AgentAccountPermission);
        const rec = this.agents.setAccountPermission(agentId, accountId, perm);
        this.audit.log({
          action: 'agent.grant',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          target: `${rec.id}:${accountId}`,
          detail: `permission=${perm ?? 'default'}`,
        });
        return { id, ok: true, status: 'READY', data: { agent: rec } };
      }

      case 'agent.setDefaultPermission': {
        const agentId = String(params.id ?? '');
        const perm = String(params.permission ?? '') as AgentAccountPermission;
        const rec = this.agents.setDefaultPermission(agentId, perm);
        this.audit.log({
          action: 'agent.setDefaultPermission',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          target: rec.id,
          detail: `defaultPermission=${perm}`,
        });
        return { id, ok: true, status: 'READY', data: { agent: rec } };
      }

      case 'approval.list': {
        return {
          id,
          ok: true,
          status: 'READY',
          data: this.approvals.list(Boolean(params.includeHistory)),
        };
      }

      case 'approval.get': {
        const reqObj = this.approvals.get(String(params.id ?? ''));
        if (!reqObj) return { id, ok: false, status: 'ERROR', error: `Approval "${String(params.id ?? '')}" not found.` };
        return { id, ok: true, status: 'READY', data: { approval: reqObj } };
      }

      case 'approval.approve': {
        const approved = this.approvals.approve(String(params.id ?? ''), 'human-cli');
        this.audit.log({
          action: 'approval.approve',
          risk: 'local',
          status: 'ok',
          agentId: approved.agentId,
          sessionId: approved.sessionId,
          cwd,
          target: approved.id,
          detail: approved.summary,
        });
        return { id, ok: true, status: 'READY', data: { approval: approved } };
      }

      case 'approval.deny': {
        const denied = this.approvals.deny(
          String(params.id ?? ''),
          typeof params.reason === 'string' ? params.reason : 'Denied by user.',
          'human-cli',
        );
        this.audit.log({
          action: 'approval.deny',
          risk: 'local',
          status: 'ok',
          agentId: denied.agentId,
          sessionId: denied.sessionId,
          cwd,
          target: denied.id,
          detail: denied.reason,
        });
        return { id, ok: true, status: 'READY', data: { approval: denied } };
      }

      case 'session.open': {
        const accountId = typeof params.account === 'string' && params.account.trim() ? params.account.trim() : undefined;
        let resolvedAccount: AccountRecord | null = null;
        let targetProfile = profile;
        let targetUrl = typeof params.url === 'string' && params.url.trim() ? params.url.trim() : undefined;

        if (accountId) {
          resolvedAccount = this.accounts.get(accountId);
          if (!resolvedAccount) throw new Error(`Account "${accountId}" not found.`);
          targetProfile = resolvedAccount.profile;
          if (!targetUrl) targetUrl = resolvedAccount.consoleUrl;
        } else {
          resolvedAccount = this.accounts.findByProfile(targetProfile);
        }

        if (resolvedAccount) {
          const denied = await this.enforceAccountAccess({
            id,
            caller,
            account: resolvedAccount,
            isWrite: false,
            action: 'session.open',
            target: resolvedAccount.id,
            summary: `Open session lease on account ${resolvedAccount.id}`,
            cwd,
            profile: targetProfile,
          });
          if (denied) return denied;
        }

        const ttlMs = typeof params.ttl === 'string' ? parseDurationMs(params.ttl) : undefined;
        const engine =
          typeof params.engine === 'string'
            ? (params.engine as BrowserEnginePreference)
            : undefined;

        const opened = await this.browsers.openLease({
          agentId: caller.agentId,
          profileName: targetProfile,
          accountId: resolvedAccount?.id,
          engine,
          url: targetUrl,
          ttlMs,
          maxConcurrentForAgent: caller.agent?.maxConcurrentSessions ?? 6,
        });

        this.audit.log({
          action: 'session.open',
          risk: 'read',
          status: 'ok',
          agentId: caller.agentId,
          sessionId: opened.lease.leaseId,
          cwd,
          profile: opened.lease.profile,
          target: resolvedAccount?.id ?? opened.lease.profile,
          url: opened.snap.url,
          redactedCount: opened.snap.redactedCount,
          detail: `engine=${opened.lease.engine}`,
        });

        return {
          id,
          ok: true,
          status: opened.snap.status,
          meta: {
            lease_id: opened.lease.leaseId,
            agent: caller.agentId,
            profile: opened.lease.profile,
            account: resolvedAccount?.id,
            engine: opened.lease.engine,
            snap_id: opened.snap.snapId,
            url: opened.snap.url,
            title: opened.snap.title,
            redacted_count: opened.snap.redactedCount,
          },
          data: {
            lease: opened.lease,
            snap_id: opened.snap.snapId,
            webmcp_tools: opened.snap.webmcpTools,
            blocker: opened.snap.blocker,
            oauth: opened.snap.oauthSummary,
            untrusted_content: wrapUntrustedContent(opened.snap.content, `session:${opened.lease.leaseId}:${opened.snap.url}`),
          },
        };
      }

      case 'session.list': {
        const list = this.browsers.listLeases(isAdminAuthenticated && params.all ? undefined : caller.agentId);
        return { id, ok: true, status: 'READY', data: { leases: list, agentId: caller.agentId } };
      }

      case 'session.snap': {
        const leaseId = String(params.leaseId ?? '');
        const mode =
          params.mode === 'full' || params.mode === 'compact' || params.mode === 'diff'
            ? params.mode
            : 'diff';
        const info = this.browsers.getLeaseInfo(leaseId);
        if (info?.accountId) {
          const acct = this.accounts.get(info.accountId);
          const denied = await this.enforceAccountAccess({
            id,
            caller,
            account: acct,
            isWrite: false,
            action: 'session.snap',
            target: info.accountId,
            summary: `Snapshot lease ${leaseId}`,
            sessionId: leaseId,
            cwd,
            profile: info.profile,
          });
          if (denied) return denied;
        }
        const res = await this.browsers.snapshotLease(leaseId, caller.agentId, {
          mode,
          allowAdmin: isAdminAuthenticated,
        });
        this.audit.log({
          action: 'session.snap',
          risk: 'read',
          status: 'ok',
          agentId: caller.agentId,
          sessionId: leaseId,
          cwd,
          profile: res.lease.profile,
          url: res.snap.url,
          redactedCount: res.snap.redactedCount,
          detail: `mode=${mode}`,
        });
        return {
          id,
          ok: true,
          status: res.snap.status,
          meta: {
            lease_id: leaseId,
            snap_id: res.snap.snapId,
            url: res.snap.url,
            title: res.snap.title,
            mode,
            redacted_count: res.snap.redactedCount,
          },
          data: {
            lease: res.lease,
            snap_id: res.snap.snapId,
            diff: res.diff,
            webmcp_tools: res.snap.webmcpTools,
            blocker: res.snap.blocker,
            oauth: res.snap.oauthSummary,
            untrusted_content: wrapUntrustedContent(res.text, `session:${leaseId}:${res.snap.url}`),
          },
        };
      }

      case 'session.read': {
        const leaseId = String(params.leaseId ?? '');
        const format = params.format === 'snapshot' ? 'snapshot' : 'markdown';
        const info = this.browsers.getLeaseInfo(leaseId);
        if (info?.accountId) {
          const acct = this.accounts.get(info.accountId);
          const denied = await this.enforceAccountAccess({
            id,
            caller,
            account: acct,
            isWrite: false,
            action: 'session.read',
            target: info.accountId,
            summary: `Read lease ${leaseId}`,
            sessionId: leaseId,
            cwd,
            profile: info.profile,
          });
          if (denied) return denied;
        }
        const res = await this.browsers.readLease(leaseId, caller.agentId, {
          format,
          allowAdmin: isAdminAuthenticated,
        });
        this.audit.log({
          action: 'session.read',
          risk: 'read',
          status: 'ok',
          agentId: caller.agentId,
          sessionId: leaseId,
          cwd,
          profile: res.lease.profile,
          url: res.url,
          redactedCount: res.redactedCount,
          detail: `format=${format}`,
        });
        return {
          id,
          ok: true,
          status: 'READY',
          meta: { lease_id: leaseId, url: res.url, title: res.title, format, redacted_count: res.redactedCount },
          data: {
            ...res,
            untrusted_content: wrapUntrustedContent(res.content, `read:${res.url}`),
          },
        };
      }

      case 'session.close': {
        const leaseId = String(params.leaseId ?? '');
        const closed = await this.browsers.closeLease(leaseId, caller.agentId, isAdminAuthenticated);
        this.audit.log({
          action: 'session.close',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          sessionId: leaseId,
          cwd,
        });
        return { id, ok: true, status: 'READY', data: { leaseId, closed } };
      }

      case 'session.watch': {
        const leaseId = String(params.leaseId ?? '');
        const ttlMs = typeof params.ttl === 'string' ? parseDurationMs(params.ttl) : undefined;
        const info = this.browsers.getLeaseInfo(leaseId);
        const linkedAcct = info?.accountId ? this.accounts.get(info.accountId) : null;
        const watchInfo = await this.browsers.startWatchOnLease(
          leaseId,
          caller.agentId,
          ttlMs,
          linkedAcct
            ? {
                accountLabel: linkedAcct.label,
                onDone: () => {
                  this.accounts.markSessionVerified(linkedAcct.id);
                  this.audit.log({
                    action: 'account.sessionVerified',
                    risk: 'local',
                    status: 'ok',
                    agentId: caller.agentId,
                    sessionId: leaseId,
                    cwd,
                    profile: linkedAcct.profile,
                    target: linkedAcct.id,
                  });
                },
              }
            : undefined,
          isAdminAuthenticated,
        );
        this.audit.log({
          action: 'session.watch',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          sessionId: leaseId,
          cwd,
          detail: `port=${watchInfo.port}`,
        });
        return { id, ok: true, status: 'READY', data: watchInfo };
      }

      case 'session.waitHuman': {
        const leaseId = String(params.leaseId ?? '');
        const timeoutMs = typeof params.timeout === 'string' ? parseDurationMs(params.timeout) : undefined;
        const pollMs = typeof params.pollMs === 'number' ? params.pollMs : undefined;
        const res = await this.browsers.waitHumanOnLease(leaseId, caller.agentId, { timeoutMs, pollMs });
        return { id, ok: res.cleared, status: res.status, data: res };
      }

      case 'read.url': {
        const url = String(params.url ?? '').trim();
        if (!url) throw new Error('read.url requires a target URL.');
        const accountId = typeof params.account === 'string' && params.account.trim() ? params.account.trim() : undefined;
        let resolvedAcct: AccountRecord | null = null;
        let targetProfile = profile;
        if (accountId) {
          resolvedAcct = this.accounts.get(accountId);
          if (!resolvedAcct) throw new Error(`Account "${accountId}" not found.`);
          targetProfile = resolvedAcct.profile;
          const denied = await this.enforceAccountAccess({
            id,
            caller,
            account: resolvedAcct,
            isWrite: false,
            action: 'read.url',
            target: resolvedAcct.id,
            summary: `Read ${url} on account ${resolvedAcct.id}`,
            cwd,
            profile: targetProfile,
          });
          if (denied) return denied;
        }
        const format = params.format === 'snapshot' ? 'snapshot' : 'markdown';
        const engine =
          typeof params.engine === 'string'
            ? (params.engine as BrowserEnginePreference)
            : undefined;
        const res = await this.browsers.quickRead({
          agentId: caller.agentId,
          url,
          profileName: targetProfile,
          accountId: resolvedAcct?.id,
          engine,
          format,
        });
        this.audit.log({
          action: 'read.url',
          risk: 'read',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          profile: targetProfile,
          url: res.url,
          redactedCount: res.redactedCount,
          detail: `engine=${res.engine} format=${format}`,
        });
        return {
          id,
          ok: true,
          status: 'READY',
          meta: { url: res.url, title: res.title, engine: res.engine, format, redacted_count: res.redactedCount },
          data: {
            ...res,
            untrusted_content: wrapUntrustedContent(res.content, `read:${res.url}`),
          },
        };
      }

      case 'exec.plan': {
        const leaseId = String(params.leaseId ?? '');
        const leaseInfo = this.browsers.getLeaseInfo(leaseId);
        if (!leaseInfo) {
          throw new Error(`Session lease "${leaseId}" not found or expired.`);
        }
        let steps: ExecPlanStep[];
        if (typeof params.macro === 'string' && params.macro.trim()) {
          const macroDef = this.browsers.getDistillStore().readMacro(params.macro.trim());
          const vars =
            params.vars && typeof params.vars === 'object'
              ? (params.vars as Record<string, string>)
              : {};
          steps = validateExecPlan(instantiateMacroSteps(macroDef.steps, vars));
        } else {
          steps = validateExecPlan(params.plan);
        }

        const isWritePlan = planContainsWriteStep(steps);
        const linkedAcct = leaseInfo.accountId
          ? this.accounts.get(leaseInfo.accountId)
          : this.accounts.findByProfile(leaseInfo.profile);
        if (linkedAcct) {
          const denied = await this.enforceAccountAccess({
            id,
            caller,
            account: linkedAcct,
            isWrite: isWritePlan,
            action: 'exec.plan',
            target: linkedAcct.id,
            summary: `Exec ${steps.length}-step plan on ${linkedAcct.label} (${leaseInfo.url})`,
            preview: summarizeExecPlanForApproval(steps),
            sessionId: leaseId,
            cwd,
            profile: leaseInfo.profile,
            noWait: Boolean(params.noWait),
            approvalTimeoutMs:
              typeof params.approvalTimeout === 'string'
                ? parseDurationMs(params.approvalTimeout)
                : undefined,
          });
          if (denied) return denied;
        }

        const returnMode: PlanReturnMode =
          params.returnMode === 'full' ||
          params.returnMode === 'markdown' ||
          params.returnMode === 'none' ||
          params.returnMode === 'diff'
            ? params.returnMode
            : 'diff';

        const execRes = await this.browsers.execPlanOnLease(leaseId, caller.agentId, steps, {
          returnMode,
          cwd,
          snapId: typeof params.snapId === 'string' ? params.snapId : undefined,
        });

        this.audit.log({
          action: 'exec.plan',
          risk: isWritePlan ? 'write' : 'read',
          status:
            execRes.status === 'BLOCKED_BY_POLICY'
              ? 'blocked'
              : execRes.status === 'HUMAN_ACTION_REQUIRED'
                ? 'human_required'
                : execRes.status === 'OAUTH_CONSENT'
                  ? 'oauth_consent'
                  : execRes.ok
                    ? 'ok'
                    : 'error',
          agentId: caller.agentId,
          sessionId: leaseId,
          cwd,
          profile: execRes.profile,
          target: linkedAcct?.id ?? leaseId,
          url: execRes.url,
          redactedCount: execRes.redactedCount,
          detail: `completed=${execRes.completedSteps}/${execRes.totalSteps}${execRes.error ? ` err=${execRes.error}` : ''}`,
        });

        const untrustedPayload = execRes.markdown
          ? wrapUntrustedContent(execRes.markdown, `exec:${leaseId}:${execRes.url}`)
          : execRes.delta
            ? wrapUntrustedContent(execRes.delta.text, `exec:${leaseId}:${execRes.url}`)
            : undefined;

        return {
          id,
          ok: execRes.ok,
          status: execRes.status,
          meta: {
            lease_id: leaseId,
            snap_id: execRes.snapId,
            url: execRes.url,
            title: execRes.title,
            completed_steps: execRes.completedSteps,
            total_steps: execRes.totalSteps,
            redacted_count: execRes.redactedCount,
          },
          data: {
            ...execRes,
            untrusted_content: untrustedPayload,
          },
          error: execRes.error,
        };
      }

      case 'webmcp.list': {
        const leaseId = String(params.leaseId ?? '');
        const res = await this.browsers.webmcpListLease(leaseId, caller.agentId, isAdminAuthenticated);
        return { id, ok: true, status: 'READY', data: res };
      }

      case 'webmcp.call': {
        const leaseId = String(params.leaseId ?? '');
        const toolName = String(params.tool ?? '');
        const args =
          params.args && typeof params.args === 'object'
            ? (params.args as Record<string, unknown>)
            : {};
        const leaseInfo = this.browsers.getLeaseInfo(leaseId);
        if (!leaseInfo) throw new Error(`Session lease "${leaseId}" not found.`);

        // Check if tool is declared readOnly to determine read vs write governance
        const listed = await this.browsers.webmcpListLease(leaseId, caller.agentId, isAdminAuthenticated);
        const toolSpec = listed.tools.find((t) => t.name === toolName);
        const isWriteTool = !toolSpec?.readOnly;

        const linkedAcct = leaseInfo.accountId
          ? this.accounts.get(leaseInfo.accountId)
          : this.accounts.findByProfile(leaseInfo.profile);
        if (linkedAcct) {
          const denied = await this.enforceAccountAccess({
            id,
            caller,
            account: linkedAcct,
            isWrite: isWriteTool,
            action: `webmcp.${toolName}`,
            target: linkedAcct.id,
            summary: `WebMCP call ${toolName}(${Object.keys(args).join(', ')}) on ${leaseInfo.url}`,
            preview: JSON.stringify(args, null, 2),
            sessionId: leaseId,
            cwd,
            profile: leaseInfo.profile,
            noWait: Boolean(params.noWait),
          });
          if (denied) return denied;
        }

        const res = await this.browsers.webmcpCallLease(leaseId, caller.agentId, toolName, args);
        this.audit.log({
          action: `webmcp.${toolName}`,
          risk: isWriteTool ? 'write' : 'read',
          status: res.ok ? 'ok' : 'error',
          agentId: caller.agentId,
          sessionId: leaseId,
          cwd,
          profile: leaseInfo.profile,
          target: toolName,
          redactedCount: res.redactedCount,
        });
        return {
          id,
          ok: res.ok,
          status: res.ok ? 'READY' : 'ERROR',
          meta: { lease_id: leaseId, snap_id: res.snapId, source: res.source },
          data: {
            ...res,
            untrusted_content: wrapUntrustedContent(
              res.delta ? `${res.text}\n\n${res.delta.text}` : res.text,
              `webmcp:${toolName}`,
            ),
          },
          error: res.error,
        };
      }

      case 'distill.start': {
        const leaseId = String(params.leaseId ?? '');
        const res = await this.browsers.distillStartLease(leaseId, caller.agentId);
        this.audit.log({
          action: 'distill.start',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          sessionId: leaseId,
          cwd,
        });
        return { id, ok: true, status: 'READY', data: res };
      }

      case 'distill.stop': {
        const leaseId = String(params.leaseId ?? '');
        const name = String(params.name ?? '');
        const kind = params.kind === 'macro' ? 'macro' : 'api';
        const res = await this.browsers.distillStopLease(leaseId, caller.agentId, { name, kind });
        this.audit.log({
          action: 'distill.stop',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          sessionId: leaseId,
          cwd,
          target: name,
          detail: `kind=${kind} exchanges=${res.capturedExchanges} steps=${res.recordedSteps}`,
        });
        return { id, ok: true, status: 'READY', data: res };
      }

      case 'distill.list': {
        const store = this.browsers.getDistillStore();
        return {
          id,
          ok: true,
          status: 'READY',
          data: {
            drafts: store.listDrafts(),
            macros: store.listMacros(),
          },
        };
      }

      case 'distill.readDraft': {
        const data = this.browsers.getDistillStore().readDraft(String(params.name ?? ''));
        return { id, ok: true, status: 'READY', data };
      }

      case 'distill.approveDraft': {
        const name = String(params.name ?? '');
        const overrideYaml = typeof params.content === 'string' ? params.content : undefined;
        const saved = this.browsers.getDistillStore().approveApiDraft(name, this.connectors, overrideYaml);
        this.audit.log({
          action: 'distill.approveDraft',
          risk: 'local',
          status: 'ok',
          agentId: caller.agentId,
          cwd,
          target: saved.connectorName,
          detail: `installed=${saved.filename}`,
        });
        return { id, ok: true, status: 'READY', data: saved };
      }

      case 'distill.discardDraft': {
        const name = String(params.name ?? '');
        const deleted = this.browsers.getDistillStore().discardDraft(name);
        return { id, ok: true, status: 'READY', data: { name, deleted } };
      }

      case 'distill.deleteMacro': {
        const name = String(params.name ?? '');
        const deleted = this.browsers.getDistillStore().deleteMacro(name);
        return { id, ok: true, status: 'READY', data: { name, deleted } };
      }

      default:
        return { id, ok: false, status: 'ERROR', error: `Unknown IPC method: "${method}"` };
    }
  }
}
