import { randomBytes, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import {
  ACCOUNT_PRESETS,
  AccountManager,
  AgentManager,
  AuditLogger,
  ContextManager,
  EphemeralAllowStore,
  evaluateUrlPolicy,
  findAccountPreset,
  loadConfig,
  loadPolicy,
  parseDurationMs,
  saveConfig,
  savePolicy,
  type AccountPermissionLevel,
  type AgentAccountPermission,
  type AuditEntry,
  type KurokoConfig,
  type KurokoPaths,
  type KurokoPolicy,
  type PermissionMode,
} from '@kuroko/core';
import type { ConnectorRegistry } from '@kuroko/connectors';
import { resolveHostChromeProfile, resolveHostFirefoxProfile } from '@kuroko/host-bridge';
import {
  getPolicyLockStatus,
  lockPolicy,
  parseTotpInput,
  siteCredentialKey,
  unlockPolicy,
  type VaultProvider,
} from '@kuroko/vault';
import type { ApprovalQueue } from './approval-queue.js';
import { detectBrowserExecutable } from './browser-launcher.js';
import type { BrowserManager } from './browser-manager.js';
import {
  listBundledNativePlugins,
  listBundledSiteRecipes,
  readBundledNativePluginYaml,
  readBundledSiteRecipeMarkdown,
} from './bundled-catalog.js';
import {
  buildCapabilitiesSnapshot,
  enrichAccount,
  inspectHarnessInstallations,
  syncSkillToHarnesses,
} from './capabilities.js';
import { buildDashboardHtml } from './ui-html.js';

export interface UiSessionInfo {
  url: string;
  port: number;
  expiresAt: string;
}

function constantTimeMatch(expected: string, provided: string | null | undefined): boolean {
  if (!provided) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function computeAuditAnalytics(entries: AuditEntry[]) {
  const totals = {
    actions: entries.length,
    read: 0,
    write: 0,
    exec: 0,
    local: 0,
    ok: 0,
    blocked: 0,
    oauthConsents: 0,
    humanRequired: 0,
    errors: 0,
    redactedSecrets: 0,
  };

  const actionCounts = new Map<string, number>();
  const hostCounts = new Map<string, number>();
  const hourlyMap = new Map<string, { label: string; ok: number; blocked: number; write: number }>();

  for (const e of entries) {
    if (e.risk === 'read') totals.read++;
    else if (e.risk === 'write') totals.write++;
    else if (e.risk === 'exec') totals.exec++;
    else if (e.risk === 'local') totals.local++;

    if (e.status === 'ok') totals.ok++;
    else if (e.status === 'blocked') totals.blocked++;
    else if (e.status === 'oauth_consent') totals.oauthConsents++;
    else if (e.status === 'human_required') totals.humanRequired++;
    else if (e.status === 'error') totals.errors++;

    if (typeof e.redactedCount === 'number' && e.redactedCount > 0) {
      totals.redactedSecrets += e.redactedCount;
    }

    actionCounts.set(e.action, (actionCounts.get(e.action) ?? 0) + 1);

    if (e.url) {
      try {
        const host = new URL(e.url).hostname;
        if (host) hostCounts.set(host, (hostCounts.get(host) ?? 0) + 1);
      } catch {
        // ignore non-standard url
      }
    }

    const bucketKey = (e.ts ?? '').slice(0, 13); // YYYY-MM-DDTHH
    if (bucketKey.length === 13) {
      const b = hourlyMap.get(bucketKey) ?? {
        label: bucketKey.slice(5).replace('T', ' ') + 'h',
        ok: 0,
        blocked: 0,
        write: 0,
      };
      if (e.status === 'blocked') b.blocked++;
      else if (e.risk === 'write' || e.risk === 'exec') b.write++;
      else b.ok++;
      hourlyMap.set(bucketKey, b);
    }
  }

  const topActions = Array.from(actionCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([action, count]) => ({ action, count }));

  const topHosts = Array.from(hostCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([host, count]) => ({ host, count }));

  const timeline = Array.from(hourlyMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(-12)
    .map(([, v]) => v);

  return { totals, topActions, topHosts, timeline };
}

/**
 * Ephemeral, zero-dependency, security-hardened local Web Dashboard (`kuroko ui`).
 * - Loopback-only 127.0.0.1:<random_port>
 * - 256-bit one-time session token (timingSafeEqual) + strict Host validation + CSP
 * - Strictly ZERO plaintext secrets exposed (Vault API returns listMeta() only)
 * - Auto-closes on TTL expiry, user shutdown button, or daemon exit
 */
export class DashboardUiServer {
  private readonly token = randomBytes(32).toString('hex');
  private server: http.Server | null = null;
  private port = 0;
  private expiresAtMs = 0;
  private ttlTimer: NodeJS.Timeout | null = null;
  private sseClients = new Set<http.ServerResponse>();
  private unsubAudit: (() => void) | null = null;
  private unsubApprovals: (() => void) | null = null;
  private sseHeartbeatTimer: NodeJS.Timeout | null = null;
  private filePollTimer: NodeJS.Timeout | null = null;
  private lastAuditFileBytes = 0;
  private stopped = false;

  constructor(
    private readonly options: {
      paths: KurokoPaths;
      audit: AuditLogger;
      contexts: ContextManager;
      accounts: AccountManager;
      agents: AgentManager;
      approvals: ApprovalQueue;
      vault: VaultProvider;
      connectors: ConnectorRegistry;
      browsers: BrowserManager;
      allowStore?: EphemeralAllowStore;
      getDaemonInfo: () => { pid: number; uptimeSeconds: number; socketPath: string };
      onConfigOrPolicyChanged: () => void;
      ttlMs: number;
      onStopped?: () => void;
    },
  ) {}

  private broadcastSse(event: string, data: unknown): void {
    if (this.sseClients.size === 0) return;
    const frame = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of this.sseClients) {
      try {
        client.write(frame);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  async start(): Promise<UiSessionInfo> {
    if (this.server) return this.getInfo();

    const server = http.createServer((req, res) => {
      void this.handleRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.off('error', reject);
        resolve();
      });
    });

    const addr = server.address() as { port: number };
    this.port = addr.port;
    this.server = server;
    this.expiresAtMs = Date.now() + this.options.ttlMs;

    if (fs.existsSync(this.options.paths.auditFile)) {
      try {
        this.lastAuditFileBytes = fs.statSync(this.options.paths.auditFile).size;
      } catch {
        this.lastAuditFileBytes = 0;
      }
    }

    // Real-time in-process audit & approval queue push for SSE
    this.unsubAudit = this.options.audit.subscribe((entry) => {
      if (fs.existsSync(this.options.paths.auditFile)) {
        try {
          this.lastAuditFileBytes = fs.statSync(this.options.paths.auditFile).size;
        } catch {
          // ignore
        }
      }
      this.broadcastSse('audit', entry);
    });
    this.unsubApprovals = this.options.approvals.subscribe((kind, approval) => {
      this.broadcastSse('approval', { kind, approval });
    });

    // Also detect external CLI appends (e.g. `kuroko run` / `kuroko vault set`) every 1.5s
    this.filePollTimer = setInterval(() => {
      if (this.sseClients.size === 0) return;
      try {
        if (!fs.existsSync(this.options.paths.auditFile)) return;
        const size = fs.statSync(this.options.paths.auditFile).size;
        if (size > this.lastAuditFileBytes) {
          const fd = fs.openSync(this.options.paths.auditFile, 'r');
          try {
            const delta = size - this.lastAuditFileBytes;
            const buf = Buffer.alloc(delta);
            fs.readSync(fd, buf, 0, delta, this.lastAuditFileBytes);
            this.lastAuditFileBytes = size;
            for (const line of buf.toString('utf8').split(/\r?\n/)) {
              if (!line.trim()) continue;
              try {
                this.broadcastSse('audit', JSON.parse(line));
              } catch {
                // ignore partial line
              }
            }
          } finally {
            fs.closeSync(fd);
          }
        }
      } catch {
        // ignore transient file reads
      }
    }, 1500);
    this.filePollTimer.unref();

    this.sseHeartbeatTimer = setInterval(() => {
      this.broadcastSse('ping', { ts: new Date().toISOString() });
    }, 15_000);
    this.sseHeartbeatTimer.unref();

    this.ttlTimer = setTimeout(() => {
      void this.stop();
    }, this.options.ttlMs);
    this.ttlTimer.unref();

    return this.getInfo();
  }

  getInfo(): UiSessionInfo {
    return {
      url: `http://127.0.0.1:${this.port}/?token=${this.token}`,
      port: this.port,
      expiresAt: new Date(this.expiresAtMs).toISOString(),
    };
  }

  private setSecurityHeaders(res: http.ServerResponse): void {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
    );
  }

  private sendJson(res: http.ServerResponse, statusCode: number, body: unknown): void {
    res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(body));
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    this.setSecurityHeaders(res);

    const expectedHost = `127.0.0.1:${this.port}`;
    if (req.headers.host !== expectedHost) {
      this.sendJson(res, 403, { ok: false, error: 'Forbidden host' });
      return;
    }

    const parsed = new URL(req.url ?? '/', `http://${expectedHost}`);
    const headerToken =
      typeof req.headers['x-kuroko-token'] === 'string' ? req.headers['x-kuroko-token'] : null;
    const queryToken = parsed.searchParams.get('token');

    if (req.method === 'GET' && parsed.pathname === '/') {
      if (!constantTimeMatch(this.token, queryToken ?? headerToken)) {
        res.writeHead(401, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Unauthorized: open kuroko ui with the one-time tokenized URL.');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(buildDashboardHtml(this.token));
      return;
    }

    // Real-time Server-Sent Events stream (EventSource uses query token + strict loopback Host)
    if (req.method === 'GET' && parsed.pathname === '/api/events') {
      if (!constantTimeMatch(this.token, queryToken ?? headerToken)) {
        this.sendJson(res, 401, { ok: false, error: 'Unauthorized SSE token' });
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-store',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString() })}\n\n`);
      this.sseClients.add(res);
      req.on('close', () => {
        this.sseClients.delete(res);
      });
      return;
    }

    // All /api/* endpoints strictly require X-Kuroko-Token header (defeats simple cross-site CSRF)
    if (!constantTimeMatch(this.token, headerToken)) {
      this.sendJson(res, 401, { ok: false, error: 'Unauthorized: missing or invalid X-Kuroko-Token header' });
      return;
    }

    try {
      await this.routeApi(req, res, parsed);
    } catch (err) {
      this.sendJson(res, 500, {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private async routeApi(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    parsed: URL,
  ): Promise<void> {
    const { paths, audit, contexts, accounts, vault, connectors, browsers } = this.options;
    const method = req.method ?? 'GET';
    const pathname = parsed.pathname;

    if (method === 'GET' && pathname === '/api/overview') {
      const config = loadConfig(paths);
      const policy = loadPolicy(paths);
      const entries = audit.readAll(2000);
      const analytics = computeAuditAnalytics(entries);
      const vaultHealth = await vault.healthCheck();
      const vaultItems = await vault.listMeta();
      const detectedBrowser = (() => {
        try {
          return detectBrowserExecutable(paths, config);
        } catch {
          return null;
        }
      })();
      const hostChrome = resolveHostChromeProfile(config);
      const hostFirefox = resolveHostFirefoxProfile(config);
      const effectiveCtx = contexts.resolveEffectiveState(config.browser.default_profile);
      const policyLock = await getPolicyLockStatus(paths, config);

      const allAccounts = accounts.list();
      const activeAccounts = allAccounts.filter((a) => a.permission !== 'paused').length;
      const approvalSnapshot = this.options.approvals.list(false);
      const activeLeases = browsers.listLeases();
      const allAgents = this.options.agents.listPublic();
      const distillDrafts = browsers.getDistillStore().listDrafts();
      const engines = browsers.detectEngines();
      this.sendJson(res, 200, {
        ok: true,
        daemon: this.options.getDaemonInfo(),
        ui: { port: this.port, expiresAt: new Date(this.expiresAtMs).toISOString() },
        home: paths.home,
        permissions: config.permissions,
        policyLock,
        ephemeralAllows: this.options.allowStore?.list() ?? [],
        runningBrowsers: browsers.getRunningProfiles(),
        engines,
        activeLeases,
        pendingApprovals: approvalSnapshot.pending,
        health: {
          nodeVersion: process.version,
          browser: detectedBrowser
            ? { ok: true, detail: `${detectedBrowser.name} [${detectedBrowser.source}]` }
            : { ok: false, detail: 'No Chromium browser found' },
          lightpanda: { ok: engines.lightpanda.available, detail: engines.lightpanda.detail },
          vault: vaultHealth,
          hostBridge: hostChrome
            ? { ok: true, detail: `${hostChrome.browser} (${hostChrome.displayName})` }
            : { ok: false, detail: 'No host Chrome profile detected' },
          firefoxBridge: hostFirefox
            ? { ok: true, detail: `${hostFirefox.browser} (${hostFirefox.displayName})` }
            : { ok: false, detail: 'No host Firefox/Zen profile detected' },
          mail: {
            ok: true,
            provider: process.env.KUROKO_MAIL_DIR ? 'local-dir' : config.mail.provider,
          },
        },
        counts: {
          accounts: allAccounts.length,
          activeAccounts,
          agents: allAgents.length,
          activeLeases: activeLeases.length,
          pendingApprovals: approvalSnapshot.pending.length,
          distillDrafts: distillDrafts.length,
          vaultSecrets: vaultItems.length,
          mountedContexts: effectiveCtx.mounted.length,
          connectors: connectors.catalog().length,
          blockedPatterns: policy.browser.block_url_patterns.length,
        },
        analytics,
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/audit') {
      const limit = Math.max(1, Math.min(500, Number(parsed.searchParams.get('limit') ?? 150)));
      const riskFilter = parsed.searchParams.get('risk')?.trim() ?? '';
      const statusFilter = parsed.searchParams.get('status')?.trim() ?? '';
      const q = parsed.searchParams.get('q')?.trim().toLowerCase() ?? '';

      const all = audit.readAll(2000);
      const analytics = computeAuditAnalytics(all);
      const filtered = all
        .filter((e) => {
          if (riskFilter && e.risk !== riskFilter) return false;
          if (statusFilter && e.status !== statusFilter) return false;
          if (q) {
            const hay = `${e.action} ${e.url ?? ''} ${e.target ?? ''} ${e.keyName ?? ''} ${e.detail ?? ''} ${e.profile ?? ''}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        })
        .slice(-limit)
        .reverse();

      this.sendJson(res, 200, { ok: true, entries: filtered, analytics });
      return;
    }

    if (method === 'GET' && pathname === '/api/contexts') {
      const config = loadConfig(paths);
      const eff = contexts.resolveEffectiveState(config.browser.default_profile);
      const availableLocal = contexts.listAvailableLocalPacks();
      const trustedProjects = contexts.listTrustedProjects();
      const localSet = new Set(availableLocal);
      const bundledRecipes = listBundledSiteRecipes().map((r) => ({
        ...r,
        packName: `sites/${r.name}`,
        installed: localSet.has(`sites/${r.name}`),
      }));
      this.sendJson(res, 200, {
        ok: true,
        profile: eff.profile,
        mounted: eff.mounted,
        availableLocal,
        virtualPacks: ['chrome-history', 'chrome-bookmarks', 'firefox-history', 'firefox-bookmarks'],
        bundledRecipes,
        trustedProjects,
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/contexts/install-recipe') {
      const body = await readJsonBody<{ name?: string; mount?: boolean }>(req);
      if (!body.name) {
        this.sendJson(res, 400, { ok: false, error: 'Missing recipe name' });
        return;
      }
      const { meta, content } = readBundledSiteRecipeMarkdown(body.name);
      const savedName = contexts.saveSiteRecipe(`sites/${meta.name}.md`, content);
      if (body.mount !== false) {
        contexts.mount(savedName);
      }
      audit.log({ action: 'ui.recipeInstall', risk: 'local', status: 'ok', target: savedName });
      this.sendJson(res, 200, { ok: true, installedAs: savedName });
      return;
    }

    if (method === 'GET' && pathname === '/api/contexts/read') {
      const name = parsed.searchParams.get('name') ?? '';
      const raw = contexts.readLocalContextPackRaw(name);
      this.sendJson(res, 200, { ok: true, name: raw.name, content: raw.content });
      return;
    }

    if (method === 'POST' && pathname === '/api/contexts/save') {
      const body = await readJsonBody<{ name?: string; content?: string; mount?: boolean }>(req);
      if (!body.name || typeof body.content !== 'string') {
        this.sendJson(res, 400, { ok: false, error: 'Missing context pack name or content' });
        return;
      }
      const saved = contexts.saveLocalContextPack(body.name, body.content);
      if (body.mount) {
        contexts.mount(saved.name);
      }
      audit.log({ action: 'ui.ctxSave', risk: 'local', status: 'ok', target: saved.name });
      this.sendJson(res, 200, { ok: true, name: saved.name });
      return;
    }

    if (method === 'POST' && pathname === '/api/contexts/mount') {
      const body = await readJsonBody<{ name?: string; ttl?: string }>(req);
      if (!body.name) {
        this.sendJson(res, 400, { ok: false, error: 'Missing context pack name' });
        return;
      }
      const ttlMs = body.ttl ? parseDurationMs(body.ttl) : undefined;
      const entry = contexts.mount(body.name, ttlMs);
      audit.log({ action: 'ui.ctxMount', risk: 'local', status: 'ok', target: entry.name });
      this.sendJson(res, 200, { ok: true, entry });
      return;
    }

    if (method === 'POST' && pathname === '/api/contexts/unmount') {
      const body = await readJsonBody<{ name?: string }>(req);
      if (!body.name) {
        this.sendJson(res, 400, { ok: false, error: 'Missing context pack name' });
        return;
      }
      const removed = contexts.unmount(body.name);
      audit.log({ action: 'ui.ctxUnmount', risk: 'local', status: 'ok', target: body.name });
      this.sendJson(res, 200, { ok: true, removed });
      return;
    }

    if (method === 'GET' && pathname === '/api/vault') {
      // ZERO-PLAINTEXT IRON LAW: only return SecretMetadata (never plaintext secrets)
      const items = await vault.listMeta();
      const health = await vault.healthCheck();
      this.sendJson(res, 200, { ok: true, health, items });
      return;
    }

    if (method === 'POST' && pathname === '/api/vault/set') {
      const body = await readJsonBody<{
        key?: string;
        value?: string;
        site?: string;
        field?: string;
      }>(req);
      const key = (body.key ?? '').trim();
      const value = body.value ?? '';
      if (!key || !value) {
        this.sendJson(res, 400, { ok: false, error: 'Key name and secret value are required.' });
        return;
      }
      const meta = await vault.setSecret(key, value, {
        site: body.site?.trim() || undefined,
        field: body.field?.trim() || undefined,
      });
      audit.log({ action: 'ui.vaultSet', risk: 'local', status: 'ok', keyName: meta.key });
      this.sendJson(res, 200, { ok: true, item: meta });
      return;
    }

    if (method === 'POST' && pathname === '/api/vault/totp') {
      const body = await readJsonBody<{
        site?: string;
        key?: string;
        secretOrUri?: string;
      }>(req);
      const raw = (body.secretOrUri ?? '').trim();
      const site = (body.site ?? '').trim();
      const key = (body.key ?? '').trim() || (site ? siteCredentialKey(site, 'totp') : '');
      if (!key || !raw) {
        this.sendJson(res, 400, { ok: false, error: 'Site/key and Base32 secret or otpauth:// URI are required.' });
        return;
      }
      const parsedSpec = parseTotpInput(raw);
      const meta = await vault.setSecret(key, JSON.stringify(parsedSpec), {
        site: site || parsedSpec.issuer || undefined,
        field: 'totp',
      });
      audit.log({
        action: 'ui.vaultTotpSet',
        risk: 'local',
        status: 'ok',
        keyName: meta.key,
        detail: `digits=${parsedSpec.digits} period=${parsedSpec.period}s`,
      });
      this.sendJson(res, 200, {
        ok: true,
        item: meta,
        digits: parsedSpec.digits,
        period: parsedSpec.period,
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/vault/delete') {
      const body = await readJsonBody<{ key?: string }>(req);
      if (!body.key) {
        this.sendJson(res, 400, { ok: false, error: 'Missing vault key name' });
        return;
      }
      const deleted = await vault.deleteSecret(body.key);
      audit.log({ action: 'ui.vaultDelete', risk: 'local', status: 'ok', keyName: body.key });
      this.sendJson(res, 200, { ok: true, deleted });
      return;
    }

    if (method === 'GET' && pathname === '/api/connectors') {
      const catalog = connectors.catalog();
      const specs = catalog.map((c) => connectors.spec(c.name)).filter(Boolean);
      const pluginFiles = connectors.listPluginFiles();
      const vaultMeta = await vault.listMeta();
      const vaultKeySet = new Set(vaultMeta.map((m) => m.key));
      const installedNames = new Set(specs.map((s) => s!.name));

      const enrichedFiles = pluginFiles.map((pf) => ({
        ...pf,
        vaultReady: pf.vaultKey ? vaultKeySet.has(pf.vaultKey) : undefined,
      }));
      const nativeCatalog = listBundledNativePlugins().map((p) => ({
        ...p,
        installed: installedNames.has(p.name),
        vaultReady: vaultKeySet.has(p.vaultKey),
      }));

      this.sendJson(res, 200, {
        ok: true,
        pluginsDir: paths.pluginsDir,
        catalog,
        specs,
        pluginFiles: enrichedFiles,
        nativeCatalog,
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/plugins/install') {
      const body = await readJsonBody<{ id?: string }>(req);
      if (!body.id) {
        this.sendJson(res, 400, { ok: false, error: 'Missing native plugin id' });
        return;
      }
      const { meta, content } = readBundledNativePluginYaml(body.id);
      const saved = connectors.saveYamlPlugin(meta.filename, content);
      audit.log({
        action: 'ui.pluginInstall',
        risk: 'local',
        status: 'ok',
        target: saved.filename,
        detail: `native=${meta.id}`,
      });
      this.sendJson(res, 200, { ok: true, ...saved, vaultKey: meta.vaultKey });
      return;
    }

    if (method === 'POST' && pathname === '/api/plugins/import-url') {
      const body = await readJsonBody<{ url?: string; filename?: string }>(req);
      const rawUrl = (body.url ?? '').trim();
      if (!rawUrl) {
        this.sendJson(res, 400, { ok: false, error: 'Missing plugin URL' });
        return;
      }
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(rawUrl);
      } catch {
        this.sendJson(res, 400, { ok: false, error: 'Invalid URL syntax' });
        return;
      }
      if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
        this.sendJson(res, 400, { ok: false, error: 'Only http(s) URLs are allowed for plugin import' });
        return;
      }
      const policy = loadPolicy(paths);
      const decision = evaluateUrlPolicy(rawUrl, policy, {
        ephemeralAllowHosts: this.options.allowStore?.getActivePatterns(),
      });
      if (!decision.allowed) {
        this.sendJson(res, 403, { ok: false, error: decision.blockedReason ?? 'Blocked by policy' });
        return;
      }
      const resp = await fetch(rawUrl, {
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      });
      if (!resp.ok) {
        this.sendJson(res, 400, { ok: false, error: `Failed to download manifest (HTTP ${resp.status})` });
        return;
      }
      const text = await resp.text();
      if (text.length > 64 * 1024) {
        this.sendJson(res, 400, { ok: false, error: 'Plugin manifest exceeds 64KB size limit' });
        return;
      }
      const inferredName =
        body.filename?.trim() ||
        parsedUrl.pathname.split('/').filter(Boolean).pop() ||
        'imported-plugin.yaml';
      const saved = connectors.saveYamlPlugin(inferredName, text);
      audit.log({
        action: 'ui.pluginImportUrl',
        risk: 'local',
        status: 'ok',
        url: rawUrl,
        target: saved.filename,
        detail: `connector=${saved.connectorName}`,
      });
      this.sendJson(res, 200, { ok: true, ...saved });
      return;
    }

    if (method === 'GET' && pathname === '/api/plugins/read') {
      const file = parsed.searchParams.get('file') ?? '';
      const raw = connectors.readPluginYaml(file);
      this.sendJson(res, 200, { ok: true, ...raw });
      return;
    }

    if (method === 'POST' && pathname === '/api/plugins/save') {
      const body = await readJsonBody<{ filename?: string; content?: string }>(req);
      if (!body.filename || typeof body.content !== 'string') {
        this.sendJson(res, 400, { ok: false, error: 'Missing plugin filename or YAML content' });
        return;
      }
      const saved = connectors.saveYamlPlugin(body.filename, body.content);
      audit.log({
        action: 'ui.pluginSave',
        risk: 'local',
        status: 'ok',
        target: saved.filename,
        detail: `connector=${saved.connectorName}`,
      });
      this.sendJson(res, 200, { ok: true, ...saved });
      return;
    }

    if (method === 'POST' && pathname === '/api/plugins/delete') {
      const body = await readJsonBody<{ filename?: string }>(req);
      if (!body.filename) {
        this.sendJson(res, 400, { ok: false, error: 'Missing plugin filename' });
        return;
      }
      const out = connectors.deleteYamlPlugin(body.filename);
      audit.log({ action: 'ui.pluginDelete', risk: 'local', status: 'ok', target: out.filename });
      this.sendJson(res, 200, { ok: true, ...out });
      return;
    }

    if (method === 'GET' && pathname === '/api/config') {
      this.sendJson(res, 200, { ok: true, config: loadConfig(paths) });
      return;
    }

    if (method === 'POST' && pathname === '/api/config') {
      const body = await readJsonBody<{ config?: Partial<KurokoConfig> }>(req);
      if (!body.config || typeof body.config !== 'object') {
        this.sendJson(res, 400, { ok: false, error: 'Missing config payload' });
        return;
      }
      const current = loadConfig(paths);
      const next: KurokoConfig = {
        permissions: { ...current.permissions, ...(body.config.permissions ?? {}) },
        browser: { ...current.browser, ...(body.config.browser ?? {}) },
        host_bridge: { ...current.host_bridge, ...(body.config.host_bridge ?? {}) },
        vault: {
          provider: body.config.vault?.provider ?? current.vault.provider,
          onepassword: { ...current.vault.onepassword, ...(body.config.vault?.onepassword ?? {}) },
          bitwarden: { ...current.vault.bitwarden, ...(body.config.vault?.bitwarden ?? {}) },
        },
        mail: {
          provider: body.config.mail?.provider ?? current.mail.provider,
          local_dir: body.config.mail?.local_dir ?? current.mail.local_dir,
          imap: { ...current.mail.imap, ...(body.config.mail?.imap ?? {}) },
          gmail: { ...current.mail.gmail, ...(body.config.mail?.gmail ?? {}) },
          outlook: { ...current.mail.outlook, ...(body.config.mail?.outlook ?? {}) },
        },
      };
      // Validate duration strings before persisting
      parseDurationMs(next.browser.idle_sleep_after);
      parseDurationMs(next.browser.watch_ttl);

      saveConfig(paths, next);
      this.options.onConfigOrPolicyChanged();
      audit.log({ action: 'ui.configUpdate', risk: 'local', status: 'ok', target: 'config.yaml' });
      this.sendJson(res, 200, { ok: true, config: next });
      return;
    }

    if (method === 'POST' && pathname === '/api/mode') {
      const body = await readJsonBody<{ mode?: PermissionMode; yoloBypassPolicy?: boolean }>(req);
      const nextMode = body.mode;
      if (nextMode !== 'standard' && nextMode !== 'yolo') {
        this.sendJson(res, 400, { ok: false, error: 'Mode must be "standard" or "yolo".' });
        return;
      }
      const cfg = loadConfig(paths);
      cfg.permissions.mode = nextMode;
      if (typeof body.yoloBypassPolicy === 'boolean') {
        cfg.permissions.yolo_bypass_policy = body.yoloBypassPolicy;
      }
      saveConfig(paths, cfg);
      this.options.onConfigOrPolicyChanged();
      audit.log({
        action: 'ui.modeSet',
        risk: 'local',
        status: 'ok',
        detail: `mode=${nextMode} yolo_bypass_policy=${cfg.permissions.yolo_bypass_policy}`,
      });
      this.sendJson(res, 200, { ok: true, permissions: cfg.permissions });
      return;
    }

    if (method === 'GET' && pathname === '/api/policy') {
      const config = loadConfig(paths);
      const policyLock = await getPolicyLockStatus(paths, config);
      this.sendJson(res, 200, {
        ok: true,
        policy: loadPolicy(paths),
        policyLock,
        ephemeralAllows: this.options.allowStore?.list() ?? [],
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/policy/lock') {
      const config = loadConfig(paths);
      const lock = await lockPolicy(paths, config);
      audit.log({ action: 'ui.policyLock', risk: 'local', status: 'ok', detail: `backend=${lock.backend}` });
      this.sendJson(res, 200, { ok: true, policyLock: lock });
      return;
    }

    if (method === 'POST' && pathname === '/api/policy/unlock') {
      const config = loadConfig(paths);
      const out = await unlockPolicy(paths, config);
      audit.log({ action: 'ui.policyUnlock', risk: 'local', status: 'ok' });
      const lock = await getPolicyLockStatus(paths, config);
      this.sendJson(res, 200, { ok: true, ...out, policyLock: lock });
      return;
    }

    if (method === 'GET' && pathname === '/api/accounts') {
      const vaultKeys = new Set((await vault.listMeta()).map((m) => m.key));
      const all = accounts.list();
      const items = [];
      for (const a of all) {
        items.push(await enrichAccount(a, vaultKeys, connectors));
      }
      this.sendJson(res, 200, {
        ok: true,
        accounts: items,
        presets: ACCOUNT_PRESETS,
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/accounts/save') {
      const body = await readJsonBody<{
        id?: string;
        provider?: string;
        label?: string;
        domain?: string;
        loginUrl?: string;
        consoleUrl?: string;
        username?: string;
        permission?: AccountPermissionLevel;
        pluginName?: string;
        notes?: string;
        password?: string;
        totp?: string;
        apiKey?: string;
        apiKeyName?: string;
        autoInstallPlugin?: boolean;
      }>(req);
      const preset = findAccountPreset(body.provider || body.id || body.domain || '');
      const existing = body.id ? accounts.get(body.id) : null;
      const domain = (body.domain || existing?.domain || preset?.domain || '').trim();
      const vaultKeys = { ...(existing?.vaultKeys ?? {}) };

      if (body.password && body.password.length > 0 && domain) {
        const pwKey = vaultKeys.password || siteCredentialKey(domain, 'password');
        await vault.setSecret(pwKey, body.password, { site: domain, field: 'password' });
        vaultKeys.password = pwKey;
      }
      if (body.totp && body.totp.trim().length > 0 && domain) {
        const totpKey = vaultKeys.totp || siteCredentialKey(domain, 'totp');
        const spec = parseTotpInput(body.totp.trim());
        await vault.setSecret(totpKey, JSON.stringify(spec), { site: domain, field: 'totp' });
        vaultKeys.totp = totpKey;
      }
      if (body.apiKey && body.apiKey.length > 0) {
        const apiKeyName =
          body.apiKeyName?.trim() ||
          vaultKeys.apiKey ||
          preset?.defaultApiKeyName ||
          `${(body.id || body.provider || 'CUSTOM').toUpperCase().replace(/[^A-Z0-9]+/g, '_')}_API_KEY`;
        await vault.setSecret(apiKeyName, body.apiKey, {
          site: domain || undefined,
          field: 'api_key',
        });
        vaultKeys.apiKey = apiKeyName;
      }

      const record = accounts.upsert({
        id: body.id,
        provider: body.provider,
        label: body.label,
        domain: domain || undefined,
        loginUrl: body.loginUrl,
        consoleUrl: body.consoleUrl,
        username: body.username,
        permission: body.permission,
        pluginName: body.pluginName,
        notes: body.notes,
        vaultKeys,
      });

      if (body.autoInstallPlugin !== false && record.pluginName && !connectors.spec(record.pluginName)) {
        try {
          const { meta, content } = readBundledNativePluginYaml(record.pluginName);
          connectors.saveYamlPlugin(meta.filename, content);
        } catch {
          // Optional for custom non-bundled plugin names
        }
      }

      audit.log({
        action: 'ui.accountSave',
        risk: 'local',
        status: 'ok',
        target: record.id,
        detail: `domain=${record.domain} perm=${record.permission}`,
      });
      const vKeys = new Set((await vault.listMeta()).map((m) => m.key));
      this.sendJson(res, 200, {
        ok: true,
        account: await enrichAccount(record, vKeys, connectors),
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/accounts/permission') {
      const body = await readJsonBody<{ id?: string; permission?: AccountPermissionLevel }>(req);
      if (!body.id || !body.permission) {
        this.sendJson(res, 400, { ok: false, error: 'Missing account id or permission' });
        return;
      }
      const record = accounts.setPermission(body.id, body.permission);
      audit.log({
        action: 'ui.accountPermission',
        risk: 'local',
        status: 'ok',
        target: record.id,
        detail: `permission=${record.permission}`,
      });
      this.sendJson(res, 200, { ok: true, account: record });
      return;
    }

    if (method === 'POST' && pathname === '/api/accounts/login') {
      const body = await readJsonBody<{ id?: string }>(req);
      if (!body.id) {
        this.sendJson(res, 400, { ok: false, error: 'Missing account id' });
        return;
      }
      const acct = accounts.get(body.id);
      if (!acct) {
        this.sendJson(res, 404, { ok: false, error: `Account "${body.id}" not found` });
        return;
      }
      await browsers.open(acct.profile, acct.loginUrl);
      const watch = await browsers.startWatch(acct.profile, 15 * 60 * 1000, {
        accountLabel: acct.label,
        onDone: () => {
          accounts.markSessionVerified(acct.id);
          audit.log({
            action: 'account.sessionVerified',
            risk: 'local',
            status: 'ok',
            profile: acct.profile,
            target: acct.id,
            detail: 'auto-verified on watch done',
          });
        },
      });
      audit.log({
        action: 'ui.accountLogin',
        risk: 'local',
        status: 'ok',
        profile: acct.profile,
        target: acct.id,
        url: acct.loginUrl,
      });
      this.sendJson(res, 200, { ok: true, url: watch.url, watch, profile: acct.profile, account: acct });
      return;
    }

    if (method === 'POST' && pathname === '/api/accounts/mark-logged-in') {
      const body = await readJsonBody<{ id?: string }>(req);
      if (!body.id) {
        this.sendJson(res, 400, { ok: false, error: 'Missing account id' });
        return;
      }
      const record = accounts.markSessionVerified(body.id);
      audit.log({ action: 'ui.accountMarkLoggedIn', risk: 'local', status: 'ok', target: record.id });
      this.sendJson(res, 200, { ok: true, account: record });
      return;
    }

    if (method === 'POST' && pathname === '/api/accounts/delete') {
      const body = await readJsonBody<{ id?: string }>(req);
      if (!body.id) {
        this.sendJson(res, 400, { ok: false, error: 'Missing account id' });
        return;
      }
      const out = accounts.remove(body.id);
      audit.log({ action: 'ui.accountDelete', risk: 'local', status: 'ok', target: out.id });
      this.sendJson(res, 200, { ok: true, ...out });
      return;
    }

    if (method === 'POST' && pathname === '/api/pause') {
      const body = await readJsonBody<{ paused?: boolean }>(req);
      const nextPaused = Boolean(body.paused);
      const cfg = loadConfig(paths);
      cfg.permissions.agent_paused = nextPaused;
      saveConfig(paths, cfg);
      this.options.onConfigOrPolicyChanged();
      audit.log({
        action: nextPaused ? 'ui.agentPause' : 'ui.agentResume',
        risk: 'local',
        status: 'ok',
        detail: `agent_paused=${nextPaused}`,
      });
      this.sendJson(res, 200, { ok: true, agentPaused: nextPaused, permissions: cfg.permissions });
      return;
    }

    if (method === 'GET' && pathname === '/api/capabilities') {
      const config = loadConfig(paths);
      const capabilities = await buildCapabilitiesSnapshot({
        paths,
        config,
        accounts,
        contexts,
        vault,
        connectors,
        includePaused: false,
      });
      const harnesses = inspectHarnessInstallations();
      this.sendJson(res, 200, { ok: true, capabilities, harnesses });
      return;
    }

    if (method === 'POST' && pathname === '/api/harness/sync-skill') {
      const body = await readJsonBody<{ createIfMissing?: string[] }>(req);
      const out = syncSkillToHarnesses({ createIfMissing: body.createIfMissing });
      audit.log({
        action: 'ui.harnessSyncSkill',
        risk: 'local',
        status: 'ok',
        detail: `synced=${out.synced.length}`,
      });
      this.sendJson(res, 200, { ok: true, ...out, harnesses: inspectHarnessInstallations() });
      return;
    }

    if (method === 'POST' && (pathname === '/api/allow' || pathname === '/api/allow/add')) {
      const body = await readJsonBody<{ pattern?: string; host?: string; ttl?: string }>(req);
      const pattern = (body.pattern ?? body.host ?? '').trim();
      if (!pattern) {
        this.sendJson(res, 400, { ok: false, error: 'Missing host pattern' });
        return;
      }
      const ttlMs = body.ttl ? parseDurationMs(body.ttl) : 15 * 60 * 1000;
      const entry = this.options.allowStore?.allow(pattern, ttlMs);
      audit.log({ action: 'ui.allowAdd', risk: 'local', status: 'ok', target: entry?.pattern });
      const entries = this.options.allowStore?.list() ?? [];
      this.sendJson(res, 200, {
        ok: true,
        entry,
        entries,
        ephemeralAllows: entries,
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/allow/remove') {
      const body = await readJsonBody<{ pattern?: string; host?: string }>(req);
      const pattern = (body.pattern ?? body.host ?? '').trim();
      if (!pattern) {
        this.sendJson(res, 400, { ok: false, error: 'Missing host pattern' });
        return;
      }
      const removed = this.options.allowStore?.remove(pattern) ?? false;
      audit.log({ action: 'ui.allowRemove', risk: 'local', status: 'ok', target: pattern });
      const entries = this.options.allowStore?.list() ?? [];
      this.sendJson(res, 200, {
        ok: true,
        removed,
        entries,
        ephemeralAllows: entries,
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/policy') {
      const body = await readJsonBody<{ policy?: Partial<KurokoPolicy> }>(req);
      if (!body.policy || typeof body.policy !== 'object') {
        this.sendJson(res, 400, { ok: false, error: 'Missing policy payload' });
        return;
      }
      const current = loadPolicy(paths);
      const next: KurokoPolicy = {
        browser: { ...current.browser, ...(body.policy.browser ?? {}) },
        redaction: { ...current.redaction, ...(body.policy.redaction ?? {}) },
        actions: { ...current.actions, ...(body.policy.actions ?? {}) },
      };
      // Validate regexes before saving
      for (const pat of next.redaction.extra_patterns ?? []) {
        new RegExp(pat);
      }
      const config = loadConfig(paths);
      const prevLock = await getPolicyLockStatus(paths, config);
      savePolicy(paths, next);
      let policyLock = prevLock;
      if (prevLock.locked) {
        // Human saved explicitly via authenticated UI; re-sign policy lock cleanly
        policyLock = await lockPolicy(paths, config);
      }
      this.options.onConfigOrPolicyChanged();
      audit.log({ action: 'ui.policyUpdate', risk: 'local', status: 'ok', target: 'policy.yaml' });
      this.sendJson(res, 200, { ok: true, policy: next, policyLock });
      return;
    }

    if (method === 'GET' && pathname === '/api/browser/network') {
      const config = loadConfig(paths);
      const profile = parsed.searchParams.get('profile') || config.browser.default_profile;
      const limit = Number(parsed.searchParams.get('limit') ?? 40);
      const errorsOnly = parsed.searchParams.get('errorsOnly') === '1';
      this.sendJson(res, 200, { ok: true, ...browsers.getNetworkLog(profile, { limit, errorsOnly }) });
      return;
    }

    if (method === 'GET' && pathname === '/api/browser/downloads') {
      const config = loadConfig(paths);
      const profile = parsed.searchParams.get('profile') || config.browser.default_profile;
      this.sendJson(res, 200, { ok: true, ...browsers.listDownloads(profile) });
      return;
    }

    if (method === 'POST' && pathname === '/api/browser/watch') {
      const body = await readJsonBody<{ profile?: string; ttl?: string; url?: string }>(req);
      const config = loadConfig(paths);
      const profile = body.profile || config.browser.default_profile;
      const ttlMs = body.ttl ? parseDurationMs(body.ttl) : undefined;
      const isAlreadyRunning = browsers.getRunningProfiles().some((b) => b.profile === profile);
      const linkedAcct = accounts.findByProfile(profile);
      if (!isAlreadyRunning) {
        const seedUrl = body.url || (linkedAcct ? (linkedAcct.sessionVerifiedAt ? linkedAcct.consoleUrl : linkedAcct.loginUrl) : undefined);
        if (seedUrl) {
          await browsers.open(profile, seedUrl);
        }
      }
      const info = await browsers.startWatch(
        profile,
        ttlMs,
        linkedAcct
          ? {
              accountLabel: linkedAcct.label,
              onDone: () => {
                accounts.markSessionVerified(linkedAcct.id);
                audit.log({
                  action: 'account.sessionVerified',
                  risk: 'local',
                  status: 'ok',
                  profile: linkedAcct.profile,
                  target: linkedAcct.id,
                  detail: 'auto-verified on watch done',
                });
              },
            }
          : undefined,
      );
      audit.log({ action: 'ui.browserWatch', risk: 'local', status: 'ok', profile, target: linkedAcct?.id });
      this.sendJson(res, 200, { ok: true, url: info.url, watch: info, profile, accountId: linkedAcct?.id });
      return;
    }

    if (method === 'POST' && pathname === '/api/browser/focus') {
      const body = await readJsonBody<{ profile?: string }>(req);
      const config = loadConfig(paths);
      const profile = body.profile || config.browser.default_profile;
      const out = await browsers.focus(profile);
      this.sendJson(res, 200, { ok: true, ...out });
      return;
    }

    if (method === 'POST' && pathname === '/api/browser/close') {
      const body = await readJsonBody<{ profile?: string }>(req);
      const config = loadConfig(paths);
      const profile = body.profile || config.browser.default_profile;
      const closed = await browsers.closeProfile(profile);
      this.sendJson(res, 200, { ok: true, closed });
      return;
    }

    if (method === 'POST' && pathname === '/api/browser/handoff') {
      const body = await readJsonBody<{ profile?: string; ttl?: string }>(req);
      const config = loadConfig(paths);
      const profile = body.profile || config.browser.default_profile;
      const ttlMs = body.ttl ? parseDurationMs(body.ttl) : undefined;
      const info = await browsers.startSessionHandoff(profile, { ttlMs });
      this.sendJson(res, 200, { ok: true, pairingCode: info.pairingCode, handoff: info });
      return;
    }

    // --- v1.0.0 AI Control Tower APIs (Approvals, Agents, Leases, Distill Review) ---
    if (method === 'GET' && pathname === '/api/approvals') {
      const includeHistory = parsed.searchParams.get('all') !== '0';
      const snap = this.options.approvals.list(includeHistory);
      this.sendJson(res, 200, { ok: true, ...snap });
      return;
    }

    if (method === 'POST' && pathname === '/api/approvals/approve') {
      const body = await readJsonBody<{ id?: string }>(req);
      if (!body.id) {
        this.sendJson(res, 400, { ok: false, error: 'Missing approval id' });
        return;
      }
      const approval = this.options.approvals.approve(body.id, 'human-ui');
      audit.log({
        action: 'ui.approvalApprove',
        risk: 'local',
        status: 'ok',
        agentId: approval.agentId,
        sessionId: approval.sessionId,
        target: approval.id,
        detail: approval.summary,
      });
      this.sendJson(res, 200, { ok: true, approval });
      return;
    }

    if (method === 'POST' && pathname === '/api/approvals/deny') {
      const body = await readJsonBody<{ id?: string; reason?: string }>(req);
      if (!body.id) {
        this.sendJson(res, 400, { ok: false, error: 'Missing approval id' });
        return;
      }
      const approval = this.options.approvals.deny(body.id, body.reason || 'Denied in kuroko ui', 'human-ui');
      audit.log({
        action: 'ui.approvalDeny',
        risk: 'local',
        status: 'ok',
        agentId: approval.agentId,
        sessionId: approval.sessionId,
        target: approval.id,
        detail: approval.reason,
      });
      this.sendJson(res, 200, { ok: true, approval });
      return;
    }

    if (method === 'GET' && pathname === '/api/agents') {
      this.sendJson(res, 200, {
        ok: true,
        agents: this.options.agents.listPublic(),
        accounts: accounts.list().map((a) => ({ id: a.id, label: a.label, domain: a.domain, permission: a.permission })),
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/agents/create') {
      const body = await readJsonBody<{
        id?: string;
        label?: string;
        defaultPermission?: AgentAccountPermission;
        notes?: string;
      }>(req);
      if (!body.id) {
        this.sendJson(res, 400, { ok: false, error: 'Missing agent id' });
        return;
      }
      const created = this.options.agents.create({
        id: body.id,
        label: body.label,
        defaultPermission: body.defaultPermission,
        notes: body.notes,
      });
      audit.log({
        action: 'ui.agentCreate',
        risk: 'local',
        status: 'ok',
        target: created.record.id,
        detail: `defaultPerm=${created.record.defaultPermission}`,
      });
      this.sendJson(res, 200, { ok: true, ...created });
      return;
    }

    if (method === 'POST' && pathname === '/api/agents/rotate') {
      const body = await readJsonBody<{ id?: string }>(req);
      if (!body.id) {
        this.sendJson(res, 400, { ok: false, error: 'Missing agent id' });
        return;
      }
      const rotated = this.options.agents.rotateToken(body.id);
      audit.log({ action: 'ui.agentRotate', risk: 'local', status: 'ok', target: rotated.record.id });
      this.sendJson(res, 200, { ok: true, ...rotated });
      return;
    }

    if (method === 'POST' && pathname === '/api/agents/pause') {
      const body = await readJsonBody<{ id?: string; paused?: boolean }>(req);
      if (!body.id || typeof body.paused !== 'boolean') {
        this.sendJson(res, 400, { ok: false, error: 'Missing agent id or paused flag' });
        return;
      }
      const agent = this.options.agents.setPaused(body.id, body.paused);
      const revokedLeases = body.paused ? await browsers.revokeAgentLeases(agent.id) : 0;
      audit.log({
        action: body.paused ? 'ui.agentPause' : 'ui.agentResume',
        risk: 'local',
        status: 'ok',
        target: agent.id,
        detail: body.paused ? `revokedLeases=${revokedLeases}` : undefined,
      });
      this.sendJson(res, 200, { ok: true, agent, revokedLeases });
      return;
    }

    if (method === 'POST' && pathname === '/api/agents/grant') {
      const body = await readJsonBody<{
        agentId?: string;
        accountId?: string;
        permission?: AgentAccountPermission | 'default' | null;
      }>(req);
      if (!body.agentId || !body.accountId) {
        this.sendJson(res, 400, { ok: false, error: 'Missing agentId or accountId' });
        return;
      }
      const perm = body.permission === 'default' || body.permission === null ? null : body.permission;
      const agent = this.options.agents.setAccountPermission(body.agentId, body.accountId, perm ?? null);
      audit.log({
        action: 'ui.agentGrant',
        risk: 'local',
        status: 'ok',
        target: `${agent.id}:${body.accountId}`,
        detail: `perm=${perm ?? 'default'}`,
      });
      this.sendJson(res, 200, { ok: true, agent });
      return;
    }

    if (method === 'POST' && pathname === '/api/agents/delete') {
      const body = await readJsonBody<{ id?: string }>(req);
      if (!body.id) {
        this.sendJson(res, 400, { ok: false, error: 'Missing agent id' });
        return;
      }
      const revokedLeases = await browsers.revokeAgentLeases(body.id);
      const out = this.options.agents.revoke(body.id);
      audit.log({
        action: 'ui.agentRevoke',
        risk: 'local',
        status: 'ok',
        target: out.id,
        detail: `revokedLeases=${revokedLeases}`,
      });
      this.sendJson(res, 200, { ok: true, ...out, revokedLeases });
      return;
    }

    if (method === 'GET' && pathname === '/api/sessions') {
      this.sendJson(res, 200, {
        ok: true,
        leases: browsers.listLeases(),
        runningBrowsers: browsers.getRunningProfiles(),
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/sessions/watch') {
      const body = await readJsonBody<{ leaseId?: string; ttl?: string }>(req);
      if (!body.leaseId) {
        this.sendJson(res, 400, { ok: false, error: 'Missing leaseId' });
        return;
      }
      const ttlMs = body.ttl ? parseDurationMs(body.ttl) : undefined;
      const info = await browsers.startWatchOnLease(body.leaseId, 'human-ui', ttlMs, undefined, true);
      audit.log({ action: 'ui.sessionWatch', risk: 'local', status: 'ok', sessionId: body.leaseId });
      this.sendJson(res, 200, { ok: true, watch: info });
      return;
    }

    if (method === 'POST' && pathname === '/api/sessions/close') {
      const body = await readJsonBody<{ leaseId?: string }>(req);
      if (!body.leaseId) {
        this.sendJson(res, 400, { ok: false, error: 'Missing leaseId' });
        return;
      }
      const closed = await browsers.closeLease(body.leaseId, 'human-ui', true);
      audit.log({ action: 'ui.sessionClose', risk: 'local', status: 'ok', sessionId: body.leaseId });
      this.sendJson(res, 200, { ok: true, closed });
      return;
    }

    if (method === 'GET' && pathname === '/api/distill') {
      const store = browsers.getDistillStore();
      this.sendJson(res, 200, {
        ok: true,
        drafts: store.listDrafts(),
        macros: store.listMacros(),
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/distill/read') {
      const name = parsed.searchParams.get('name') ?? '';
      const data = browsers.getDistillStore().readDraft(name);
      this.sendJson(res, 200, { ok: true, ...data });
      return;
    }

    if (method === 'POST' && pathname === '/api/distill/approve') {
      const body = await readJsonBody<{ name?: string; content?: string }>(req);
      if (!body.name) {
        this.sendJson(res, 400, { ok: false, error: 'Missing draft name' });
        return;
      }
      const saved = browsers.getDistillStore().approveApiDraft(body.name, connectors, body.content);
      audit.log({
        action: 'ui.distillApprove',
        risk: 'local',
        status: 'ok',
        target: saved.connectorName,
        detail: `filename=${saved.filename}`,
      });
      this.sendJson(res, 200, { ok: true, ...saved });
      return;
    }

    if (method === 'POST' && pathname === '/api/distill/discard') {
      const body = await readJsonBody<{ name?: string }>(req);
      if (!body.name) {
        this.sendJson(res, 400, { ok: false, error: 'Missing draft name' });
        return;
      }
      const deleted = browsers.getDistillStore().discardDraft(body.name);
      this.sendJson(res, 200, { ok: true, deleted });
      return;
    }

    if (method === 'POST' && pathname === '/api/distill/delete-macro') {
      const body = await readJsonBody<{ name?: string }>(req);
      if (!body.name) {
        this.sendJson(res, 400, { ok: false, error: 'Missing macro name' });
        return;
      }
      const deleted = browsers.getDistillStore().deleteMacro(body.name);
      this.sendJson(res, 200, { ok: true, deleted });
      return;
    }

    if (method === 'POST' && pathname === '/api/shutdown') {
      this.sendJson(res, 200, { ok: true });
      setTimeout(() => {
        void this.stop();
      }, 40);
      return;
    }

    this.sendJson(res, 404, { ok: false, error: `Unknown API route: ${method} ${pathname}` });
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    if (this.unsubAudit) {
      this.unsubAudit();
      this.unsubAudit = null;
    }
    if (this.unsubApprovals) {
      this.unsubApprovals();
      this.unsubApprovals = null;
    }
    if (this.sseHeartbeatTimer) {
      clearInterval(this.sseHeartbeatTimer);
      this.sseHeartbeatTimer = null;
    }
    if (this.filePollTimer) {
      clearInterval(this.filePollTimer);
      this.filePollTimer = null;
    }
    for (const client of this.sseClients) {
      try {
        client.end();
      } catch {
        // ignore
      }
    }
    this.sseClients.clear();
    if (this.ttlTimer) {
      clearTimeout(this.ttlTimer);
      this.ttlTimer = null;
    }
    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
    this.options.onStopped?.();
  }
}

function readJsonBody<T>(req: http.IncomingMessage, maxBytes = 128 * 1024): Promise<T> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error('Request body too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({} as T);
        return;
      }
      try {
        resolve(JSON.parse(raw) as T);
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}
