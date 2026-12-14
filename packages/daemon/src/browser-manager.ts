import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  EphemeralAllowStore,
  evaluateSecretDomainBinding,
  evaluateUrlPolicy,
  parseDurationMs,
  redactUrl,
  SecretRedactor,
  summarizeSecretMask,
  type BrowserEnginePreference,
  type BrowserMode,
  type IpcStatus,
  type KurokoConfig,
  type KurokoPaths,
  type KurokoPolicy,
  type UrlPolicyOptions,
} from '@kuroko/core';
import { generateTotpCode, siteCredentialKey, type VaultProvider } from '@kuroko/vault';
import { CdpClient } from './cdp-client.js';
import { createClipboardHook, type ClipboardHookConfig } from './clipboard-hook.js';
import {
  DistillStore,
  synthesizeYamlApiDraft,
  type CapturedApiExchange,
  type DistilledMacroStep,
  type DistillDraftMeta,
  type DistilledMacroDefinition,
} from './distiller.js';
import {
  AI_LITE_BLOCKED_URL_PATTERNS,
  ChromiumEngineAdapter,
  createStealthInitScript,
  LightpandaEngineAdapter,
  resolveDesiredEngine,
  type EngineDetectionResult,
  type EngineKind,
  type LaunchedEngineInstance,
} from './engines/index.js';
import {
  normalizeSameSite,
  SessionHandoffServer,
  type HandoffCookieInput,
  type HandoffResult,
  type HandoffSessionInfo,
} from './handoff-server.js';
import {
  type ExecPlanResult,
  type ExecPlanStep,
  type ExecStepResult,
  type OpenLeaseOptions,
  type PlanReturnMode,
  type SessionLeaseInfo,
} from './plan-types.js';
import {
  captureProtectedSnapshot,
  computeSnapshotDiff,
  extractReadableMarkdown,
  formatCompactSnapshot,
  type SnapshotData,
  type SnapshotDiffResult,
  type SnapshotRefEntry,
} from './snapshot-engine.js';
import { ScreencastWatchServer, type WatchSessionInfo } from './watch-server.js';
import {
  createWebMcpBridge,
  discoverWebMcpTools,
  invokeWebMcpTool,
  type WebMcpBridgeConfig,
  type WebMcpToolDescriptor,
} from './webmcp-bridge.js';

export interface NetworkLogEntry {
  requestId: string;
  method: string;
  url: string;
  resourceType: string;
  status?: number;
  statusText?: string;
  mimeType?: string;
  failed?: boolean;
  errorText?: string;
  startedAt: string;
  durationMs?: number;
  _startMs: number;
}

interface DistillCaptureState {
  active: boolean;
  startedAt: string;
  exchanges: CapturedApiExchange[];
  recordedSteps: DistilledMacroStep[];
  pendingReq: Map<string, Partial<CapturedApiExchange>>;
}

interface TabLease {
  leaseId: string;
  ownerAgentId: string;
  profileName: string;
  accountId?: string;
  engine: EngineKind;
  targetId: string;
  cdpSessionId: string;
  lastSnapshot?: SnapshotData;
  snapCounter: number;
  createdAt: string;
  expiresAtMs: number;
  ttlTimer?: NodeJS.Timeout;
  distill?: DistillCaptureState;
  watchServer?: ScreencastWatchServer;
  queue: Promise<void>;
}

interface ProfileSession {
  launched: LaunchedEngineInstance;
  cdp: CdpClient;
  clipboardHook: ClipboardHookConfig;
  webmcpBridge: WebMcpBridgeConfig;
  liteMode: boolean;
  activeTargetId: string;
  activeSessionId: string;
  attachedTargets: Map<string, string>; // targetId -> sessionId
  claimedTargets: Set<string>; // targets leased to a TabLease
  iframeSessions: Map<string, { sessionId: string; url: string }>; // targetId -> OOPIF info
  networkLog: NetworkLogEntry[];
  networkIndex: Map<string, NetworkLogEntry>;
  downloadsDir: string;
  lastSnapshot?: SnapshotData;
  snapCounter: number;
  lastActivityAt: number;
  idleTimer?: NodeJS.Timeout;
  watchServer?: ScreencastWatchServer;
  handoffServer?: SessionHandoffServer;
  queue: Promise<void>;
}

export interface BrowserTabInfo {
  targetId: string;
  url: string;
  title: string;
  active: boolean;
}

const MAX_NETWORK_LOG_ENTRIES = 120;
const BLOCKED_UPLOAD_FILENAMES = new Set([
  '.env',
  'vault.enc.json',
  '.vault-master.key',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  'policy.yaml',
  'config.yaml',
]);

export class PolicyBlockedError extends Error {
  readonly status = 'BLOCKED_BY_POLICY' as const;
  constructor(message: string) {
    super(message);
    this.name = 'PolicyBlockedError';
  }
}

export class BrowserManager {
  private readonly sessions = new Map<string, ProfileSession>();
  private readonly leases = new Map<string, TabLease>();
  private readonly allowStore: EphemeralAllowStore;
  private readonly chromiumAdapter = new ChromiumEngineAdapter();
  private readonly lightpandaAdapter = new LightpandaEngineAdapter();
  private readonly distillStore: DistillStore;

  constructor(
    private readonly paths: KurokoPaths,
    private config: KurokoConfig,
    private policy: KurokoPolicy,
    private readonly vault: VaultProvider,
    allowStore?: EphemeralAllowStore,
  ) {
    this.allowStore = allowStore ?? new EphemeralAllowStore();
    this.distillStore = new DistillStore(paths);
  }

  getDistillStore(): DistillStore {
    return this.distillStore;
  }

  getEngineAvailability(): {
    chromiumAvailable: boolean;
    lightpandaAvailable: boolean;
    chromiumDetail: string;
    lightpandaDetail: string;
  } {
    const ch = this.chromiumAdapter.detect(this.paths, this.config);
    const lp = this.lightpandaAdapter.detect(this.paths, this.config);
    return {
      chromiumAvailable: ch.available,
      lightpandaAvailable: lp.available,
      chromiumDetail: ch.detail,
      lightpandaDetail: lp.detail,
    };
  }

  detectEngines(): { chromium: EngineDetectionResult; lightpanda: EngineDetectionResult } {
    return {
      chromium: this.chromiumAdapter.detect(this.paths, this.config),
      lightpanda: this.lightpandaAdapter.detect(this.paths, this.config),
    };
  }

  getUrlPolicyOptions(): UrlPolicyOptions {
    return {
      ephemeralAllowHosts: this.allowStore.getActivePatterns(),
      yoloBypassPolicy:
        this.config.permissions.mode === 'yolo' && this.config.permissions.yolo_bypass_policy,
    };
  }

  reloadConfigAndPolicy(config: KurokoConfig, policy: KurokoPolicy): void {
    this.config = config;
    this.policy = policy;
  }

  getRunningProfiles(): Array<{
    profile: string;
    mode: BrowserMode;
    port: number;
    activeTargetId: string;
    idleSeconds: number;
  }> {
    const now = Date.now();
    return Array.from(this.sessions.entries()).map(([profile, s]) => ({
      profile,
      mode: s.launched.mode,
      port: s.launched.port,
      activeTargetId: s.activeTargetId,
      idleSeconds: Math.round((now - s.lastActivityAt) / 1000),
    }));
  }

  private enqueue<T>(profileName: string, task: (session: ProfileSession) => Promise<T>): Promise<T> {
    const existing = this.sessions.get(profileName);
    const prev = existing?.queue ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((r) => {
      release = r;
    });

    const run = async (): Promise<T> => {
      await prev;
      try {
        const session = await this.ensureSession(profileName);
        this.touchSession(profileName, session);
        return await task(session);
      } finally {
        release();
      }
    };

    const resultPromise = run();
    if (existing) {
      existing.queue = next;
    }
    return resultPromise;
  }

  private touchSession(profileName: string, session: ProfileSession): void {
    session.lastActivityAt = Date.now();
    if (session.idleTimer) clearTimeout(session.idleTimer);
    const idleMs = parseDurationMs(this.config.browser.idle_sleep_after || '15m');
    if (idleMs > 0) {
      session.idleTimer = setTimeout(() => {
        void this.closeProfile(profileName);
      }, idleMs);
      session.idleTimer.unref();
    }
  }

  private async setLiteBlockingForSession(
    cdp: CdpClient,
    sessionId: string,
    enabled: boolean,
  ): Promise<void> {
    await cdp
      .send(
        'Network.setBlockedURLs',
        { urls: enabled ? AI_LITE_BLOCKED_URL_PATTERNS : [] },
        sessionId,
      )
      .catch(() => {});
  }

  private async attachAndHardenTarget(
    cdp: CdpClient,
    targetId: string,
    clipboardHook: ClipboardHookConfig,
    webmcpBridge: WebMcpBridgeConfig,
    options: { liteMode: boolean; stealth: boolean; supportsResourceBlocking: boolean },
  ): Promise<string> {
    const { sessionId } = await cdp.send<{ sessionId: string }>('Target.attachToTarget', {
      targetId,
      flatten: true,
    });

    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('DOM.enable', {}, sessionId);
    await cdp.send('Accessibility.enable', {}, sessionId);
    await cdp.send('Network.enable', {}, sessionId).catch(() => {});
    if (options.supportsResourceBlocking && options.liteMode) {
      await this.setLiteBlockingForSession(cdp, sessionId, true);
    }
    await cdp
      .send(
        'Target.setAutoAttach',
        { autoAttach: true, waitForDebuggerOnStart: false, flatten: true },
        sessionId,
      )
      .catch(() => {});
    if (options.stealth) {
      await cdp
        .send(
          'Page.addScriptToEvaluateOnNewDocument',
          { source: createStealthInitScript() },
          sessionId,
        )
        .catch(() => {});
    }
    await cdp.send(
      'Page.addScriptToEvaluateOnNewDocument',
      { source: clipboardHook.scriptSource },
      sessionId,
    );
    await cdp
      .send(
        'Page.addScriptToEvaluateOnNewDocument',
        { source: webmcpBridge.scriptSource },
        sessionId,
      )
      .catch(() => {});

    // Intercept Document navigations & redirects to enforce policy.yaml even on 302/JS redirects
    await cdp
      .send(
        'Fetch.enable',
        {
          patterns: [{ resourceType: 'Document', requestStage: 'Request' }],
        },
        sessionId,
      )
      .catch(() => {});

    return sessionId;
  }

  private async ensureSession(
    profileName: string,
    enginePref?: BrowserEnginePreference,
    requiresAuth = true,
  ): Promise<ProfileSession> {
    const existing = this.sessions.get(profileName);
    if (existing && existing.cdp.isOpen()) {
      return existing;
    }
    if (existing) {
      this.sessions.delete(profileName);
    }

    const lpDetected = this.lightpandaAdapter.detect(this.paths, this.config);
    const chosenEngine = resolveDesiredEngine({
      requested: enginePref,
      configEngine: this.config.browser.engine,
      requiresAuth,
      lightpandaAvailable: lpDetected.available,
    });
    const adapter =
      chosenEngine === 'lightpanda' ? this.lightpandaAdapter : this.chromiumAdapter;

    let launched: LaunchedEngineInstance;
    const cdp = new CdpClient();
    try {
      launched = await adapter.launch({
        paths: this.paths,
        config: this.config,
        profileName,
      });
      await adapter.connect(cdp, launched);
    } catch (err) {
      if (chosenEngine === 'lightpanda') {
        // Automatic fallback to hardened Chromium if Lightpanda fails to launch/connect
        launched = await this.chromiumAdapter.launch({
          paths: this.paths,
          config: this.config,
          profileName,
        });
        await this.chromiumAdapter.connect(cdp, launched);
      } else {
        throw err;
      }
    }

    const downloadsDir = path.join(this.paths.downloadsDir, profileName);
    fs.mkdirSync(downloadsDir, { recursive: true, mode: 0o700 });

    const clipboardHook = createClipboardHook();
    const webmcpBridge = createWebMcpBridge();
    const liteMode = this.config.browser.ai_lite_mode !== false;
    const stealth = this.config.browser.stealth !== false;

    await cdp
      .send('Browser.setDownloadBehavior', {
        behavior: 'allow',
        downloadPath: downloadsDir,
        eventsEnabled: true,
      })
      .catch(() => {});

    // Enforce URL policy on every Document request/redirect across all attached targets
    cdp.on('Fetch.requestPaused', (params, sessionId) => {
      const requestId = String(params.requestId ?? '');
      const reqUrl = String((params.request as { url?: string } | undefined)?.url ?? '');
      if (!requestId || !sessionId) return;

      if (reqUrl === 'about:blank') {
        void cdp.send('Fetch.continueRequest', { requestId }, sessionId).catch(() => {});
        return;
      }

      const decision = evaluateUrlPolicy(reqUrl, this.policy, this.getUrlPolicyOptions());
      if (!decision.allowed) {
        void cdp
          .send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }, sessionId)
          .catch(() => {});
      } else {
        void cdp.send('Fetch.continueRequest', { requestId }, sessionId).catch(() => {});
      }
    });

    await cdp.send('Target.setDiscoverTargets', { discover: true }).catch(() => {});

    const targetsRes = await cdp.send<{
      targetInfos: Array<{ targetId: string; type: string; url: string }>;
    }>('Target.getTargets');
    let pageTarget = targetsRes.targetInfos.find((t) => t.type === 'page');
    if (!pageTarget) {
      const created = await cdp.send<{ targetId: string }>('Target.createTarget', {
        url: 'about:blank',
      });
      pageTarget = { targetId: created.targetId, type: 'page', url: 'about:blank' };
    }

    const activeSessionId = await this.attachAndHardenTarget(
      cdp,
      pageTarget.targetId,
      clipboardHook,
      webmcpBridge,
      {
        liteMode,
        stealth,
        supportsResourceBlocking: launched.supportsResourceBlocking,
      },
    );
    const attachedTargets = new Map<string, string>([[pageTarget.targetId, activeSessionId]]);

    const session: ProfileSession = {
      launched,
      cdp,
      clipboardHook,
      webmcpBridge,
      liteMode,
      activeTargetId: pageTarget.targetId,
      activeSessionId,
      attachedTargets,
      claimedTargets: new Set(),
      iframeSessions: new Map(),
      networkLog: [],
      networkIndex: new Map(),
      downloadsDir,
      snapCounter: 0,
      lastActivityAt: Date.now(),
      queue: Promise.resolve(),
    };

    // Track cross-origin OOPIF iframe sessions for seamless snapshot/action penetration
    cdp.on('Target.attachedToTarget', (params) => {
      const sid = String(params.sessionId ?? '');
      const info = params.targetInfo as { targetId?: string; type?: string; url?: string } | undefined;
      if (sid && info?.targetId && info.type === 'iframe') {
        session.iframeSessions.set(info.targetId, { sessionId: sid, url: info.url ?? '' });
        void cdp.send('DOM.enable', {}, sid).catch(() => {});
        void cdp.send('Accessibility.enable', {}, sid).catch(() => {});
      }
    });

    cdp.on('Target.detachedFromTarget', (params) => {
      const sid = String(params.sessionId ?? '');
      const tid = String(params.targetId ?? '');
      if (tid) session.iframeSessions.delete(tid);
      if (sid) {
        for (const [k, v] of session.iframeSessions) {
          if (v.sessionId === sid) session.iframeSessions.delete(k);
        }
      }
    });

    // Capture redacted network activity ring buffer + zero-plaintext Distill XHR/Fetch telemetry
    cdp.on('Network.requestWillBeSent', (params, eventSessionId) => {
      const requestId = String(params.requestId ?? '');
      const req = params.request as
        | { url?: string; method?: string; headers?: Record<string, string>; postData?: string }
        | undefined;
      if (!requestId || !req?.url) return;
      if (req.url.startsWith('data:')) return;
      const safeUrl = redactUrl(req.url, this.config.host_bridge.strip_query_params);
      const resourceType = String(params.type ?? 'Other');
      const entry: NetworkLogEntry = {
        requestId,
        method: req.method ?? 'GET',
        url: safeUrl,
        resourceType,
        startedAt: new Date().toISOString(),
        _startMs: Date.now(),
      };
      session.networkLog.push(entry);
      session.networkIndex.set(requestId, entry);
      if (session.networkLog.length > MAX_NETWORK_LOG_ENTRIES) {
        const dropped = session.networkLog.shift();
        if (dropped) session.networkIndex.delete(dropped.requestId);
      }

      // If a TabLease on this CDP session is actively recording for Web-to-API distillation, capture schema ONLY (zero plaintext secrets!)
      if (eventSessionId && (resourceType === 'XHR' || resourceType === 'Fetch')) {
        const lease = this.findLeaseByCdpSession(eventSessionId);
        if (lease?.distill?.active) {
          try {
            const parsed = new URL(req.url);
            const hdrs = req.headers ?? {};
            let authStyle: 'bearer' | 'header' | 'none' = 'none';
            let authHeaderName: string | undefined;
            for (const [hk, hv] of Object.entries(hdrs)) {
              const lk = hk.toLowerCase();
              if (lk === 'authorization' && /^bearer\s+/i.test(String(hv))) {
                authStyle = 'bearer';
                break;
              }
              if (lk === 'x-api-key' || lk === 'api-key' || lk === 'x-auth-token') {
                authStyle = 'header';
                authHeaderName = hk;
              }
            }
            let requestBodyKeys: string[] = [];
            if (req.postData) {
              try {
                const parsedBody = JSON.parse(req.postData) as unknown;
                if (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
                  requestBodyKeys = Object.keys(parsedBody as Record<string, unknown>);
                }
              } catch {
                // non-JSON body
              }
            }
            lease.distill.pendingReq.set(requestId, {
              method: (req.method ?? 'GET').toUpperCase(),
              url: safeUrl,
              origin: parsed.origin,
              pathname: parsed.pathname,
              queryKeys: Array.from(new Set(Array.from(parsed.searchParams.keys()))),
              requestBodyKeys,
              authStyle,
              authHeaderName,
              ts: new Date().toISOString(),
            });
          } catch {
            // ignore invalid url
          }
        }
      }
    });

    cdp.on('Network.responseReceived', (params, eventSessionId) => {
      const requestId = String(params.requestId ?? '');
      const resp = params.response as
        | { status?: number; statusText?: string; mimeType?: string }
        | undefined;
      const entry = session.networkIndex.get(requestId);
      if (entry && resp) {
        entry.status = resp.status;
        entry.statusText = resp.statusText;
        entry.mimeType = resp.mimeType;
        entry.durationMs = Math.max(0, Date.now() - entry._startMs);
      }

      if (eventSessionId && resp) {
        const lease = this.findLeaseByCdpSession(eventSessionId);
        const pending = lease?.distill?.active ? lease.distill.pendingReq.get(requestId) : undefined;
        if (lease?.distill && pending) {
          lease.distill.pendingReq.delete(requestId);
          lease.distill.exchanges.push({
            method: pending.method ?? 'GET',
            url: pending.url ?? '',
            origin: pending.origin ?? '',
            pathname: pending.pathname ?? '/',
            queryKeys: pending.queryKeys ?? [],
            requestBodyKeys: pending.requestBodyKeys ?? [],
            authStyle: pending.authStyle ?? 'none',
            authHeaderName: pending.authHeaderName,
            status: resp.status ?? 0,
            mimeType: resp.mimeType,
            ts: pending.ts ?? new Date().toISOString(),
          });
          if (lease.distill.exchanges.length > 100) {
            lease.distill.exchanges.shift();
          }
        }
      }
    });

    cdp.on('Network.loadingFailed', (params) => {
      const requestId = String(params.requestId ?? '');
      const entry = session.networkIndex.get(requestId);
      if (entry) {
        entry.failed = true;
        entry.errorText = String(params.errorText ?? 'Loading failed');
        entry.durationMs = Math.max(0, Date.now() - entry._startMs);
      }
    });

    // Silently attach to newly opened popup windows (e.g. OAuth popups) without activating them
    cdp.on('Target.targetCreated', (params) => {
      const info = params.targetInfo as { targetId?: string; type?: string } | undefined;
      if (
        info?.type === 'page' &&
        info.targetId &&
        !session.attachedTargets.has(info.targetId) &&
        !session.claimedTargets.has(info.targetId)
      ) {
        void this.attachAndHardenTarget(cdp, info.targetId, clipboardHook, webmcpBridge, {
          liteMode,
          stealth,
          supportsResourceBlocking: launched.supportsResourceBlocking,
        })
          .then((sid) => {
            session.attachedTargets.set(info.targetId!, sid);
          })
          .catch(() => {});
      }
    });

    cdp.on('Target.targetDestroyed', (params) => {
      const tid = String(params.targetId ?? '');
      session.attachedTargets.delete(tid);
      session.claimedTargets.delete(tid);
      session.iframeSessions.delete(tid);
      for (const [lid, lease] of this.leases.entries()) {
        if (lease.targetId === tid) {
          if (lease.ttlTimer) clearTimeout(lease.ttlTimer);
          this.leases.delete(lid);
        }
      }
      if (session.activeTargetId === tid) {
        const fallback = session.attachedTargets.entries().next().value as [string, string] | undefined;
        if (fallback) {
          session.activeTargetId = fallback[0];
          session.activeSessionId = fallback[1];
        }
      }
    });

    cdp.on('__close__', () => {
      if (session.idleTimer) clearTimeout(session.idleTimer);
      for (const [lid, lease] of this.leases.entries()) {
        if (lease.profileName === profileName) {
          if (lease.ttlTimer) clearTimeout(lease.ttlTimer);
          this.leases.delete(lid);
        }
      }
      this.sessions.delete(profileName);
    });

    this.sessions.set(profileName, session);
    this.touchSession(profileName, session);
    return session;
  }

  async open(
    profileName: string,
    url: string,
  ): Promise<{ status: IpcStatus; url: string; title: string; blockedReason?: string }> {
    const decision = evaluateUrlPolicy(url, this.policy, this.getUrlPolicyOptions());
    if (!decision.allowed) {
      return {
        status: 'BLOCKED_BY_POLICY',
        url: redactUrl(url, this.config.host_bridge.strip_query_params),
        title: '',
        blockedReason: decision.blockedReason,
      };
    }

    return this.enqueue(profileName, async (session) => {
      // Wait for Page.loadEventFired with timeout
      const loadWait = new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          unsub();
          resolve();
        }, 12_000);
        const unsub = session.cdp.on('Page.loadEventFired', (_p, sid) => {
          if (sid === session.activeSessionId) {
            clearTimeout(timer);
            unsub();
            resolve();
          }
        });
      });

      const navRes = await session.cdp.send<{ errorText?: string }>(
        'Page.navigate',
        { url },
        session.activeSessionId,
      );
      if (navRes.errorText) {
        if (navRes.errorText.includes('ERR_BLOCKED_BY_CLIENT')) {
          return {
            status: 'BLOCKED_BY_POLICY',
            url: redactUrl(url, this.config.host_bridge.strip_query_params),
            title: '',
            blockedReason: 'Navigation or redirect was blocked by policy.yaml',
          };
        }
        throw new Error(`Navigation failed: ${navRes.errorText}`);
      }

      await loadWait;
      // Short settle delay for SPA hydration
      await new Promise((r) => setTimeout(r, 250));

      const snap = await this.takeSnapshotLocked(session);
      return {
        status: snap.status,
        url: snap.url,
        title: snap.title,
      };
    });
  }

  private async focusLocked(session: ProfileSession): Promise<boolean> {
    if (session.launched.mode === 'headless') {
      return false;
    }
    try {
      const win = await session.cdp.send<{ windowId: number }>('Browser.getWindowForTarget', {
        targetId: session.activeTargetId,
      });
      await session.cdp.send('Browser.setWindowBounds', {
        windowId: win.windowId,
        bounds: { windowState: 'normal' },
      });
    } catch {
      // fallback to bringToFront
    }
    await session.cdp.send('Page.bringToFront', {}, session.activeSessionId);
    return true;
  }

  private async takeSnapshotLocked(
    session: ProfileSession,
  ): Promise<SnapshotData & { autoFocused?: boolean }> {
    const snapId = `s${++session.snapCounter}`;
    const webmcpTools = await discoverWebMcpTools(
      session.cdp,
      session.activeSessionId,
      session.webmcpBridge.channelKey,
    );
    const snap = await captureProtectedSnapshot({
      cdp: session.cdp,
      sessionId: session.activeSessionId,
      snapId,
      policy: this.policy,
      stripQueryParams: this.config.host_bridge.strip_query_params,
      extraFrameSessions: Array.from(session.iframeSessions.values()),
      urlPolicyOptions: this.getUrlPolicyOptions(),
      webmcpTools,
    });
    session.lastSnapshot = snap;

    let autoFocused = false;
    if (
      snap.status === 'HUMAN_ACTION_REQUIRED' &&
      this.config.browser.auto_focus_on_blocker &&
      session.launched.mode === 'parked'
    ) {
      autoFocused = await this.focusLocked(session).catch(() => false);
    }

    return { ...snap, autoFocused };
  }

  async snapshot(profileName: string): Promise<SnapshotData & { autoFocused?: boolean }> {
    return this.enqueue(profileName, async (session) => {
      return this.takeSnapshotLocked(session);
    });
  }

  /**
   * Secret-masked screenshot: runs Snapshot Shield first, paints opaque blackout overlays
   * over every redacted DOM node before capturing PNG, then immediately restores DOM.
   */
  async screenshot(
    profileName: string,
    opts?: { fullPage?: boolean; outputPath?: string },
  ): Promise<{
    filePath: string;
    snapId: string;
    url: string;
    redactedMasksApplied: number;
    bytes: number;
  }> {
    return this.enqueue(profileName, async (session) => {
      const snap = await this.takeSnapshotLocked(session);
      const redactedNodeIds = Array.from(snap.refs.values())
        .filter((entry) => entry.isRedacted)
        .map((entry) => entry.backendDOMNodeId);

      const overlayRootId = `__kuroko_redact_mask_${Date.now()}`;
      let maskedCount = 0;

      const overlayRects: Array<{ x: number; y: number; width: number; height: number }> = [];
      for (const backendNodeId of redactedNodeIds) {
        try {
          const resolved = await session.cdp.send<{ object?: { objectId?: string } }>(
            'DOM.resolveNode',
            { backendNodeId },
            session.activeSessionId,
          );
          const objectId = resolved.object?.objectId;
          if (!objectId) continue;
          const rectRes = await session.cdp.send<{
            result?: { value?: { x: number; y: number; width: number; height: number } | null };
          }>(
            'Runtime.callFunctionOn',
            {
              objectId,
              returnByValue: true,
              functionDeclaration: `function() {
                const el = this.nodeType === 1 ? this : this.parentElement;
                if (!el || typeof el.getBoundingClientRect !== 'function') return null;
                const r = el.getBoundingClientRect();
                if (r.width <= 0 || r.height <= 0) return null;
                return { x: r.left, y: r.top, width: r.width, height: r.height };
              }`,
            },
            session.activeSessionId,
          );
          if (rectRes.result?.value) {
            overlayRects.push(rectRes.result.value);
          }
        } catch {
          // ignore detached nodes
        }
      }

      try {
        if (overlayRects.length > 0) {
          const applyRes = await session.cdp.send<{ result?: { value?: number } }>(
            'Runtime.evaluate',
            {
              returnByValue: true,
              expression: `(() => {
                const root = document.createElement('div');
                root.id = ${JSON.stringify(overlayRootId)};
                root.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
                const rects = ${JSON.stringify(overlayRects)};
                for (const r of rects) {
                  const box = document.createElement('div');
                  box.style.cssText =
                    'position:fixed;background:#000000 !important;color:#000000 !important;border-radius:2px;' +
                    'left:' + Math.max(0, r.x - 4) + 'px;' +
                    'top:' + Math.max(0, r.y - 4) + 'px;' +
                    'width:' + (r.width + 8) + 'px;' +
                    'height:' + (r.height + 8) + 'px;';
                  root.appendChild(box);
                }
                (document.body || document.documentElement).appendChild(root);
                return rects.length;
              })()`,
            },
            session.activeSessionId,
          );
          maskedCount = Number(applyRes.result?.value ?? overlayRects.length);
          await new Promise((r) => setTimeout(r, 80));
        }

        const shot = await session.cdp.send<{ data?: string }>(
          'Page.captureScreenshot',
          {
            format: 'png',
            captureBeyondViewport: Boolean(opts?.fullPage),
          },
          session.activeSessionId,
          15_000,
        );
        if (!shot.data) {
          throw new Error('CDP Page.captureScreenshot returned empty image data.');
        }

        const pngBuf = Buffer.from(shot.data, 'base64');
        const shotsDir = path.join(this.paths.runDir, 'screenshots');
        fs.mkdirSync(shotsDir, { recursive: true, mode: 0o700 });
        const targetPath = opts?.outputPath
          ? path.resolve(opts.outputPath)
          : path.join(shotsDir, `shot-${profileName}-${Date.now()}.png`);
        fs.mkdirSync(path.dirname(targetPath), { recursive: true });
        fs.writeFileSync(targetPath, pngBuf, { mode: 0o600 });

        return {
          filePath: targetPath,
          snapId: snap.snapId,
          url: snap.url,
          redactedMasksApplied: maskedCount,
          bytes: pngBuf.length,
        };
      } finally {
        if (overlayRects.length > 0) {
          await session.cdp
            .send(
              'Runtime.evaluate',
              {
                expression: `document.getElementById(${JSON.stringify(overlayRootId)})?.remove()`,
              },
              session.activeSessionId,
            )
            .catch(() => {});
        }
      }
    });
  }

  private resolveRefEntry(
    session: ProfileSession,
    ref: string,
    opts?: { snapId?: string; expect?: string; host?: string },
  ): SnapshotRefEntry {
    const snap = session.lastSnapshot;
    if (!snap) {
      throw new Error('No snapshot taken yet. Run "kuroko browser snapshot" first.');
    }
    if (opts?.snapId && snap.snapId !== opts.snapId) {
      throw new Error(
        `Snapshot drifted: expected --snap ${opts.snapId}, but latest snapshot is ${snap.snapId}. Take a fresh snapshot before acting.`,
      );
    }
    if (opts?.host) {
      let currentHost = '';
      try {
        currentHost = new URL(snap.rawUrl).hostname.toLowerCase();
      } catch {
        // ignore
      }
      if (currentHost !== opts.host.toLowerCase()) {
        throw new Error(
          `Host mismatch: expected --host ${opts.host}, but active page is on "${currentHost}".`,
        );
      }
    }

    const normalizedRef = ref.startsWith('@') ? ref : `@${ref}`;
    const entry = snap.refs.get(normalizedRef);
    if (!entry) {
      throw new Error(
        `Unknown element ref "${normalizedRef}" in snapshot ${snap.snapId}. Take a fresh snapshot.`,
      );
    }

    if (opts?.expect) {
      const needle = opts.expect.trim().toLowerCase();
      const hay = `${entry.role} ${entry.redactedName} ${entry.redactedValue ?? ''}`.toLowerCase();
      const tokens = needle.split(/\s+/).filter((t) => t.length >= 2);
      const matched =
        hay.includes(needle) || (tokens.length > 1 && tokens.every((tok) => hay.includes(tok)));
      if (!matched) {
        throw new Error(
          `Element assertion failed for ${normalizedRef}: expected text matching "${opts.expect}", got [${entry.role}] "${entry.redactedName}".`,
        );
      }
    }

    return entry;
  }

  private async getElementCenter(
    session: ProfileSession,
    entry: SnapshotRefEntry,
  ): Promise<{ x: number; y: number; dispatchSessionId: string }> {
    const sid = entry.sessionId || session.activeSessionId;
    try {
      await session.cdp.send(
        'DOM.scrollIntoViewIfNeeded',
        { backendNodeId: entry.backendDOMNodeId },
        sid,
      );
    } catch {
      // some elements don't need scrolling
    }
    const box = await session.cdp.send<{
      model?: { content?: number[]; border?: number[] };
    }>('DOM.getBoxModel', { backendNodeId: entry.backendDOMNodeId }, sid);

    const quad = box.model?.border ?? box.model?.content;
    if (!quad || quad.length < 8) {
      throw new Error('Target element is not visible or has no layout bounding box.');
    }
    const x = (quad[0]! + quad[2]! + quad[4]! + quad[6]!) / 4;
    const y = (quad[1]! + quad[3]! + quad[5]! + quad[7]!) / 4;

    return { x, y, dispatchSessionId: sid };
  }

  private async virtualClickLocked(session: ProfileSession, entry: SnapshotRefEntry): Promise<void> {
    const { x, y, dispatchSessionId } = await this.getElementCenter(session, entry);
    await session.cdp.send(
      'Input.dispatchMouseEvent',
      { type: 'mouseMoved', x, y, button: 'none' },
      dispatchSessionId,
    );
    await session.cdp.send(
      'Input.dispatchMouseEvent',
      { type: 'mousePressed', x, y, button: 'left', clickCount: 1 },
      dispatchSessionId,
    );
    await session.cdp.send(
      'Input.dispatchMouseEvent',
      { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 },
      dispatchSessionId,
    );
  }

  async click(
    profileName: string,
    ref: string,
    opts?: { snapId?: string; expect?: string; host?: string },
  ): Promise<{ clicked: string; url: string; title: string }> {
    return this.enqueue(profileName, async (session) => {
      const entry = this.resolveRefEntry(session, ref, opts);
      await this.virtualClickLocked(session, entry);
      await new Promise((r) => setTimeout(r, 250));
      const snap = await this.takeSnapshotLocked(session);
      return { clicked: `${entry.ref} [${entry.role}] "${entry.redactedName}"`, url: snap.url, title: snap.title };
    });
  }

  private async setElementValueLocked(
    session: ProfileSession,
    entry: SnapshotRefEntry,
    value: string,
    clear = true,
  ): Promise<void> {
    const sid = entry.sessionId || session.activeSessionId;
    await session.cdp.send('DOM.focus', { backendNodeId: entry.backendDOMNodeId }, sid);
    const resolved = await session.cdp.send<{ object?: { objectId?: string } }>(
      'DOM.resolveNode',
      { backendNodeId: entry.backendDOMNodeId },
      sid,
    );
    const objectId = resolved.object?.objectId;
    if (!objectId) {
      throw new Error('Could not resolve target DOM element for input.');
    }

    if (clear) {
      await session.cdp.send(
        'Runtime.callFunctionOn',
        {
          objectId,
          functionDeclaration: `function(val) {
            if (this.tagName === 'INPUT' || this.tagName === 'TEXTAREA') {
              const proto = this.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
              const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
              if (setter) setter.call(this, val);
              else this.value = val;
              this.dispatchEvent(new Event('input', { bubbles: true }));
              this.dispatchEvent(new Event('change', { bubbles: true }));
            } else if (this.isContentEditable) {
              this.textContent = val;
              this.dispatchEvent(new Event('input', { bubbles: true }));
            }
          }`,
          arguments: [{ value }],
        },
        sid,
      );
      return;
    }

    await session.cdp.send('Input.insertText', { text: value }, sid);
  }

  async type(
    profileName: string,
    ref: string,
    text: string,
    opts?: { clear?: boolean; snapId?: string; expect?: string },
  ): Promise<{ typedRef: string; length: number }> {
    return this.enqueue(profileName, async (session) => {
      const entry = this.resolveRefEntry(session, ref, opts);
      await this.setElementValueLocked(session, entry, text, opts?.clear ?? true);
      return { typedRef: entry.ref, length: text.length };
    });
  }

  async select(
    profileName: string,
    ref: string,
    valueOrLabel: string,
    opts?: { snapId?: string },
  ): Promise<{ selectedRef: string; selectedValue: string }> {
    return this.enqueue(profileName, async (session) => {
      const entry = this.resolveRefEntry(session, ref, opts);
      const sid = entry.sessionId || session.activeSessionId;
      const resolved = await session.cdp.send<{ object?: { objectId?: string } }>(
        'DOM.resolveNode',
        { backendNodeId: entry.backendDOMNodeId },
        sid,
      );
      const objectId = resolved.object?.objectId;
      if (!objectId) throw new Error('Could not resolve <select> element.');

      const res = await session.cdp.send<{ result?: { value?: string } }>(
        'Runtime.callFunctionOn',
        {
          objectId,
          returnByValue: true,
          functionDeclaration: `function(target) {
            if (this.tagName !== 'SELECT') throw new Error('Target element is not a <select>');
            const lower = String(target).toLowerCase();
            let matched = null;
            for (const opt of Array.from(this.options)) {
              if (opt.value === target || opt.textContent.trim().toLowerCase() === lower) {
                matched = opt;
                break;
              }
            }
            if (!matched) throw new Error('No matching option for: ' + target);
            this.value = matched.value;
            this.dispatchEvent(new Event('input', { bubbles: true }));
            this.dispatchEvent(new Event('change', { bubbles: true }));
            return matched.value;
          }`,
          arguments: [{ value: valueOrLabel }],
        },
        sid,
      );

      return { selectedRef: entry.ref, selectedValue: String(res.result?.value ?? valueOrLabel) };
    });
  }

  async press(profileName: string, key: string): Promise<{ key: string }> {
    return this.enqueue(profileName, async (session) => {
      const keyMap: Record<string, { key: string; code: string; vk: number; text?: string }> = {
        Enter: { key: 'Enter', code: 'Enter', vk: 13, text: '\r' },
        Escape: { key: 'Escape', code: 'Escape', vk: 27 },
        Tab: { key: 'Tab', code: 'Tab', vk: 9 },
        Backspace: { key: 'Backspace', code: 'Backspace', vk: 8 },
        ArrowDown: { key: 'ArrowDown', code: 'ArrowDown', vk: 40 },
        ArrowUp: { key: 'ArrowUp', code: 'ArrowUp', vk: 38 },
        Space: { key: ' ', code: 'Space', vk: 32, text: ' ' },
      };
      const spec = keyMap[key] ?? { key, code: key, vk: 0, text: key.length === 1 ? key : undefined };
      await session.cdp.send(
        'Input.dispatchKeyEvent',
        {
          type: 'keyDown',
          key: spec.key,
          code: spec.code,
          windowsVirtualKeyCode: spec.vk,
          text: spec.text,
        },
        session.activeSessionId,
      );
      await session.cdp.send(
        'Input.dispatchKeyEvent',
        {
          type: 'keyUp',
          key: spec.key,
          code: spec.code,
          windowsVirtualKeyCode: spec.vk,
        },
        session.activeSessionId,
      );
      return { key: spec.key };
    });
  }

  async scroll(
    profileName: string,
    direction: 'up' | 'down' = 'down',
    amount = 600,
  ): Promise<{ direction: string; deltaY: number }> {
    return this.enqueue(profileName, async (session) => {
      const deltaY = direction === 'up' ? -Math.abs(amount) : Math.abs(amount);
      await session.cdp.send(
        'Input.dispatchMouseEvent',
        { type: 'mouseWheel', x: 640, y: 450, deltaX: 0, deltaY },
        session.activeSessionId,
      );
      return { direction, deltaY };
    });
  }

  async wait(
    profileName: string,
    opts: { ms?: number; text?: string; timeoutMs?: number },
  ): Promise<{ matched: boolean; waitedMs: number }> {
    return this.enqueue(profileName, async (session) => {
      const start = Date.now();
      if (!opts.text) {
        const delay = Math.max(0, Math.min(30_000, opts.ms ?? 1000));
        await new Promise((r) => setTimeout(r, delay));
        return { matched: true, waitedMs: Date.now() - start };
      }

      const deadline = start + Math.max(500, Math.min(30_000, opts.timeoutMs ?? 10_000));
      const needle = opts.text.toLowerCase();
      while (Date.now() < deadline) {
        const snap = await this.takeSnapshotLocked(session);
        if (snap.content.toLowerCase().includes(needle)) {
          return { matched: true, waitedMs: Date.now() - start };
        }
        await new Promise((r) => setTimeout(r, 300));
      }
      return { matched: false, waitedMs: Date.now() - start };
    });
  }

  private async getLiveFrameUrlLocked(
    session: ProfileSession,
    entry: SnapshotRefEntry,
    fallbackUrl?: string,
  ): Promise<string> {
    const targetSessionId = entry.sessionId || session.activeSessionId;
    interface FrameTreeNode {
      frame?: { id?: string; url?: string };
      childFrames?: FrameTreeNode[];
    }
    const findFrameUrl = (node: FrameTreeNode | undefined, frameId?: string): string | undefined => {
      if (!node) return undefined;
      if (frameId && node.frame?.id === frameId && node.frame?.url) {
        return node.frame.url;
      }
      if (node.childFrames) {
        for (const child of node.childFrames) {
          const hit = findFrameUrl(child, frameId);
          if (hit) return hit;
        }
      }
      return undefined;
    };
    try {
      const ft = await session.cdp.send<{ frameTree?: FrameTreeNode }>(
        'Page.getFrameTree',
        {},
        targetSessionId,
        4_000,
      );
      if (entry.frameId) {
        const matched = findFrameUrl(ft.frameTree, entry.frameId);
        if (matched) return matched;
      }
      if (ft.frameTree?.frame?.url) {
        return ft.frameTree.frame.url;
      }
    } catch {
      // fall through to fallbackUrl or lastSnapshot.rawUrl
    }
    return fallbackUrl ?? session.lastSnapshot!.rawUrl;
  }

  private assertDomainBoundFillLocked(
    liveUrl: string,
    snapshotUrl: string,
    boundSite: string | undefined,
    explicitSiteOpt: string | undefined,
    vaultKey: string,
  ): void {
    const allowHttpHosts = [
      ...(this.policy.browser.allow_hosts ?? []),
      ...this.allowStore.getActivePatterns(),
    ];

    // 1. Prevent TOCTOU navigation drift between snapshot and fill
    try {
      const liveParsed = new URL(liveUrl);
      const snapParsed = new URL(snapshotUrl);
      if (liveParsed.origin !== snapParsed.origin) {
        throw new PolicyBlockedError(
          `Blocked blind-fill for "${vaultKey}": active page origin changed from "${snapParsed.origin}" to "${liveParsed.origin}" after snapshot.`,
        );
      }
    } catch (err) {
      if (err instanceof PolicyBlockedError) throw err;
      throw new PolicyBlockedError(`Blocked blind-fill for "${vaultKey}": invalid page URL.`);
    }

    // 2. If caller passed --site, verify it matches the live page origin too
    if (explicitSiteOpt) {
      const argCheck = evaluateSecretDomainBinding(liveUrl, explicitSiteOpt, { allowHttpHosts });
      if (!argCheck.allowed) {
        throw new PolicyBlockedError(
          `Blocked blind-fill for "${vaultKey}": ${argCheck.reason ?? 'requested --site does not match active page.'}`,
        );
      }
    }

    // 3. Enforce strict binding against Vault secret's authoritative bound site
    const bindCheck = evaluateSecretDomainBinding(liveUrl, boundSite, { allowHttpHosts });
    if (!bindCheck.allowed) {
      throw new PolicyBlockedError(
        `Blocked blind-fill for "${vaultKey}": ${bindCheck.reason ?? 'domain binding check failed.'}`,
      );
    }
  }

  /**
   * Blind Fill: retrieves or generates secret in Vault and injects directly into DOM via CDP.
   * Never exposes secret value to stdout/IPC/model context.
   * Strictly enforces origin/domain binding between Vault secret's site metadata and the live page.
   */
  async fillSecret(
    profileName: string,
    ref: string,
    opts: {
      site?: string;
      field?: string;
      key?: string;
      createIfMissing?: boolean;
      snapId?: string;
      expect?: string;
    },
  ): Promise<{ vaultKey: string; created: boolean; mask: string }> {
    return this.enqueue(profileName, async (session) => {
      const entry = this.resolveRefEntry(session, ref, opts);
      const liveUrl = await this.getLiveFrameUrlLocked(session, entry);
      const liveParsed = new URL(liveUrl);
      const defaultPageSite = liveParsed.port ? liveParsed.host : liveParsed.hostname;
      const vaultKey =
        opts.key ??
        siteCredentialKey(
          opts.site || defaultPageSite,
          opts.field || 'password',
        );

      const metaList = await this.vault.listMeta();
      const existingMeta = metaList.find((m) => m.key === vaultKey);
      let secret = await this.vault.getSecretInternal(vaultKey);
      let created = false;
      if (!secret) {
        if (!opts.createIfMissing) {
          throw new Error(
            `Secret "${vaultKey}" not found in vault. Pass --create-if-missing to generate a strong password automatically.`,
          );
        }
        const bindSite = opts.site || defaultPageSite;
        this.assertDomainBoundFillLocked(liveUrl, session.lastSnapshot!.rawUrl, bindSite, opts.site, vaultKey);
        await this.vault.generateAndStoreSecret(vaultKey, {
          site: bindSite,
          field: opts.field ?? 'password',
        });
        secret = await this.vault.getSecretInternal(vaultKey);
        created = true;
      } else {
        this.assertDomainBoundFillLocked(
          liveUrl,
          session.lastSnapshot!.rawUrl,
          existingMeta?.site,
          opts.site,
          vaultKey,
        );
      }

      if (!secret) {
        throw new Error(`Failed to resolve secret "${vaultKey}" from vault.`);
      }

      await this.setElementValueLocked(session, entry, secret, true);
      return {
        vaultKey,
        created,
        mask: summarizeSecretMask(secret),
      };
    });
  }

  /**
   * Blind TOTP 2FA Fill: reads encrypted Base32/otpauth:// seed from Vault, computes
   * RFC 6238 code in memory, and injects directly into DOM via CDP without returning plaintext.
   * Strictly enforces origin/domain binding between Vault TOTP's site metadata and the live page.
   */
  async fillTotp(
    profileName: string,
    ref: string,
    opts: {
      site?: string;
      key?: string;
      snapId?: string;
      expect?: string;
    },
  ): Promise<{ vaultKey: string; digits: number; remainingSeconds: number }> {
    return this.enqueue(profileName, async (session) => {
      const entry = this.resolveRefEntry(session, ref, opts);
      const liveUrl = await this.getLiveFrameUrlLocked(session, entry);
      const liveParsed = new URL(liveUrl);
      const defaultPageSite = liveParsed.port ? liveParsed.host : liveParsed.hostname;
      const vaultKey =
        opts.key ??
        siteCredentialKey(
          opts.site || defaultPageSite,
          'totp',
        );
      const metaList = await this.vault.listMeta();
      const existingMeta = metaList.find((m) => m.key === vaultKey);
      const rawSeed = await this.vault.getSecretInternal(vaultKey);
      if (!rawSeed) {
        throw new Error(
          `TOTP seed "${vaultKey}" not found in vault. Add it via "echo <BASE32_OR_OTPAUTH_URI> | kuroko vault totp-set --site <domain>" or kuroko ui.`,
        );
      }
      this.assertDomainBoundFillLocked(
        liveUrl,
        session.lastSnapshot!.rawUrl,
        existingMeta?.site,
        opts.site,
        vaultKey,
      );
      const { code, digits, remainingSeconds } = generateTotpCode(rawSeed);
      await this.setElementValueLocked(session, entry, code, true);
      return { vaultKey, digits, remainingSeconds };
    });
  }

  /**
   * Safe file upload into <input type="file"> via CDP DOM.setFileInputFiles,
   * rejecting sensitive credential files (.env, vault keys, SSH private keys).
   */
  async uploadFile(
    profileName: string,
    ref: string,
    opts: { filePath: string; cwd?: string; snapId?: string; expect?: string },
  ): Promise<{ uploadedRef: string; filename: string; bytes: number }> {
    const resolved = path.resolve(opts.cwd || process.cwd(), opts.filePath);
    const baseName = path.basename(resolved).toLowerCase();
    if (
      BLOCKED_UPLOAD_FILENAMES.has(baseName) ||
      baseName.startsWith('.env.') ||
      resolved.toLowerCase().includes(`${path.sep}.ssh${path.sep}`)
    ) {
      throw new Error(
        `Refusing to upload sensitive file "${baseName}" via browser-upload (blocked by safety rules).`,
      );
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      throw new Error(`Upload file not found: ${resolved}`);
    }
    const stat = fs.statSync(resolved);

    return this.enqueue(profileName, async (session) => {
      const entry = this.resolveRefEntry(session, ref, opts);
      const sid = entry.sessionId || session.activeSessionId;
      await session.cdp.send(
        'DOM.setFileInputFiles',
        { backendNodeId: entry.backendDOMNodeId, files: [resolved] },
        sid,
      );
      return { uploadedRef: entry.ref, filename: path.basename(resolved), bytes: stat.size };
    });
  }

  getNetworkLog(
    profileName: string,
    opts?: { limit?: number; errorsOnly?: boolean; filter?: string; clear?: boolean },
  ): {
    profile: string;
    totalRecorded: number;
    items: Array<Omit<NetworkLogEntry, '_startMs'>>;
  } {
    const session = this.sessions.get(profileName);
    if (!session) {
      return { profile: profileName, totalRecorded: 0, items: [] };
    }
    const limit = Math.max(1, Math.min(MAX_NETWORK_LOG_ENTRIES, opts?.limit ?? 30));
    const filterLower = opts?.filter?.trim().toLowerCase() ?? '';
    const redactor = new SecretRedactor(this.policy);

    let filtered = session.networkLog;
    if (opts?.errorsOnly) {
      filtered = filtered.filter((e) => e.failed || (typeof e.status === 'number' && e.status >= 400));
    }
    if (filterLower) {
      filtered = filtered.filter(
        (e) =>
          e.url.toLowerCase().includes(filterLower) ||
          e.method.toLowerCase().includes(filterLower) ||
          e.resourceType.toLowerCase().includes(filterLower),
      );
    }

    const items = filtered.slice(-limit).map(({ _startMs: _, ...rest }) => ({
      ...rest,
      errorText: rest.errorText
        ? redactor.redactText(rest.errorText, { placeholderMode: 'simple' }).text
        : undefined,
    }));
    const totalRecorded = session.networkLog.length;

    if (opts?.clear) {
      session.networkLog.length = 0;
      session.networkIndex.clear();
    }

    return { profile: profileName, totalRecorded, items };
  }

  listDownloads(profileName: string): {
    profile: string;
    downloadsDir: string;
    files: Array<{ name: string; bytes: number; modifiedAt: string }>;
  } {
    const downloadsDir = path.join(this.paths.downloadsDir, profileName);
    if (!fs.existsSync(downloadsDir)) {
      return { profile: profileName, downloadsDir, files: [] };
    }
    const files = fs
      .readdirSync(downloadsDir, { withFileTypes: true })
      .filter((d) => d.isFile() && !d.name.endsWith('.crdownload') && !d.name.endsWith('.tmp'))
      .map((d) => {
        const st = fs.statSync(path.join(downloadsDir, d.name));
        return {
          name: d.name,
          bytes: st.size,
          modifiedAt: st.mtime.toISOString(),
          mtimeMs: st.mtimeMs,
        };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs)
      .map(({ mtimeMs: _, ...rest }) => rest);

    return { profile: profileName, downloadsDir, files };
  }

  /**
   * Zero-plaintext credential file capture: reads a downloaded file (e.g. GCP service-account.json
   * or .pem private key) from the isolated downloads dir, encrypts directly into Vault, and
   * securely overwrites + deletes the plaintext file on disk (unless keep=true).
   */
  async captureDownloadToVault(
    profileName: string,
    opts: { asKey: string; filename?: string; keep?: boolean },
  ): Promise<{ vaultKey: string; filename: string; bytes: number; mask: string; shredded: boolean }> {
    const { downloadsDir, files } = this.listDownloads(profileName);
    if (files.length === 0) {
      throw new Error(
        `No completed downloads found in isolated downloads directory (${downloadsDir}).`,
      );
    }

    const chosen = opts.filename
      ? files.find((f) => f.name === path.basename(opts.filename!))
      : files[0];
    if (!chosen) {
      throw new Error(`Downloaded file "${opts.filename}" not found in ${downloadsDir}.`);
    }

    const fullPath = path.resolve(downloadsDir, chosen.name);
    if (!fullPath.startsWith(path.resolve(downloadsDir) + path.sep)) {
      throw new Error('Path traversal rejected for downloaded file.');
    }
    const stat = fs.statSync(fullPath);
    if (stat.size === 0) {
      throw new Error(`Downloaded file "${chosen.name}" is empty.`);
    }
    if (stat.size > 2 * 1024 * 1024) {
      throw new Error(`Downloaded file "${chosen.name}" exceeds 2MB vault capture limit.`);
    }

    const rawBuf = fs.readFileSync(fullPath);
    const hasNullByte = rawBuf.includes(0);
    const secretValue = hasNullByte
      ? `base64:${rawBuf.toString('base64')}`
      : rawBuf.toString('utf8').trim();

    const session = this.sessions.get(profileName);
    const meta = await this.vault.setSecret(opts.asKey, secretValue, {
      site: safeHost(session?.lastSnapshot?.rawUrl),
      field: 'downloaded_credential',
    });

    let shredded = false;
    if (!opts.keep) {
      try {
        fs.writeFileSync(fullPath, Buffer.alloc(rawBuf.length, 0));
        fs.unlinkSync(fullPath);
        shredded = true;
      } catch {
        // best-effort shred
      }
    }

    return {
      vaultKey: meta.key,
      filename: chosen.name,
      bytes: stat.size,
      mask: meta.mask,
      shredded,
    };
  }

  /**
   * Dual-mode Blind Capture:
   * - fromRef: direct DOM read via CDP without printing plaintext to stdout
   * - clickCopyRef: clicks Copy button and intercepts value from in-memory clipboard hook
   */
  async vaultCapture(
    profileName: string,
    opts: {
      asKey: string;
      fromRef?: string;
      clickCopyRef?: string;
      snapId?: string;
      expect?: string;
      timeoutMs?: number;
    },
  ): Promise<{ vaultKey: string; mode: 'dom' | 'clipboard_hook'; mask: string; length: number }> {
    return this.enqueue(profileName, async (session) => {
      if (opts.fromRef) {
        const entry = this.resolveRefEntry(session, opts.fromRef, opts);
        const sid = entry.sessionId || session.activeSessionId;
        const resolved = await session.cdp.send<{ object?: { objectId?: string } }>(
          'DOM.resolveNode',
          { backendNodeId: entry.backendDOMNodeId },
          sid,
        );
        const objectId = resolved.object?.objectId;
        if (!objectId) throw new Error(`Could not resolve DOM node for ${entry.ref}`);

        const valRes = await session.cdp.send<{ result?: { value?: string } }>(
          'Runtime.callFunctionOn',
          {
            objectId,
            returnByValue: true,
            functionDeclaration: `function() {
              if (typeof this.value === 'string' && this.value.trim().length > 0) return this.value.trim();
              return (this.textContent || '').trim();
            }`,
          },
          sid,
        );

        const secret = String(valRes.result?.value ?? '').trim();
        if (!secret) {
          throw new Error(`No non-empty text/value found at ${entry.ref}`);
        }
        const meta = await this.vault.setSecret(opts.asKey, secret, {
          site: safeHost(session.lastSnapshot?.rawUrl),
          field: 'api_key',
        });
        return {
          vaultKey: meta.key,
          mode: 'dom',
          mask: meta.mask,
          length: meta.length,
        };
      }

      if (opts.clickCopyRef) {
        const entry = this.resolveRefEntry(session, opts.clickCopyRef, opts);
        const chKey = JSON.stringify(session.clipboardHook.channelKey);

        // Read current clipboard capture sequence before clicking
        const seqBeforeRes = await session.cdp.send<{ result?: { value?: number } }>(
          'Runtime.evaluate',
          { expression: `window[${chKey}] ? window[${chKey}].seq() : -1`, returnByValue: true },
          session.activeSessionId,
        );
        const seqBefore = Number(seqBeforeRes.result?.value ?? -1);
        if (seqBefore < 0) {
          throw new Error(
            'In-memory clipboard hook is not active on this page. Reload the page and retry.',
          );
        }

        await this.virtualClickLocked(session, entry);

        const deadline = Date.now() + Math.max(500, Math.min(10_000, opts.timeoutMs ?? 4_000));
        let capturedText = '';
        while (Date.now() < deadline) {
          const pollRes = await session.cdp.send<{
            result?: { value?: { seq: number; text: string } | null };
          }>(
            'Runtime.evaluate',
            {
              expression: `window[${chKey}].consume(${seqBefore})`,
              returnByValue: true,
            },
            session.activeSessionId,
          );
          if (pollRes.result?.value?.text) {
            capturedText = pollRes.result.value.text.trim();
            break;
          }
          await new Promise((r) => setTimeout(r, 100));
        }

        if (!capturedText) {
          throw new Error(
            `Clicked ${entry.ref}, but no clipboard write was intercepted within ${opts.timeoutMs ?? 4000}ms.`,
          );
        }

        const meta = await this.vault.setSecret(opts.asKey, capturedText, {
          site: safeHost(session.lastSnapshot?.rawUrl),
          field: 'api_key',
        });
        return {
          vaultKey: meta.key,
          mode: 'clipboard_hook',
          mask: meta.mask,
          length: meta.length,
        };
      }

      throw new Error('vault-capture requires either --from <@ref> or --click-copy <@ref>.');
    });
  }

  async tabs(profileName: string): Promise<BrowserTabInfo[]> {
    return this.enqueue(profileName, async (session) => {
      const res = await session.cdp.send<{
        targetInfos: Array<{ targetId: string; type: string; url: string; title: string }>;
      }>('Target.getTargets');
      return res.targetInfos
        .filter((t) => t.type === 'page')
        .map((t) => ({
          targetId: t.targetId,
          url: redactUrl(t.url, this.config.host_bridge.strip_query_params),
          title: t.title,
          active: t.targetId === session.activeTargetId,
        }));
    });
  }

  async switchTab(profileName: string, targetId: string): Promise<{ targetId: string }> {
    return this.enqueue(profileName, async (session) => {
      let sid = session.attachedTargets.get(targetId);
      if (!sid) {
        sid = await this.attachAndHardenTarget(
          session.cdp,
          targetId,
          session.clipboardHook,
          session.webmcpBridge,
          {
            liteMode: session.liteMode,
            stealth: Boolean(this.config.browser.stealth ?? true),
            supportsResourceBlocking: session.launched.supportsResourceBlocking,
          },
        );
        session.attachedTargets.set(targetId, sid);
      }
      session.activeTargetId = targetId;
      session.activeSessionId = sid;
      session.lastSnapshot = undefined;
      return { targetId };
    });
  }

  async focus(profileName: string): Promise<{ focused: boolean; mode: BrowserMode }> {
    return this.enqueue(profileName, async (session) => {
      const focused = await this.focusLocked(session);
      return { focused, mode: session.launched.mode };
    });
  }

  async startWatch(
    profileName: string,
    ttlMs?: number,
    hooks?: { onDone?: () => void | Promise<void>; accountLabel?: string },
  ): Promise<WatchSessionInfo> {
    return this.enqueue(profileName, async (session) => {
      if (session.watchServer) {
        session.watchServer.updateHooks(hooks);
        return session.watchServer.getInfo();
      }
      const effectiveTtl =
        ttlMs && ttlMs > 0
          ? ttlMs
          : parseDurationMs(this.config.browser.watch_ttl || '10m');
      const watchServer = new ScreencastWatchServer({
        profile: profileName,
        cdp: session.cdp,
        getSessionId: () => session.activeSessionId,
        stripQueryParams: this.config.host_bridge.strip_query_params,
        ttlMs: effectiveTtl,
        accountLabel: hooks?.accountLabel,
        onDone: hooks?.onDone,
        onStopped: () => {
          if (session.watchServer === watchServer) {
            session.watchServer = undefined;
          }
        },
      });
      session.watchServer = watchServer;
      return watchServer.start();
    });
  }

  async stopWatch(profileName: string): Promise<boolean> {
    const session = this.sessions.get(profileName);
    if (!session?.watchServer) return false;
    const srv = session.watchServer;
    session.watchServer = undefined;
    await srv.stop();
    return true;
  }

  private async applySessionHandoffLocked(
    session: ProfileSession,
    targetUrl: string,
    origin: string,
    cookies: HandoffCookieInput[],
    localStorageEntries: Record<string, string>,
  ): Promise<{ cookiesImported: number; localStorageImported: number }> {
    const tabHost = new URL(targetUrl).hostname.toLowerCase();
    let cookiesImported = 0;

    for (const c of cookies) {
      const sameSite = normalizeSameSite(c.sameSite);
      const isDomainCookie = c.domain.startsWith('.') || c.domain.toLowerCase() !== tabHost;
      const params: Record<string, unknown> = {
        name: c.name,
        value: c.value,
        path: c.path || '/',
        secure: Boolean(c.secure),
        httpOnly: Boolean(c.httpOnly),
        url: origin,
      };
      if (isDomainCookie) {
        params.domain = c.domain;
      }
      if (sameSite) {
        params.sameSite = sameSite;
      }
      if (typeof c.expirationDate === 'number' && Number.isFinite(c.expirationDate)) {
        params.expires = c.expirationDate;
      }

      const res = await session.cdp.send<{ success?: boolean }>(
        'Network.setCookie',
        params,
        session.activeSessionId,
      );
      if (res.success !== false) {
        cookiesImported++;
      }
    }

    const lsPairs = Object.entries(localStorageEntries);
    let localStorageImported = 0;
    let seedScriptId: string | undefined;

    if (lsPairs.length > 0) {
      // Pre-seed localStorage strictly on matching origin BEFORE page JS runs
      const seedRes = await session.cdp.send<{ identifier?: string }>(
        'Page.addScriptToEvaluateOnNewDocument',
        {
          source: `(() => {
            try {
              if (window.location.origin !== ${JSON.stringify(origin)}) return;
              const entries = ${JSON.stringify(lsPairs)};
              for (const [k, v] of entries) {
                window.localStorage.setItem(k, v);
              }
            } catch {}
          })();`,
        },
        session.activeSessionId,
      );
      seedScriptId = seedRes.identifier;
      localStorageImported = lsPairs.length;
    }

    try {
      const loadWait = new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          unsub();
          resolve();
        }, 10_000);
        const unsub = session.cdp.on('Page.loadEventFired', (_p, sid) => {
          if (sid === session.activeSessionId) {
            clearTimeout(timer);
            unsub();
            resolve();
          }
        });
      });
      await session.cdp.send('Page.navigate', { url: targetUrl }, session.activeSessionId);
      await loadWait;
      await new Promise((r) => setTimeout(r, 200));
    } finally {
      if (seedScriptId) {
        await session.cdp
          .send(
            'Page.removeScriptToEvaluateOnNewDocument',
            { identifier: seedScriptId },
            session.activeSessionId,
          )
          .catch(() => {});
      }
    }

    return { cookiesImported, localStorageImported };
  }

  async startSessionHandoff(
    profileName: string,
    opts?: { ttlMs?: number; onCompleted?: (result: HandoffResult) => void },
  ): Promise<HandoffSessionInfo> {
    return this.enqueue(profileName, async (session) => {
      if (session.handoffServer) {
        await session.handoffServer.stop().catch(() => {});
        session.handoffServer = undefined;
      }

      const handoffServer = new SessionHandoffServer({
        profile: profileName,
        policy: this.policy,
        stripQueryParams: this.config.host_bridge.strip_query_params,
        ttlMs: opts?.ttlMs ?? 2 * 60 * 1000,
        onApply: (targetUrl, origin, cookies, ls) =>
          this.enqueue(profileName, (s) =>
            this.applySessionHandoffLocked(s, targetUrl, origin, cookies, ls),
          ),
        onCompleted: opts?.onCompleted,
        onStopped: () => {
          if (session.handoffServer === handoffServer) {
            session.handoffServer = undefined;
          }
        },
      });

      session.handoffServer = handoffServer;
      return handoffServer.start();
    });
  }

  async stopSessionHandoff(profileName: string): Promise<boolean> {
    const session = this.sessions.get(profileName);
    if (!session?.handoffServer) return false;
    const srv = session.handoffServer;
    session.handoffServer = undefined;
    await srv.stop();
    return true;
  }

  /**
   * Monitors the active page until a HUMAN_ACTION_REQUIRED blocker (CAPTCHA / 2FA) clears.
   * When auto_hide_after_human is enabled in parked mode, minimizes the window back to the
   * background and stops any active watch server so the Agent can resume smoothly.
   */
  async waitHumanClear(
    profileName: string,
    opts?: { timeoutMs?: number; pollMs?: number },
  ): Promise<{
    cleared: boolean;
    autoHidden: boolean;
    status: IpcStatus;
    url: string;
    title: string;
    waitedMs: number;
  }> {
    const start = Date.now();
    const timeoutMs = Math.max(2_000, Math.min(300_000, opts?.timeoutMs ?? 120_000));
    const pollMs = Math.max(250, Math.min(5_000, opts?.pollMs ?? 1_000));
    const deadline = start + timeoutMs;

    let lastSnap = await this.snapshot(profileName);
    while (lastSnap.status === 'HUMAN_ACTION_REQUIRED' && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, pollMs));
      lastSnap = await this.snapshot(profileName);
    }

    const cleared = lastSnap.status !== 'HUMAN_ACTION_REQUIRED';
    let autoHidden = false;

    if (cleared && this.config.browser.auto_hide_after_human) {
      await this.stopWatch(profileName).catch(() => {});
      const session = this.sessions.get(profileName);
      if (session && session.launched.mode === 'parked') {
        try {
          const win = await session.cdp.send<{ windowId: number }>('Browser.getWindowForTarget', {
            targetId: session.activeTargetId,
          });
          await session.cdp.send('Browser.setWindowBounds', {
            windowId: win.windowId,
            bounds: { windowState: 'minimized' },
          });
          autoHidden = true;
        } catch {
          // Best-effort minimize (may be restricted on Wayland)
        }
      }
    }

    return {
      cleared,
      autoHidden,
      status: lastSnap.status,
      url: lastSnap.url,
      title: lastSnap.title,
      waitedMs: Date.now() - start,
    };
  }

  // =========================================================================
  // v1.0.0 AI-Native Runtime: Per-Tab Session Leases, Declarative Plan Exec,
  // Snapshot Diff, Markdown Reader, WebMCP Bridge & Web-to-API Distiller
  // =========================================================================

  private findLeaseByCdpSession(cdpSessionId: string): TabLease | undefined {
    for (const lease of this.leases.values()) {
      if (lease.cdpSessionId === cdpSessionId) return lease;
    }
    return undefined;
  }

  private toLeaseInfo(lease: TabLease): SessionLeaseInfo {
    return {
      leaseId: lease.leaseId,
      ownerAgentId: lease.ownerAgentId,
      profile: lease.profileName,
      accountId: lease.accountId,
      engine: lease.engine,
      targetId: lease.targetId,
      url: lease.lastSnapshot?.url ?? 'about:blank',
      title: lease.lastSnapshot?.title ?? '',
      snapId: lease.lastSnapshot?.snapId,
      distillActive: Boolean(lease.distill?.active),
      watchActive: Boolean(lease.watchServer),
      createdAt: lease.createdAt,
      expiresAt: new Date(lease.expiresAtMs).toISOString(),
    };
  }

  getLeaseInfo(leaseId: string): SessionLeaseInfo | null {
    const lease = this.leases.get(leaseId);
    return lease ? this.toLeaseInfo(lease) : null;
  }

  listLeases(ownerAgentId?: string): SessionLeaseInfo[] {
    const out: SessionLeaseInfo[] = [];
    for (const lease of this.leases.values()) {
      if (ownerAgentId && lease.ownerAgentId !== ownerAgentId) continue;
      out.push(this.toLeaseInfo(lease));
    }
    return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  private requireOwnedLease(leaseId: string, callerAgentId: string, allowAdmin = false): TabLease {
    const lease = this.leases.get(leaseId);
    if (!lease) {
      throw new Error(`Session lease "${leaseId}" not found or expired. Open a new session with "kuroko session open".`);
    }
    if (!allowAdmin && lease.ownerAgentId !== callerAgentId) {
      throw new PolicyBlockedError(
        `Session lease "${leaseId}" is owned by agent "${lease.ownerAgentId}" (caller "${callerAgentId}" cannot access another agent's tab lease).`,
      );
    }
    return lease;
  }

  private enqueueLease<T>(
    lease: TabLease,
    task: (session: ProfileSession, lease: TabLease) => Promise<T>,
  ): Promise<T> {
    const prev = lease.queue;
    let release!: () => void;
    const next = new Promise<void>((r) => {
      release = r;
    });
    lease.queue = next;

    return (async (): Promise<T> => {
      await prev;
      try {
        const session = this.sessions.get(lease.profileName);
        if (!session || !session.cdp.isOpen()) {
          this.leases.delete(lease.leaseId);
          throw new Error(`Underlying browser for lease "${lease.leaseId}" is no longer running.`);
        }
        this.touchSession(lease.profileName, session);
        return await task(session, lease);
      } finally {
        release();
      }
    })();
  }

  private async navigateTabLocked(
    session: ProfileSession,
    cdpSessionId: string,
    url: string,
  ): Promise<{ blocked?: string }> {
    const decision = evaluateUrlPolicy(url, this.policy, this.getUrlPolicyOptions());
    if (!decision.allowed) {
      return { blocked: decision.blockedReason ?? 'Blocked by policy.yaml' };
    }

    const loadWait = new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 8_000);
      const unsub = session.cdp.on('Page.loadEventFired', (_params, sid) => {
        if (sid === cdpSessionId) {
          clearTimeout(timer);
          unsub();
          resolve();
        }
      });
    });

    const navRes = await session.cdp.send<{ frameId?: string; errorText?: string }>(
      'Page.navigate',
      { url },
      cdpSessionId,
    );
    if (navRes.errorText) {
      if (navRes.errorText.includes('ERR_BLOCKED_BY_CLIENT')) {
        return { blocked: 'Navigation or redirect was blocked by policy.yaml' };
      }
      throw new Error(`Navigation failed: ${navRes.errorText}`);
    }
    await loadWait;
    await new Promise((r) => setTimeout(r, 220));
    return {};
  }

  private async takeLeaseSnapshotLocked(
    session: ProfileSession,
    lease: TabLease,
  ): Promise<SnapshotData> {
    const snapId = `${lease.leaseId.slice(0, 9)}_s${++lease.snapCounter}`;
    const webmcpTools = await discoverWebMcpTools(
      session.cdp,
      lease.cdpSessionId,
      session.webmcpBridge.channelKey,
    );
    const snap = await captureProtectedSnapshot({
      cdp: session.cdp,
      sessionId: lease.cdpSessionId,
      snapId,
      policy: this.policy,
      stripQueryParams: this.config.host_bridge.strip_query_params,
      extraFrameSessions: Array.from(session.iframeSessions.values()),
      urlPolicyOptions: this.getUrlPolicyOptions(),
      webmcpTools,
    });
    lease.lastSnapshot = snap;
    return snap;
  }

  private resolveLeaseRefEntry(
    lease: TabLease,
    ref: string,
    opts?: { snapId?: string; expect?: string },
  ): SnapshotRefEntry {
    const snap = lease.lastSnapshot;
    if (!snap) {
      throw new Error(`No snapshot exists for session "${lease.leaseId}". Run "kuroko session snap ${lease.leaseId}" first.`);
    }
    if (opts?.snapId && opts.snapId !== snap.snapId) {
      throw new Error(
        `Snapshot drifted for "${lease.leaseId}": expected ${opts.snapId}, current is ${snap.snapId}. Re-snapshot before acting.`,
      );
    }
    const cleanRef = ref.startsWith('@') ? ref : `@${ref}`;
    const entry = snap.refs.get(cleanRef);
    if (!entry) {
      throw new Error(
        `Element ref "${cleanRef}" not found in session "${lease.leaseId}" snapshot ${snap.snapId}.`,
      );
    }
    if (opts?.expect) {
      const needle = opts.expect.toLowerCase();
      const hay = `${entry.role} ${entry.redactedName}`.toLowerCase();
      if (!hay.includes(needle)) {
        throw new Error(
          `Element assertion failed for ${cleanRef}: expected text matching "${opts.expect}", got [${entry.role}] "${entry.redactedName}".`,
        );
      }
    }
    return entry;
  }

  async openLease(options: OpenLeaseOptions): Promise<{
    lease: SessionLeaseInfo;
    snap: SnapshotData;
    blockedReason?: string;
  }> {
    const { agentId, profileName, accountId, engine, url, maxConcurrentForAgent = 6 } = options;

    // Enforce per-agent concurrency cap
    let agentCount = 0;
    for (const l of this.leases.values()) {
      if (l.ownerAgentId === agentId) agentCount++;
    }
    if (agentCount >= maxConcurrentForAgent) {
      throw new PolicyBlockedError(
        `Agent "${agentId}" reached maxConcurrentSessions (${maxConcurrentForAgent}). Close an existing session lease first.`,
      );
    }

    if (url) {
      const preCheck = evaluateUrlPolicy(url, this.policy, this.getUrlPolicyOptions());
      if (!preCheck.allowed) {
        throw new PolicyBlockedError(preCheck.blockedReason ?? 'Blocked by policy.yaml');
      }
    }

    const requiresAuth = Boolean(accountId) || profileName.startsWith('acct-');
    const session = await this.ensureSession(profileName, engine, requiresAuth);
    this.touchSession(profileName, session);

    // Claim the initial blank target if nobody owns it yet; otherwise spawn a brand-new isolated Tab!
    let targetId: string;
    let cdpSessionId: string;
    const initialUnused =
      !session.claimedTargets.has(session.activeTargetId) &&
      !session.lastSnapshot &&
      session.attachedTargets.has(session.activeTargetId);

    if (initialUnused) {
      targetId = session.activeTargetId;
      cdpSessionId = session.activeSessionId;
      session.claimedTargets.add(targetId);
    } else {
      const created = await session.cdp.send<{ targetId: string }>('Target.createTarget', {
        url: 'about:blank',
      });
      targetId = created.targetId;
      session.claimedTargets.add(targetId);
      const existingSid = session.attachedTargets.get(targetId);
      if (existingSid) {
        cdpSessionId = existingSid;
      } else {
        cdpSessionId = await this.attachAndHardenTarget(
          session.cdp,
          targetId,
          session.clipboardHook,
          session.webmcpBridge,
          {
            liteMode: session.liteMode,
            stealth: this.config.browser.stealth !== false,
            supportsResourceBlocking: session.launched.supportsResourceBlocking,
          },
        );
        session.attachedTargets.set(targetId, cdpSessionId);
      }
    }

    const ttlMs = Math.max(
      30_000,
      Math.min(4 * 3_600_000, options.ttlMs ?? parseDurationMs(this.config.browser.session_ttl || '30m')),
    );
    const leaseId = `sess_${randomBytes(6).toString('hex')}`;
    const now = Date.now();
    const lease: TabLease = {
      leaseId,
      ownerAgentId: agentId,
      profileName,
      accountId,
      engine: session.launched.engine,
      targetId,
      cdpSessionId,
      snapCounter: 0,
      createdAt: new Date(now).toISOString(),
      expiresAtMs: now + ttlMs,
      queue: Promise.resolve(),
    };

    lease.ttlTimer = setTimeout(() => {
      void this.closeLease(leaseId, agentId, true);
    }, ttlMs);
    lease.ttlTimer.unref();
    this.leases.set(leaseId, lease);

    return this.enqueueLease(lease, async (sess, tabLease) => {
      if (url) {
        const nav = await this.navigateTabLocked(sess, tabLease.cdpSessionId, url);
        if (nav.blocked) {
          await this.closeLease(leaseId, agentId, true);
          throw new PolicyBlockedError(nav.blocked);
        }
      }
      const snap = await this.takeLeaseSnapshotLocked(sess, tabLease);
      return {
        lease: this.toLeaseInfo(tabLease),
        snap,
      };
    });
  }

  async closeLease(leaseId: string, callerAgentId: string, forceAdmin = false): Promise<boolean> {
    const lease = this.leases.get(leaseId);
    if (!lease) return false;
    if (!forceAdmin && lease.ownerAgentId !== callerAgentId) {
      throw new PolicyBlockedError(
        `Session lease "${leaseId}" is owned by "${lease.ownerAgentId}". Cannot close another agent's lease.`,
      );
    }
    if (lease.ttlTimer) clearTimeout(lease.ttlTimer);
    if (lease.watchServer) {
      await lease.watchServer.stop().catch(() => {});
      lease.watchServer = undefined;
    }
    this.leases.delete(leaseId);

    const session = this.sessions.get(lease.profileName);
    if (session && session.cdp.isOpen()) {
      session.claimedTargets.delete(lease.targetId);
      // Close dedicated tab if at least one other page target exists so Chrome stays alive cleanly
      if (session.attachedTargets.size > 1) {
        await session.cdp.send('Target.closeTarget', { targetId: lease.targetId }).catch(() => {});
        session.attachedTargets.delete(lease.targetId);
      } else {
        await session.cdp.send('Page.navigate', { url: 'about:blank' }, lease.cdpSessionId).catch(() => {});
      }
    }
    return true;
  }

  async revokeAgentLeases(agentId: string): Promise<number> {
    const matching = Array.from(this.leases.values()).filter((l) => l.ownerAgentId === agentId);
    for (const l of matching) {
      await this.closeLease(l.leaseId, agentId, true).catch(() => {});
    }
    return matching.length;
  }

  async snapshotLease(
    leaseId: string,
    callerAgentId: string,
    opts: { mode?: 'diff' | 'full' | 'compact'; allowAdmin?: boolean } = {},
  ): Promise<{ lease: SessionLeaseInfo; snap: SnapshotData; diff?: SnapshotDiffResult; text: string }> {
    const lease = this.requireOwnedLease(leaseId, callerAgentId, opts.allowAdmin);
    return this.enqueueLease(lease, async (session, tabLease) => {
      const prev = tabLease.lastSnapshot;
      const next = await this.takeLeaseSnapshotLocked(session, tabLease);
      const mode = opts.mode ?? 'diff';
      if (mode === 'full') {
        return { lease: this.toLeaseInfo(tabLease), snap: next, text: next.content };
      }
      if (mode === 'compact') {
        return { lease: this.toLeaseInfo(tabLease), snap: next, text: formatCompactSnapshot(next) };
      }
      const diff = computeSnapshotDiff(prev, next, { compact: false });
      return { lease: this.toLeaseInfo(tabLease), snap: next, diff, text: diff.text };
    });
  }

  async readLease(
    leaseId: string,
    callerAgentId: string,
    opts: { format?: 'markdown' | 'snapshot'; allowAdmin?: boolean } = {},
  ): Promise<{
    lease: SessionLeaseInfo;
    url: string;
    title: string;
    format: 'markdown' | 'snapshot';
    content: string;
    redactedCount: number;
    snapId?: string;
  }> {
    const lease = this.requireOwnedLease(leaseId, callerAgentId, opts.allowAdmin);
    return this.enqueueLease(lease, async (session, tabLease) => {
      const fmt = opts.format ?? 'markdown';
      if (fmt === 'snapshot') {
        const snap = await this.takeLeaseSnapshotLocked(session, tabLease);
        return {
          lease: this.toLeaseInfo(tabLease),
          url: snap.url,
          title: snap.title,
          format: 'snapshot',
          content: snap.content,
          redactedCount: snap.redactedCount,
          snapId: snap.snapId,
        };
      }
      const md = await extractReadableMarkdown({
        cdp: session.cdp,
        sessionId: tabLease.cdpSessionId,
        policy: this.policy,
        stripQueryParams: this.config.host_bridge.strip_query_params,
      });
      return {
        lease: this.toLeaseInfo(tabLease),
        url: md.url,
        title: md.title,
        format: 'markdown',
        content: md.markdown,
        redactedCount: md.redactedCount,
      };
    });
  }

  async quickRead(options: {
    agentId: string;
    url: string;
    profileName: string;
    accountId?: string;
    engine?: BrowserEnginePreference;
    format?: 'markdown' | 'snapshot';
  }): Promise<{
    url: string;
    title: string;
    engine: EngineKind;
    format: 'markdown' | 'snapshot';
    content: string;
    redactedCount: number;
  }> {
    const opened = await this.openLease({
      agentId: options.agentId,
      profileName: options.profileName,
      accountId: options.accountId,
      engine: options.engine ?? (options.accountId ? 'chromium' : 'auto'),
      url: options.url,
      ttlMs: 60_000,
      maxConcurrentForAgent: 16,
    });
    try {
      const readRes = await this.readLease(opened.lease.leaseId, options.agentId, {
        format: options.format ?? 'markdown',
      });
      return {
        url: readRes.url,
        title: readRes.title,
        engine: opened.lease.engine,
        format: readRes.format,
        content: readRes.content,
        redactedCount: readRes.redactedCount,
      };
    } finally {
      await this.closeLease(opened.lease.leaseId, options.agentId, true).catch(() => {});
    }
  }

  async webmcpListLease(
    leaseId: string,
    callerAgentId: string,
    allowAdmin = false,
  ): Promise<{ lease: SessionLeaseInfo; tools: WebMcpToolDescriptor[] }> {
    const lease = this.requireOwnedLease(leaseId, callerAgentId, allowAdmin);
    return this.enqueueLease(lease, async (session, tabLease) => {
      const tools = await discoverWebMcpTools(
        session.cdp,
        tabLease.cdpSessionId,
        session.webmcpBridge.channelKey,
      );
      return { lease: this.toLeaseInfo(tabLease), tools };
    });
  }

  async webmcpCallLease(
    leaseId: string,
    callerAgentId: string,
    toolName: string,
    args: Record<string, unknown>,
    returnMode: PlanReturnMode = 'diff',
  ): Promise<{
    ok: boolean;
    source?: string;
    text: string;
    redactedCount: number;
    error?: string;
    snapId: string;
    delta?: SnapshotDiffResult;
  }> {
    const lease = this.requireOwnedLease(leaseId, callerAgentId);
    return this.enqueueLease(lease, async (session, tabLease) => {
      const prev = tabLease.lastSnapshot;
      const callRes = await invokeWebMcpTool({
        cdp: session.cdp,
        sessionId: tabLease.cdpSessionId,
        channelKey: session.webmcpBridge.channelKey,
        toolName,
        args,
        policy: this.policy,
      });
      await new Promise((r) => setTimeout(r, 180));
      const next = await this.takeLeaseSnapshotLocked(session, tabLease);
      if (tabLease.distill?.active && callRes.ok) {
        tabLease.distill.recordedSteps.push({ op: 'webmcp', tool: toolName, args });
      }
      const delta = returnMode === 'diff' ? computeSnapshotDiff(prev, next) : undefined;
      return {
        ...callRes,
        snapId: next.snapId,
        delta,
      };
    });
  }

  async distillStartLease(
    leaseId: string,
    callerAgentId: string,
  ): Promise<{ lease: SessionLeaseInfo; startedAt: string }> {
    const lease = this.requireOwnedLease(leaseId, callerAgentId);
    return this.enqueueLease(lease, async (_session, tabLease) => {
      const startedAt = new Date().toISOString();
      tabLease.distill = {
        active: true,
        startedAt,
        exchanges: [],
        recordedSteps: [],
        pendingReq: new Map(),
      };
      return { lease: this.toLeaseInfo(tabLease), startedAt };
    });
  }

  async distillStopLease(
    leaseId: string,
    callerAgentId: string,
    opts: { name: string; kind: 'api' | 'macro' },
  ): Promise<{
    kind: 'api' | 'macro';
    draft?: DistillDraftMeta;
    macro?: DistilledMacroDefinition;
    capturedExchanges: number;
    recordedSteps: number;
  }> {
    const lease = this.requireOwnedLease(leaseId, callerAgentId);
    return this.enqueueLease(lease, async (_session, tabLease) => {
      const rec = tabLease.distill;
      if (!rec || !rec.active) {
        throw new Error(`Distill recording is not active on session "${leaseId}". Run "kuroko distill start ${leaseId}" first.`);
      }
      rec.active = false;
      const exchanges = [...rec.exchanges];
      const steps = [...rec.recordedSteps];
      tabLease.distill = undefined;

      if (opts.kind === 'api') {
        const synth = synthesizeYamlApiDraft({
          name: opts.name,
          exchanges,
          agentId: callerAgentId,
        });
        const draft = this.distillStore.saveApiDraft({
          name: opts.name,
          yamlText: synth.yamlText,
          origin: synth.origin,
          actionCount: synth.actionCount,
          agentId: callerAgentId,
        });
        return {
          kind: 'api',
          draft,
          capturedExchanges: exchanges.length,
          recordedSteps: steps.length,
        };
      }

      if (steps.length === 0) {
        throw new Error('No successful exec/webmcp steps were recorded for macro distillation.');
      }
      const origin = tabLease.lastSnapshot?.rawUrl
        ? (() => {
            try {
              return new URL(tabLease.lastSnapshot!.rawUrl).origin;
            } catch {
              return undefined;
            }
          })()
        : undefined;
      const macro = this.distillStore.saveMacro({
        name: opts.name,
        summary: `Deterministic macro (${steps.length} steps, recorded by ${callerAgentId})`,
        origin,
        createdByAgent: callerAgentId,
        variables: [],
        steps,
      });
      return {
        kind: 'macro',
        macro,
        capturedExchanges: exchanges.length,
        recordedSteps: steps.length,
      };
    });
  }

  /**
   * Declarative AI-Native Plan Execution Engine (`kuroko exec <sess_id> --plan '[...]'`).
   * Executes an ordered batch of steps atomically on the leased Tab, short-circuiting immediately
   * on policy violation, CAPTCHA/2FA blocker, OAuth consent, or element assertion failure, and
   * returning a compact semantic Delta / Markdown payload in a single round-trip.
   */
  async execPlanOnLease(
    leaseId: string,
    callerAgentId: string,
    steps: ExecPlanStep[],
    opts: { returnMode?: PlanReturnMode; cwd?: string; snapId?: string } = {},
  ): Promise<ExecPlanResult> {
    const lease = this.requireOwnedLease(leaseId, callerAgentId);
    const returnMode = opts.returnMode ?? 'diff';

    return this.enqueueLease(lease, async (session, tabLease) => {
      const initialSnap = tabLease.lastSnapshot;
      const stepResults: ExecStepResult[] = [];
      let totalRedacted = 0;
      let latestMarkdown: string | undefined;
      let expectedSnapId = opts.snapId;

      const finish = async (
        ok: boolean,
        status: IpcStatus,
        failedStepIndex?: number,
        error?: string,
      ): Promise<ExecPlanResult> => {
        const completedCount = stepResults.filter((r) => r.ok).length;
        const finalSnap =
          !ok && completedCount === 0 && initialSnap
            ? initialSnap
            : await this.takeLeaseSnapshotLocked(session, tabLease);
        totalRedacted += finalSnap.redactedCount;
        const effectiveStatus: IpcStatus =
          ok && finalSnap.status !== 'READY' ? finalSnap.status : status;

        let delta: SnapshotDiffResult | undefined;
        let markdown = latestMarkdown;
        if (returnMode === 'diff') {
          delta = computeSnapshotDiff(initialSnap, finalSnap);
        } else if (returnMode === 'full') {
          delta = {
            mode: 'full',
            changed: true,
            fromSnapId: initialSnap?.snapId,
            toSnapId: finalSnap.snapId,
            urlChanged: initialSnap?.rawUrl !== finalSnap.rawUrl,
            titleChanged: initialSnap?.title !== finalSnap.title,
            addedCount: finalSnap.refs.size,
            changedCount: 0,
            removedCount: 0,
            text: finalSnap.content,
          };
        } else if (returnMode === 'markdown' && !markdown) {
          const md = await extractReadableMarkdown({
            cdp: session.cdp,
            sessionId: tabLease.cdpSessionId,
            policy: this.policy,
            stripQueryParams: this.config.host_bridge.strip_query_params,
          });
          markdown = md.markdown;
          totalRedacted += md.redactedCount;
        }

        return {
          ok,
          status: effectiveStatus,
          leaseId: tabLease.leaseId,
          profile: tabLease.profileName,
          accountId: tabLease.accountId,
          engine: tabLease.engine,
          url: finalSnap.url,
          title: finalSnap.title,
          snapId: finalSnap.snapId,
          completedSteps: stepResults.filter((r) => r.ok).length,
          totalSteps: steps.length,
          failedStepIndex,
          error,
          blocker: finalSnap.blocker,
          oauth: finalSnap.oauthSummary,
          stepResults,
          delta,
          markdown,
          webmcpTools: finalSnap.webmcpTools,
          redactedCount: totalRedacted,
        };
      };

      const recordMacroStep = (s: ExecPlanStep) => {
        if (!tabLease.distill?.active) return;
        // Never persist literal typed secrets into macro files (fill_secret/fill_totp already use vault refs!)
        tabLease.distill.recordedSteps.push({ ...s });
      };

      for (let i = 0; i < steps.length; i++) {
        const step = steps[i]!;
        try {
          switch (step.op) {
            case 'open': {
              const nav = await this.navigateTabLocked(session, tabLease.cdpSessionId, step.url);
              if (nav.blocked) {
                stepResults.push({ index: i, op: 'open', ok: false, summary: 'blocked', error: nav.blocked });
                return finish(false, 'BLOCKED_BY_POLICY', i, nav.blocked);
              }
              const snap = await this.takeLeaseSnapshotLocked(session, tabLease);
              expectedSnapId = undefined;
              stepResults.push({ index: i, op: 'open', ok: true, summary: `opened ${snap.url}` });
              recordMacroStep(step);
              if (snap.status === 'HUMAN_ACTION_REQUIRED' || snap.status === 'OAUTH_CONSENT') {
                return finish(true, snap.status);
              }
              break;
            }

            case 'click': {
              const entry = this.resolveLeaseRefEntry(tabLease, step.ref, {
                snapId: expectedSnapId,
                expect: step.expect,
              });
              if (step.host && tabLease.lastSnapshot) {
                const curHost = new URL(tabLease.lastSnapshot.rawUrl).hostname.toLowerCase();
                const reqHost = step.host.toLowerCase();
                if (curHost !== reqHost && !curHost.endsWith(`.${reqHost}`)) {
                  throw new PolicyBlockedError(
                    `Host guard rejected click: expected "${step.host}", active page is "${curHost}".`,
                  );
                }
              }
              await this.virtualClickLocked(session, entry);
              await new Promise((r) => setTimeout(r, 220));
              const afterClick = await this.takeLeaseSnapshotLocked(session, tabLease);
              expectedSnapId = undefined;
              stepResults.push({
                index: i,
                op: 'click',
                ok: true,
                summary: `clicked ${entry.ref} [${entry.role}] "${entry.redactedName}"`,
              });
              recordMacroStep(step);
              if (afterClick.status === 'HUMAN_ACTION_REQUIRED' || afterClick.status === 'OAUTH_CONSENT') {
                return finish(true, afterClick.status);
              }
              break;
            }

            case 'type': {
              const entry = this.resolveLeaseRefEntry(tabLease, step.ref, {
                snapId: expectedSnapId,
                expect: step.expect,
              });
              await this.setElementValueLocked(session, entry, step.text, step.clear ?? true);
              stepResults.push({
                index: i,
                op: 'type',
                ok: true,
                summary: `typed ${step.text.length} chars into ${entry.ref}`,
              });
              recordMacroStep(step);
              break;
            }

            case 'select': {
              const entry = this.resolveLeaseRefEntry(tabLease, step.ref, { snapId: expectedSnapId });
              const sid = entry.sessionId || tabLease.cdpSessionId;
              const resolved = await session.cdp.send<{ object?: { objectId?: string } }>(
                'DOM.resolveNode',
                { backendNodeId: entry.backendDOMNodeId },
                sid,
              );
              const objectId = resolved.object?.objectId;
              if (!objectId) throw new Error(`Could not resolve <select> element ${entry.ref}`);
              await session.cdp.send(
                'Runtime.callFunctionOn',
                {
                  objectId,
                  arguments: [{ value: step.value }],
                  functionDeclaration: `function(target) {
                    const opts = Array.from(this.options || []);
                    const hit = opts.find((o) => o.value === target || o.text.trim() === target);
                    if (!hit) throw new Error('Option not found: ' + target);
                    this.value = hit.value;
                    this.dispatchEvent(new Event('change', { bubbles: true }));
                  }`,
                },
                sid,
              );
              stepResults.push({
                index: i,
                op: 'select',
                ok: true,
                summary: `selected "${step.value}" on ${entry.ref}`,
              });
              recordMacroStep(step);
              break;
            }

            case 'press': {
              await session.cdp.send(
                'Input.dispatchKeyEvent',
                { type: 'keyDown', key: step.key },
                tabLease.cdpSessionId,
              );
              await session.cdp.send(
                'Input.dispatchKeyEvent',
                { type: 'keyUp', key: step.key },
                tabLease.cdpSessionId,
              );
              stepResults.push({ index: i, op: 'press', ok: true, summary: `pressed ${step.key}` });
              recordMacroStep(step);
              break;
            }

            case 'scroll': {
              const dir = step.direction === 'up' ? 'up' : 'down';
              const deltaY = dir === 'up' ? -Math.abs(step.amount ?? 600) : Math.abs(step.amount ?? 600);
              await session.cdp.send(
                'Input.dispatchMouseEvent',
                { type: 'mouseWheel', x: 640, y: 450, deltaX: 0, deltaY },
                tabLease.cdpSessionId,
              );
              stepResults.push({ index: i, op: 'scroll', ok: true, summary: `scrolled ${dir} ${Math.abs(deltaY)}px` });
              recordMacroStep(step);
              break;
            }

            case 'wait': {
              if (!step.text) {
                const ms = Math.max(0, Math.min(30_000, step.ms ?? 500));
                await new Promise((r) => setTimeout(r, ms));
                stepResults.push({ index: i, op: 'wait', ok: true, summary: `waited ${ms}ms` });
              } else {
                const deadline = Date.now() + Math.max(500, Math.min(30_000, step.timeoutMs ?? 10_000));
                const needle = step.text.toLowerCase();
                let matched = false;
                while (Date.now() < deadline) {
                  const s = await this.takeLeaseSnapshotLocked(session, tabLease);
                  if (s.content.toLowerCase().includes(needle)) {
                    matched = true;
                    break;
                  }
                  await new Promise((r) => setTimeout(r, 250));
                }
                if (!matched) {
                  throw new Error(`Timed out waiting for text "${step.text}"`);
                }
                expectedSnapId = undefined;
                stepResults.push({ index: i, op: 'wait', ok: true, summary: `matched "${step.text}"` });
              }
              recordMacroStep(step);
              break;
            }

            case 'fill_secret': {
              const entry = this.resolveLeaseRefEntry(tabLease, step.ref, {
                snapId: expectedSnapId,
                expect: step.expect,
              });
              const liveUrl = await this.getLiveFrameUrlLocked(session, entry, tabLease.lastSnapshot!.rawUrl);
              const liveParsed = new URL(liveUrl);
              const defaultPageSite = liveParsed.port ? liveParsed.host : liveParsed.hostname;
              const vaultKey =
                step.key ?? siteCredentialKey(step.site || defaultPageSite, step.field || 'password');
              const metaList = await this.vault.listMeta();
              const existingMeta = metaList.find((m) => m.key === vaultKey);
              let secret = await this.vault.getSecretInternal(vaultKey);
              let created = false;
              if (!secret) {
                if (!step.createIfMissing) {
                  throw new Error(`Secret "${vaultKey}" not found in vault.`);
                }
                const bindSite = step.site || defaultPageSite;
                this.assertDomainBoundFillLocked(
                  liveUrl,
                  tabLease.lastSnapshot!.rawUrl,
                  bindSite,
                  step.site,
                  vaultKey,
                );
                await this.vault.generateAndStoreSecret(vaultKey, {
                  site: bindSite,
                  field: step.field ?? 'password',
                });
                secret = await this.vault.getSecretInternal(vaultKey);
                created = true;
              } else {
                this.assertDomainBoundFillLocked(
                  liveUrl,
                  tabLease.lastSnapshot!.rawUrl,
                  existingMeta?.site,
                  step.site,
                  vaultKey,
                );
              }
              if (!secret) throw new Error(`Failed to resolve secret "${vaultKey}" from vault.`);
              await this.setElementValueLocked(session, entry, secret, true);
              stepResults.push({
                index: i,
                op: 'fill_secret',
                ok: true,
                summary: `blind-filled vault://${vaultKey} (${summarizeSecretMask(secret)})${created ? ' [generated]' : ''}`,
                data: { vaultKey, created, mask: summarizeSecretMask(secret) },
              });
              recordMacroStep(step);
              break;
            }

            case 'fill_totp': {
              const entry = this.resolveLeaseRefEntry(tabLease, step.ref, {
                snapId: expectedSnapId,
                expect: step.expect,
              });
              const liveUrl = await this.getLiveFrameUrlLocked(session, entry, tabLease.lastSnapshot!.rawUrl);
              const liveParsed = new URL(liveUrl);
              const defaultPageSite = liveParsed.port ? liveParsed.host : liveParsed.hostname;
              const vaultKey = step.key ?? siteCredentialKey(step.site || defaultPageSite, 'totp');
              const metaList = await this.vault.listMeta();
              const existingMeta = metaList.find((m) => m.key === vaultKey);
              const rawSeed = await this.vault.getSecretInternal(vaultKey);
              if (!rawSeed) throw new Error(`TOTP seed "${vaultKey}" not found in vault.`);
              this.assertDomainBoundFillLocked(
                liveUrl,
                tabLease.lastSnapshot!.rawUrl,
                existingMeta?.site,
                step.site,
                vaultKey,
              );
              const { code, digits, remainingSeconds } = generateTotpCode(rawSeed);
              await this.setElementValueLocked(session, entry, code, true);
              stepResults.push({
                index: i,
                op: 'fill_totp',
                ok: true,
                summary: `blind-filled ${digits}-digit TOTP from vault://${vaultKey} (${remainingSeconds}s left)`,
                data: { vaultKey, digits, remainingSeconds },
              });
              recordMacroStep(step);
              break;
            }

            case 'fill_form': {
              if (!tabLease.lastSnapshot) {
                await this.takeLeaseSnapshotLocked(session, tabLease);
              }
              const refs = Array.from(tabLease.lastSnapshot!.refs.values());
              const filledLabels: string[] = [];
              for (const [labelOrRef, spec] of Object.entries(step.fields ?? {})) {
                const entry =
                  tabLease.lastSnapshot!.refs.get(labelOrRef.startsWith('@') ? labelOrRef : `@${labelOrRef}`) ??
                  refs.find(
                    (r) =>
                      (r.role === 'textbox' || r.role === 'searchbox' || r.role === 'combobox') &&
                      r.redactedName.toLowerCase().includes(labelOrRef.toLowerCase()),
                  );
                if (!entry) {
                  throw new Error(`fill_form could not locate field matching "${labelOrRef}".`);
                }
                if (typeof spec === 'string') {
                  await this.setElementValueLocked(session, entry, spec, true);
                  filledLabels.push(`${labelOrRef}->${entry.ref}`);
                } else if (spec.totp) {
                  const liveUrl = await this.getLiveFrameUrlLocked(session, entry, tabLease.lastSnapshot!.rawUrl);
                  const liveParsed = new URL(liveUrl);
                  const defaultSite = liveParsed.port ? liveParsed.host : liveParsed.hostname;
                  const vKey = spec.vaultKey ?? siteCredentialKey(spec.site || defaultSite, 'totp');
                  const meta = (await this.vault.listMeta()).find((m) => m.key === vKey);
                  const rawSeed = await this.vault.getSecretInternal(vKey);
                  if (!rawSeed) throw new Error(`TOTP seed "${vKey}" not found in vault.`);
                  this.assertDomainBoundFillLocked(liveUrl, tabLease.lastSnapshot!.rawUrl, meta?.site, spec.site, vKey);
                  await this.setElementValueLocked(session, entry, generateTotpCode(rawSeed).code, true);
                  filledLabels.push(`${labelOrRef}->totp(${entry.ref})`);
                } else {
                  const liveUrl = await this.getLiveFrameUrlLocked(session, entry, tabLease.lastSnapshot!.rawUrl);
                  const liveParsed = new URL(liveUrl);
                  const defaultSite = liveParsed.port ? liveParsed.host : liveParsed.hostname;
                  const vKey = spec.vaultKey ?? siteCredentialKey(spec.site || defaultSite, spec.field || 'password');
                  const meta = (await this.vault.listMeta()).find((m) => m.key === vKey);
                  let secret = await this.vault.getSecretInternal(vKey);
                  if (!secret && spec.createIfMissing) {
                    const bindSite = spec.site || defaultSite;
                    this.assertDomainBoundFillLocked(liveUrl, tabLease.lastSnapshot!.rawUrl, bindSite, spec.site, vKey);
                    await this.vault.generateAndStoreSecret(vKey, { site: bindSite, field: spec.field ?? 'password' });
                    secret = await this.vault.getSecretInternal(vKey);
                  } else {
                    if (!secret) throw new Error(`Secret "${vKey}" not found in vault.`);
                    this.assertDomainBoundFillLocked(liveUrl, tabLease.lastSnapshot!.rawUrl, meta?.site, spec.site, vKey);
                  }
                  if (!secret) throw new Error(`Secret "${vKey}" unavailable.`);
                  await this.setElementValueLocked(session, entry, secret, true);
                  filledLabels.push(`${labelOrRef}->vault(${entry.ref})`);
                }
              }
              if (step.submitRef) {
                const btn = this.resolveLeaseRefEntry(tabLease, step.submitRef, { expect: step.submitExpect });
                await this.virtualClickLocked(session, btn);
                await new Promise((r) => setTimeout(r, 250));
                await this.takeLeaseSnapshotLocked(session, tabLease);
                expectedSnapId = undefined;
              }
              stepResults.push({
                index: i,
                op: 'fill_form',
                ok: true,
                summary: `filled [${filledLabels.join(', ')}]${step.submitRef ? ` + clicked ${step.submitRef}` : ''}`,
              });
              recordMacroStep(step);
              break;
            }

            case 'upload': {
              const resolvedPath = path.resolve(opts.cwd || process.cwd(), step.filePath);
              const baseName = path.basename(resolvedPath).toLowerCase();
              if (
                BLOCKED_UPLOAD_FILENAMES.has(baseName) ||
                baseName.startsWith('.env.') ||
                resolvedPath.toLowerCase().includes(`${path.sep}.ssh${path.sep}`)
              ) {
                throw new PolicyBlockedError(
                  `Refusing to upload sensitive file "${baseName}" via plan upload.`,
                );
              }
              if (!fs.existsSync(resolvedPath) || !fs.statSync(resolvedPath).isFile()) {
                throw new Error(`Upload file not found: ${resolvedPath}`);
              }
              const entry = this.resolveLeaseRefEntry(tabLease, step.ref, {
                snapId: expectedSnapId,
                expect: step.expect,
              });
              await session.cdp.send(
                'DOM.setFileInputFiles',
                { backendNodeId: entry.backendDOMNodeId, files: [resolvedPath] },
                entry.sessionId || tabLease.cdpSessionId,
              );
              stepResults.push({
                index: i,
                op: 'upload',
                ok: true,
                summary: `uploaded ${path.basename(resolvedPath)} to ${entry.ref}`,
              });
              recordMacroStep(step);
              break;
            }

            case 'webmcp': {
              const res = await invokeWebMcpTool({
                cdp: session.cdp,
                sessionId: tabLease.cdpSessionId,
                channelKey: session.webmcpBridge.channelKey,
                toolName: step.tool,
                args: step.args ?? {},
                policy: this.policy,
              });
              if (!res.ok) {
                throw new Error(res.error ?? `WebMCP tool "${step.tool}" failed`);
              }
              totalRedacted += res.redactedCount;
              await new Promise((r) => setTimeout(r, 180));
              await this.takeLeaseSnapshotLocked(session, tabLease);
              expectedSnapId = undefined;
              stepResults.push({
                index: i,
                op: 'webmcp',
                ok: true,
                summary: `webmcp ${step.tool} (${res.source}): ${res.text.slice(0, 180)}`,
                data: { result: res.text, source: res.source },
              });
              recordMacroStep(step);
              break;
            }

            case 'capture': {
              if (step.fromRef) {
                const entry = this.resolveLeaseRefEntry(tabLease, step.fromRef, {
                  snapId: expectedSnapId,
                  expect: step.expect,
                });
                const sid = entry.sessionId || tabLease.cdpSessionId;
                const resolved = await session.cdp.send<{ object?: { objectId?: string } }>(
                  'DOM.resolveNode',
                  { backendNodeId: entry.backendDOMNodeId },
                  sid,
                );
                const objectId = resolved.object?.objectId;
                if (!objectId) throw new Error(`Could not resolve DOM node for ${entry.ref}`);
                const valRes = await session.cdp.send<{ result?: { value?: string } }>(
                  'Runtime.callFunctionOn',
                  {
                    objectId,
                    returnByValue: true,
                    functionDeclaration: `function() {
                      if (typeof this.value === 'string' && this.value.trim().length > 0) return this.value.trim();
                      return (this.textContent || '').trim();
                    }`,
                  },
                  sid,
                );
                const secret = String(valRes.result?.value ?? '').trim();
                if (!secret) throw new Error(`No non-empty secret found at ${entry.ref}`);
                const meta = await this.vault.setSecret(step.as, secret, {
                  site: safeHost(tabLease.lastSnapshot?.rawUrl),
                  field: 'api_key',
                });
                stepResults.push({
                  index: i,
                  op: 'capture',
                  ok: true,
                  summary: `captured vault://${meta.key} (${meta.mask}) via dom`,
                  data: { vaultKey: meta.key, mask: meta.mask, length: meta.length },
                });
              } else if (step.clickCopyRef) {
                const entry = this.resolveLeaseRefEntry(tabLease, step.clickCopyRef, {
                  snapId: expectedSnapId,
                  expect: step.expect,
                });
                const chKey = JSON.stringify(session.clipboardHook.channelKey);
                const seqBeforeRes = await session.cdp.send<{ result?: { value?: number } }>(
                  'Runtime.evaluate',
                  { expression: `window[${chKey}] ? window[${chKey}].seq() : -1`, returnByValue: true },
                  tabLease.cdpSessionId,
                );
                const seqBefore = Number(seqBeforeRes.result?.value ?? -1);
                if (seqBefore < 0) throw new Error('Clipboard hook inactive on page.');
                await this.virtualClickLocked(session, entry);
                const deadline = Date.now() + 4_000;
                let capturedText = '';
                while (Date.now() < deadline) {
                  const pollRes = await session.cdp.send<{ result?: { value?: { text: string } | null } }>(
                    'Runtime.evaluate',
                    { expression: `window[${chKey}].consume(${seqBefore})`, returnByValue: true },
                    tabLease.cdpSessionId,
                  );
                  if (pollRes.result?.value?.text) {
                    capturedText = pollRes.result.value.text.trim();
                    break;
                  }
                  await new Promise((r) => setTimeout(r, 100));
                }
                if (!capturedText) throw new Error('No clipboard write intercepted.');
                const meta = await this.vault.setSecret(step.as, capturedText, {
                  site: safeHost(tabLease.lastSnapshot?.rawUrl),
                  field: 'api_key',
                });
                stepResults.push({
                  index: i,
                  op: 'capture',
                  ok: true,
                  summary: `captured vault://${meta.key} (${meta.mask}) via clipboard_hook`,
                  data: { vaultKey: meta.key, mask: meta.mask, length: meta.length },
                });
              } else {
                throw new Error('capture step requires fromRef or clickCopyRef.');
              }
              recordMacroStep(step);
              break;
            }

            case 'read': {
              const md = await extractReadableMarkdown({
                cdp: session.cdp,
                sessionId: tabLease.cdpSessionId,
                policy: this.policy,
                stripQueryParams: this.config.host_bridge.strip_query_params,
              });
              latestMarkdown = md.markdown;
              totalRedacted += md.redactedCount;
              stepResults.push({
                index: i,
                op: 'read',
                ok: true,
                summary: `extracted ${md.markdown.length} chars markdown`,
              });
              recordMacroStep(step);
              break;
            }
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errStatus: IpcStatus = err instanceof PolicyBlockedError ? 'BLOCKED_BY_POLICY' : 'ERROR';
          stepResults.push({ index: i, op: step.op, ok: false, summary: 'failed', error: msg });
          return finish(false, errStatus, i, msg);
        }
      }

      return finish(true, 'READY');
    });
  }

  async startWatchOnLease(
    leaseId: string,
    callerAgentId: string,
    ttlMs?: number,
    accountHooks?: { accountLabel?: string; onDone?: () => void | Promise<void> },
    allowAdmin = false,
  ): Promise<WatchSessionInfo> {
    const lease = this.requireOwnedLease(leaseId, callerAgentId, allowAdmin);
    return this.enqueueLease(lease, async (session, tabLease) => {
      if (!session.launched.supportsWatch) {
        throw new Error(`Engine "${session.launched.engine}" does not support visual Live Watch.`);
      }
      if (tabLease.watchServer) {
        tabLease.watchServer.updateHooks(accountHooks);
        return tabLease.watchServer.getInfo();
      }
      // Suspend AI Lite resource blocking so images/fonts look crisp during human Watch
      if (session.liteMode && session.launched.supportsResourceBlocking) {
        await this.setLiteBlockingForSession(session.cdp, tabLease.cdpSessionId, false);
      }
      const watchTtl = ttlMs ?? parseDurationMs(this.config.browser.watch_ttl || '10m');
      const watchServer = new ScreencastWatchServer({
        profile: `${tabLease.profileName}:${tabLease.leaseId}`,
        cdp: session.cdp,
        getSessionId: () => tabLease.cdpSessionId,
        stripQueryParams: this.config.host_bridge.strip_query_params,
        ttlMs: watchTtl,
        accountLabel: accountHooks?.accountLabel,
        onDone: accountHooks?.onDone,
        onStopped: () => {
          if (tabLease.watchServer === watchServer) {
            tabLease.watchServer = undefined;
          }
          if (session.liteMode && session.launched.supportsResourceBlocking && session.cdp.isOpen()) {
            void this.setLiteBlockingForSession(session.cdp, tabLease.cdpSessionId, true);
          }
        },
      });
      tabLease.watchServer = watchServer;
      return watchServer.start();
    });
  }

  async waitHumanOnLease(
    leaseId: string,
    callerAgentId: string,
    opts?: { timeoutMs?: number; pollMs?: number },
  ): Promise<{ cleared: boolean; status: IpcStatus; url: string; title: string; waitedMs: number }> {
    this.requireOwnedLease(leaseId, callerAgentId);
    const start = Date.now();
    const timeoutMs = Math.max(2_000, Math.min(300_000, opts?.timeoutMs ?? 120_000));
    const pollMs = Math.max(250, Math.min(5_000, opts?.pollMs ?? 1_000));
    const deadline = start + timeoutMs;

    let res = await this.snapshotLease(leaseId, callerAgentId, { mode: 'full' });
    while (res.snap.status === 'HUMAN_ACTION_REQUIRED' && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, pollMs));
      res = await this.snapshotLease(leaseId, callerAgentId, { mode: 'full' });
    }
    return {
      cleared: res.snap.status !== 'HUMAN_ACTION_REQUIRED',
      status: res.snap.status,
      url: res.snap.url,
      title: res.snap.title,
      waitedMs: Date.now() - start,
    };
  }

  async closeProfile(profileName: string): Promise<boolean> {
    const session = this.sessions.get(profileName);
    if (!session) return false;
    for (const [lid, lease] of this.leases.entries()) {
      if (lease.profileName === profileName) {
        if (lease.ttlTimer) clearTimeout(lease.ttlTimer);
        if (lease.watchServer) await lease.watchServer.stop().catch(() => {});
        this.leases.delete(lid);
      }
    }
    if (session.idleTimer) clearTimeout(session.idleTimer);
    if (session.watchServer) {
      await session.watchServer.stop().catch(() => {});
      session.watchServer = undefined;
    }
    if (session.handoffServer) {
      await session.handoffServer.stop().catch(() => {});
      session.handoffServer = undefined;
    }
    this.sessions.delete(profileName);
    const closedWait = new Promise<void>((resolve) => {
      const t = setTimeout(resolve, 1500);
      t.unref();
      session.cdp.on('__close__', () => {
        clearTimeout(t);
        resolve();
      });
    });
    try {
      await session.cdp.send('Browser.close', {}, undefined, 3_000);
    } catch {
      // ignore if already closing
    }
    await closedWait;
    session.cdp.close();
    if (session.launched.child && session.launched.child.exitCode === null) {
      try {
        session.launched.child.kill();
      } catch {
        // ignore
      }
    }
    return true;
  }

  async closeAll(): Promise<void> {
    const profiles = Array.from(this.sessions.keys());
    await Promise.all(profiles.map((p) => this.closeProfile(p)));
  }
}

function safeHost(rawUrl?: string): string | undefined {
  if (!rawUrl) return undefined;
  try {
    const u = new URL(rawUrl);
    return u.port ? u.host : u.hostname;
  } catch {
    return undefined;
  }
}
