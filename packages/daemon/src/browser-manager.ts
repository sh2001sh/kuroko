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
  type BrowserMode,
  type IpcStatus,
  type KurokoConfig,
  type KurokoPaths,
  type KurokoPolicy,
  type UrlPolicyOptions,
} from '@kuroko/core';
import { generateTotpCode, siteCredentialKey, type VaultProvider } from '@kuroko/vault';
import { launchIsolatedBrowser, type LaunchedBrowser } from './browser-launcher.js';
import { CdpClient } from './cdp-client.js';
import { createClipboardHook, type ClipboardHookConfig } from './clipboard-hook.js';
import {
  normalizeSameSite,
  SessionHandoffServer,
  type HandoffCookieInput,
  type HandoffResult,
  type HandoffSessionInfo,
} from './handoff-server.js';
import { captureProtectedSnapshot, type SnapshotData, type SnapshotRefEntry } from './snapshot-engine.js';
import { ScreencastWatchServer, type WatchSessionInfo } from './watch-server.js';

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

interface ProfileSession {
  launched: LaunchedBrowser;
  cdp: CdpClient;
  clipboardHook: ClipboardHookConfig;
  activeTargetId: string;
  activeSessionId: string;
  attachedTargets: Map<string, string>; // targetId -> sessionId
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
  private readonly allowStore: EphemeralAllowStore;

  constructor(
    private readonly paths: KurokoPaths,
    private config: KurokoConfig,
    private policy: KurokoPolicy,
    private readonly vault: VaultProvider,
    allowStore?: EphemeralAllowStore,
  ) {
    this.allowStore = allowStore ?? new EphemeralAllowStore();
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

  private async attachAndHardenTarget(
    cdp: CdpClient,
    targetId: string,
    clipboardHook: ClipboardHookConfig,
  ): Promise<string> {
    const { sessionId } = await cdp.send<{ sessionId: string }>('Target.attachToTarget', {
      targetId,
      flatten: true,
    });

    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('DOM.enable', {}, sessionId);
    await cdp.send('Accessibility.enable', {}, sessionId);
    await cdp.send('Network.enable', {}, sessionId).catch(() => {});
    await cdp
      .send(
        'Target.setAutoAttach',
        { autoAttach: true, waitForDebuggerOnStart: false, flatten: true },
        sessionId,
      )
      .catch(() => {});
    await cdp.send(
      'Page.addScriptToEvaluateOnNewDocument',
      { source: clipboardHook.scriptSource },
      sessionId,
    );

    // Intercept Document navigations & redirects to enforce policy.yaml even on 302/JS redirects
    await cdp.send(
      'Fetch.enable',
      {
        patterns: [{ resourceType: 'Document', requestStage: 'Request' }],
      },
      sessionId,
    );

    return sessionId;
  }

  private async ensureSession(profileName: string): Promise<ProfileSession> {
    const existing = this.sessions.get(profileName);
    if (existing && existing.cdp.isOpen()) {
      return existing;
    }
    if (existing) {
      this.sessions.delete(profileName);
    }

    const launched = await launchIsolatedBrowser({
      paths: this.paths,
      config: this.config,
      profileName,
    });

    const downloadsDir = path.join(this.paths.downloadsDir, profileName);
    fs.mkdirSync(downloadsDir, { recursive: true, mode: 0o700 });

    const cdp = new CdpClient();
    if (launched.transport === 'pipe' && launched.pipeWrite && launched.pipeRead) {
      await cdp.connectPipe(launched.pipeWrite, launched.pipeRead);
    } else {
      await cdp.connect(launched.wsUrl);
    }
    const clipboardHook = createClipboardHook();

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

    await cdp.send('Target.setDiscoverTargets', { discover: true });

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

    const activeSessionId = await this.attachAndHardenTarget(cdp, pageTarget.targetId, clipboardHook);
    const attachedTargets = new Map<string, string>([[pageTarget.targetId, activeSessionId]]);

    const session: ProfileSession = {
      launched,
      cdp,
      clipboardHook,
      activeTargetId: pageTarget.targetId,
      activeSessionId,
      attachedTargets,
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

    // Capture redacted network activity ring buffer
    cdp.on('Network.requestWillBeSent', (params) => {
      const requestId = String(params.requestId ?? '');
      const req = params.request as { url?: string; method?: string } | undefined;
      if (!requestId || !req?.url) return;
      if (req.url.startsWith('data:')) return;
      const safeUrl = redactUrl(req.url, this.config.host_bridge.strip_query_params);
      const entry: NetworkLogEntry = {
        requestId,
        method: req.method ?? 'GET',
        url: safeUrl,
        resourceType: String(params.type ?? 'Other'),
        startedAt: new Date().toISOString(),
        _startMs: Date.now(),
      };
      session.networkLog.push(entry);
      session.networkIndex.set(requestId, entry);
      if (session.networkLog.length > MAX_NETWORK_LOG_ENTRIES) {
        const dropped = session.networkLog.shift();
        if (dropped) session.networkIndex.delete(dropped.requestId);
      }
    });

    cdp.on('Network.responseReceived', (params) => {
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
      if (info?.type === 'page' && info.targetId && !session.attachedTargets.has(info.targetId)) {
        void this.attachAndHardenTarget(cdp, info.targetId, clipboardHook)
          .then((sid) => {
            session.attachedTargets.set(info.targetId!, sid);
          })
          .catch(() => {});
      }
    });

    cdp.on('Target.targetDestroyed', (params) => {
      const tid = String(params.targetId ?? '');
      session.attachedTargets.delete(tid);
      session.iframeSessions.delete(tid);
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
    const snap = await captureProtectedSnapshot({
      cdp: session.cdp,
      sessionId: session.activeSessionId,
      snapId,
      policy: this.policy,
      stripQueryParams: this.config.host_bridge.strip_query_params,
      extraFrameSessions: Array.from(session.iframeSessions.values()),
      urlPolicyOptions: this.getUrlPolicyOptions(),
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

  private async getLiveFrameUrlLocked(session: ProfileSession, entry: SnapshotRefEntry): Promise<string> {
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
      // fall through to lastSnapshot.rawUrl
    }
    return session.lastSnapshot!.rawUrl;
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
        sid = await this.attachAndHardenTarget(session.cdp, targetId, session.clipboardHook);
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

  async closeProfile(profileName: string): Promise<boolean> {
    const session = this.sessions.get(profileName);
    if (!session) return false;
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
