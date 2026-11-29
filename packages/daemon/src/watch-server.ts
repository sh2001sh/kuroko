import { randomBytes, timingSafeEqual } from 'node:crypto';
import http from 'node:http';
import { redactUrl } from '@kuroko/core';
import type { CdpClient } from './cdp-client.js';

export interface WatchSessionInfo {
  profile: string;
  url: string;
  port: number;
  expiresAt: string;
  activeClients: number;
}

interface FramePayload {
  data: string; // base64 JPEG
  width: number;
  height: number;
  ts: number;
}

interface WatchInputEvent {
  type:
    | 'mouseMoved'
    | 'mousePressed'
    | 'mouseReleased'
    | 'mouseWheel'
    | 'keyDown'
    | 'keyUp'
    | 'insertText'
    | 'back'
    | 'reload'
    | 'refresh';
  x?: number;
  y?: number;
  button?: 'left' | 'right' | 'middle' | 'none';
  clickCount?: number;
  deltaX?: number;
  deltaY?: number;
  key?: string;
  code?: string;
  text?: string;
  modifiers?: number;
  windowsVirtualKeyCode?: number;
}

function constantTimeTokenMatch(expected: string, provided: string | null | undefined): boolean {
  if (!provided) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function buildWatchHtml(token: string, profile: string, initialUrl: string, accountLabel?: string): string {
  const escProfile = profile.replace(/[<>&"']/g, '');
  const escUrl = initialUrl.replace(/[<>&"']/g, '');
  const escAccount = accountLabel ? accountLabel.replace(/[<>&"']/g, '') : '';
  const badgeTitle = escAccount ? `${escAccount} · ${escProfile}` : escProfile;
  const doneBtnText = escAccount ? '完成登录并交回 Agent · Done &amp; Save Session' : 'Done &amp; Return to Agent';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>kuroko watch · ${escProfile}</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, "PingFang SC", Segoe UI, sans-serif;
    background: #0a0a0b; color: #fafafa; display: flex; flex-direction: column; height: 100vh; overflow: hidden;
  }
  header {
    display: flex; align-items: center; gap: 10px; padding: 10px 16px;
    background: #111113; border-bottom: 1px solid #242429; flex-shrink: 0;
  }
  .badge {
    display: inline-flex; align-items: center; gap: 7px;
    background: #1a1a1f; color: #fafafa; border: 1px solid #2e2e36; font-weight: 700; font-size: 12px;
    padding: 4px 10px; border-radius: 7px; letter-spacing: 0.01em;
  }
  .url {
    flex: 1; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
    color: #a1a1aa; background: #0a0a0b; border: 1px solid #242429; padding: 6px 10px; border-radius: 6px;
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .status { font-size: 12px; color: #34d399; min-width: 72px; text-align: right; font-family: ui-monospace, monospace; }
  button {
    background: #18181c; color: #fafafa; border: 1px solid #32323a; border-radius: 6px;
    padding: 6px 11px; font-size: 12px; cursor: pointer; font-weight: 600;
  }
  button:hover { background: #24242a; }
  button.done { background: #fafafa; border-color: #fafafa; color: #09090b; }
  button.done:hover { background: #e4e4e7; }
  main {
    flex: 1; display: flex; align-items: center; justify-content: center;
    padding: 14px; overflow: hidden; outline: none;
  }
  #stage {
    position: relative; max-width: 100%; max-height: 100%;
    box-shadow: 0 12px 40px rgba(0,0,0,0.55); border: 1px solid #27272e; border-radius: 8px;
    overflow: hidden; background: #141417; user-select: none;
  }
  #screen {
    display: block; max-width: 100%; max-height: calc(100vh - 82px);
    width: auto; height: auto; cursor: default;
  }
  #banner {
    display: none; position: fixed; inset: 0; background: rgba(10,10,11,0.9);
    align-items: center; justify-content: center; flex-direction: column; gap: 12px; z-index: 20;
  }
</style>
</head>
<body>
  <header>
    <span class="badge">
      <svg width="18" height="18" viewBox="0 0 256 256" fill="none">
        <rect x="8" y="8" width="240" height="240" rx="58" fill="#0B0B0D" stroke="#3F3F46" stroke-width="8" />
        <path d="M58 70 C58 60.06 66.06 52 76 52 H122 C122 114 98 164 58 202 V70 Z" fill="#FFFFFF" />
        <path d="M198 186 C198 195.94 189.94 204 180 204 H134 C134 142 158 92 198 54 V186 Z" fill="#8A8A94" />
      </svg>
      kuroko · ${badgeTitle}
    </span>
    <div id="url" class="url">${escUrl}</div>
    <span id="status" class="status">connecting</span>
    <button id="btn-back" type="button">Back</button>
    <button id="btn-reload" type="button">Reload</button>
    <button id="btn-done" class="done" type="button">${doneBtnText}</button>
  </header>
  <main id="viewport" tabindex="0">
    <div id="stage">
      <img id="screen" alt="kuroko live browser stream" draggable="false" />
    </div>
  </main>
  <div id="banner">
    <h2 id="banner-title">Watch session ended</h2>
    <p id="banner-desc">Control has been returned to kuroko. You may close this browser tab.</p>
  </div>
<script>
(() => {
  const TOKEN = ${JSON.stringify(token)};
  const img = document.getElementById('screen');
  const urlEl = document.getElementById('url');
  const statusEl = document.getElementById('status');
  const viewport = document.getElementById('viewport');
  const banner = document.getElementById('banner');

  let deviceW = 1280;
  let deviceH = 900;
  let lastMoveTs = 0;

  async function sendInput(payload) {
    try {
      await fetch('/input?token=' + encodeURIComponent(TOKEN), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Kuroko-Token': TOKEN },
        body: JSON.stringify(payload),
      });
    } catch {}
  }

  function mapCoords(e) {
    const rect = img.getBoundingClientRect();
    if (!rect.width || !rect.height) return { x: 0, y: 0 };
    const x = Math.round(((e.clientX - rect.left) / rect.width) * deviceW);
    const y = Math.round(((e.clientY - rect.top) / rect.height) * deviceH);
    return { x: Math.max(0, Math.min(deviceW, x)), y: Math.max(0, Math.min(deviceH, y)) };
  }

  function mapButton(b) {
    if (b === 2) return 'right';
    if (b === 1) return 'middle';
    return 'left';
  }

  function modMask(e) {
    return (e.altKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.metaKey ? 4 : 0) | (e.shiftKey ? 8 : 0);
  }

  img.addEventListener('mousedown', (e) => {
    e.preventDefault();
    viewport.focus();
    const { x, y } = mapCoords(e);
    sendInput({ type: 'mousePressed', x, y, button: mapButton(e.button), clickCount: e.detail || 1, modifiers: modMask(e) });
  });

  img.addEventListener('mouseup', (e) => {
    e.preventDefault();
    const { x, y } = mapCoords(e);
    sendInput({ type: 'mouseReleased', x, y, button: mapButton(e.button), clickCount: 1, modifiers: modMask(e) });
  });

  img.addEventListener('mousemove', (e) => {
    const now = Date.now();
    if (now - lastMoveTs < 45) return;
    lastMoveTs = now;
    const { x, y } = mapCoords(e);
    sendInput({ type: 'mouseMoved', x, y, button: 'none', modifiers: modMask(e) });
  });

  img.addEventListener('wheel', (e) => {
    e.preventDefault();
    const { x, y } = mapCoords(e);
    sendInput({ type: 'mouseWheel', x, y, deltaX: Math.round(e.deltaX), deltaY: Math.round(e.deltaY) });
  }, { passive: false });

  img.addEventListener('contextmenu', (e) => e.preventDefault());

  window.addEventListener('keydown', (e) => {
    if (e.target && e.target.tagName === 'BUTTON') return;
    e.preventDefault();
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      sendInput({ type: 'insertText', text: e.key });
    } else {
      sendInput({
        type: 'keyDown',
        key: e.key,
        code: e.code,
        windowsVirtualKeyCode: e.keyCode,
        modifiers: modMask(e),
      });
    }
  });

  window.addEventListener('keyup', (e) => {
    if (e.target && e.target.tagName === 'BUTTON') return;
    e.preventDefault();
    if (e.key.length !== 1 || e.ctrlKey || e.metaKey || e.altKey) {
      sendInput({
        type: 'keyUp',
        key: e.key,
        code: e.code,
        windowsVirtualKeyCode: e.keyCode,
        modifiers: modMask(e),
      });
    }
  });

  document.getElementById('btn-back').addEventListener('click', () => sendInput({ type: 'back' }));
  document.getElementById('btn-reload').addEventListener('click', () => sendInput({ type: 'reload' }));
  document.getElementById('btn-done').addEventListener('click', async () => {
    const res = await fetch('/done?token=' + encodeURIComponent(TOKEN), {
      method: 'POST',
      headers: { 'X-Kuroko-Token': TOKEN },
    }).then((r) => r.json()).catch(() => ({}));
    if (res && res.sessionVerified) {
      const bt = document.getElementById('banner-title');
      const bd = document.getElementById('banner-desc');
      if (bt) bt.textContent = '登录态已保存 · 会话已标记有效';
      if (bd) bd.textContent = 'Session verified & saved to kuroko. Control returned to Agent — you may close this tab.';
    }
    banner.style.display = 'flex';
  });

  const es = new EventSource('/stream?token=' + encodeURIComponent(TOKEN));
  es.addEventListener('open', () => { statusEl.textContent = 'live'; });
  es.addEventListener('frame', (ev) => {
    const f = JSON.parse(ev.data);
    if (f.width) deviceW = f.width;
    if (f.height) deviceH = f.height;
    img.src = 'data:image/jpeg;base64,' + f.data;
    statusEl.textContent = 'live';
  });
  es.addEventListener('meta', (ev) => {
    const m = JSON.parse(ev.data);
    if (m.url) urlEl.textContent = m.url;
  });
  es.addEventListener('closed', () => {
    statusEl.textContent = 'stopped';
    banner.style.display = 'flex';
    es.close();
  });
  es.addEventListener('error', () => {
    statusEl.textContent = 'reconnecting';
  });

  viewport.focus();
})();
</script>
</body>
</html>`;
}

export class ScreencastWatchServer {
  private readonly token = randomBytes(32).toString('hex');
  private server: http.Server | null = null;
  private port = 0;
  private expiresAtMs = 0;
  private ttlTimer: NodeJS.Timeout | null = null;
  private latestFrame: FramePayload | null = null;
  private currentSafeUrl = 'about:blank';
  private readonly clients = new Set<http.ServerResponse>();
  private unsubFrame: (() => void) | null = null;
  private unsubNav: (() => void) | null = null;
  private stopped = false;

  private onDoneCallback?: () => void | Promise<void>;
  private accountLabel?: string;
  private doneTriggered = false;

  constructor(
    private readonly options: {
      profile: string;
      cdp: CdpClient;
      getSessionId: () => string;
      stripQueryParams: string[];
      ttlMs: number;
      accountLabel?: string;
      onDone?: () => void | Promise<void>;
      onStopped?: () => void;
    },
  ) {
    this.onDoneCallback = options.onDone;
    this.accountLabel = options.accountLabel;
  }

  updateHooks(hooks?: { onDone?: () => void | Promise<void>; accountLabel?: string }): void {
    if (!hooks) return;
    if (hooks.onDone) this.onDoneCallback = hooks.onDone;
    if (hooks.accountLabel) this.accountLabel = hooks.accountLabel;
  }

  async start(): Promise<WatchSessionInfo> {
    if (this.server) return this.getInfo();

    const { cdp, getSessionId, stripQueryParams } = this.options;
    const sid = getSessionId();

    // Seed initial safe URL
    try {
      const ft = await cdp.send<{ frameTree?: { frame?: { url?: string } } }>(
        'Page.getFrameTree',
        {},
        sid,
      );
      if (ft.frameTree?.frame?.url) {
        this.currentSafeUrl = redactUrl(ft.frameTree.frame.url, stripQueryParams);
      }
    } catch {
      // ignore
    }

    // Seed an initial screenshot frame so static pages render immediately on watch connect
    await this.captureSeedFrame();

    this.unsubFrame = cdp.on('Page.screencastFrame', (params, eventSid) => {
      if (eventSid !== getSessionId()) return;
      const frameSessionId = Number(params.sessionId ?? 0);
      const data = String(params.data ?? '');
      const meta = (params.metadata ?? {}) as { deviceWidth?: number; deviceHeight?: number };

      if (frameSessionId > 0) {
        void cdp
          .send('Page.screencastFrameAck', { sessionId: frameSessionId }, eventSid)
          .catch(() => {});
      }

      if (data) {
        this.latestFrame = {
          data,
          width: Number(meta.deviceWidth ?? 1280),
          height: Number(meta.deviceHeight ?? 900),
          ts: Date.now(),
        };
        this.broadcast('frame', this.latestFrame);
      }
    });

    this.unsubNav = cdp.on('Page.frameNavigated', (params, eventSid) => {
      if (eventSid !== getSessionId()) return;
      const frame = params.frame as { url?: string; parentId?: string } | undefined;
      if (frame && !frame.parentId && frame.url) {
        this.currentSafeUrl = redactUrl(frame.url, stripQueryParams);
        this.broadcast('meta', { url: this.currentSafeUrl });
      }
    });

    await cdp.send(
      'Page.startScreencast',
      {
        format: 'jpeg',
        quality: 80,
        maxWidth: 1280,
        maxHeight: 900,
        everyNthFrame: 1,
      },
      sid,
    );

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

    this.ttlTimer = setTimeout(() => {
      void this.stop();
    }, this.options.ttlMs);
    this.ttlTimer.unref();

    return this.getInfo();
  }

  getInfo(): WatchSessionInfo {
    return {
      profile: this.options.profile,
      url: `http://127.0.0.1:${this.port}/?token=${this.token}`,
      port: this.port,
      expiresAt: new Date(this.expiresAtMs).toISOString(),
      activeClients: this.clients.size,
    };
  }

  private async captureSeedFrame(): Promise<void> {
    try {
      const sid = this.options.getSessionId();
      const shot = await this.options.cdp.send<{ data?: string }>(
        'Page.captureScreenshot',
        { format: 'jpeg', quality: 80 },
        sid,
        5_000,
      );
      if (shot.data) {
        this.latestFrame = {
          data: shot.data,
          width: 1280,
          height: 900,
          ts: Date.now(),
        };
        this.broadcast('frame', this.latestFrame);
      }
    } catch {
      // screencast frames will still arrive on repaint
    }
  }

  private broadcast(event: string, data: unknown): void {
    const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of Array.from(this.clients)) {
      if (res.writableEnded || res.destroyed) {
        this.clients.delete(res);
        continue;
      }
      try {
        res.write(payload);
      } catch {
        this.clients.delete(res);
      }
    }
  }

  private setSecurityHeaders(res: http.ServerResponse): void {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
    );
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    this.setSecurityHeaders(res);

    // DNS Rebinding guard: strictly require Host to be 127.0.0.1:<port>
    const expectedHost = `127.0.0.1:${this.port}`;
    if (req.headers.host !== expectedHost) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('Forbidden host');
      return;
    }

    const parsed = new URL(req.url ?? '/', `http://${expectedHost}`);
    const headerToken =
      typeof req.headers['x-kuroko-token'] === 'string' ? req.headers['x-kuroko-token'] : null;
    const queryToken = parsed.searchParams.get('token');
    if (!constantTimeTokenMatch(this.token, headerToken ?? queryToken)) {
      res.writeHead(401, { 'Content-Type': 'text/plain' });
      res.end('Unauthorized');
      return;
    }

    if (req.method === 'GET' && parsed.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(buildWatchHtml(this.token, this.options.profile, this.currentSafeUrl, this.accountLabel));
      return;
    }

    if (req.method === 'GET' && parsed.pathname === '/stream') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        Connection: 'keep-alive',
        'Cache-Control': 'no-cache, no-store',
      });
      res.flushHeaders?.();
      this.clients.add(res);
      req.on('close', () => {
        this.clients.delete(res);
      });

      res.write(`event: meta\ndata: ${JSON.stringify({ url: this.currentSafeUrl })}\n\n`);
      if (this.latestFrame) {
        res.write(`event: frame\ndata: ${JSON.stringify(this.latestFrame)}\n\n`);
      } else {
        void this.captureSeedFrame();
      }
      return;
    }

    if (req.method === 'POST' && parsed.pathname === '/input') {
      const bodyStr = await readBodyLimited(req, 16_384);
      let input: WatchInputEvent;
      try {
        input = JSON.parse(bodyStr) as WatchInputEvent;
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Invalid JSON' }));
        return;
      }

      try {
        await this.forwardInput(input);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
      }
      return;
    }

    if (req.method === 'POST' && parsed.pathname === '/done') {
      let sessionVerified = false;
      if (!this.doneTriggered && this.onDoneCallback) {
        this.doneTriggered = true;
        try {
          await this.onDoneCallback();
          sessionVerified = true;
        } catch {
          // Do not block watch shutdown if hook fails
        }
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, sessionVerified }));
      setTimeout(() => {
        void this.stop();
      }, 30);
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
  }

  private async forwardInput(ev: WatchInputEvent): Promise<void> {
    const sid = this.options.getSessionId();
    const cdp = this.options.cdp;

    switch (ev.type) {
      case 'mouseMoved':
      case 'mousePressed':
      case 'mouseReleased':
        await cdp.send(
          'Input.dispatchMouseEvent',
          {
            type: ev.type,
            x: Number(ev.x ?? 0),
            y: Number(ev.y ?? 0),
            button: ev.button ?? 'left',
            clickCount: ev.clickCount ?? 1,
            modifiers: ev.modifiers ?? 0,
          },
          sid,
        );
        break;

      case 'mouseWheel':
        await cdp.send(
          'Input.dispatchMouseEvent',
          {
            type: 'mouseWheel',
            x: Number(ev.x ?? 0),
            y: Number(ev.y ?? 0),
            deltaX: Number(ev.deltaX ?? 0),
            deltaY: Number(ev.deltaY ?? 0),
          },
          sid,
        );
        break;

      case 'insertText':
        if (ev.text) {
          await cdp.send('Input.insertText', { text: ev.text }, sid);
        }
        break;

      case 'keyDown':
      case 'keyUp':
        await cdp.send(
          'Input.dispatchKeyEvent',
          {
            type: ev.type,
            key: ev.key ?? '',
            code: ev.code ?? '',
            windowsVirtualKeyCode: ev.windowsVirtualKeyCode ?? 0,
            modifiers: ev.modifiers ?? 0,
            text: ev.type === 'keyDown' && ev.key === 'Enter' ? '\r' : undefined,
          },
          sid,
        );
        break;

      case 'back': {
        const hist = await cdp.send<{ currentIndex: number; entries: Array<{ id: number }> }>(
          'Page.getNavigationHistory',
          {},
          sid,
        );
        const prev = hist.entries[hist.currentIndex - 1];
        if (prev) {
          await cdp.send('Page.navigateToHistoryEntry', { entryId: prev.id }, sid);
        }
        break;
      }

      case 'reload':
        await cdp.send('Page.reload', {}, sid);
        break;

      case 'refresh':
        await this.captureSeedFrame();
        break;
    }
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;

    if (this.ttlTimer) {
      clearTimeout(this.ttlTimer);
      this.ttlTimer = null;
    }
    this.unsubFrame?.();
    this.unsubFrame = null;
    this.unsubNav?.();
    this.unsubNav = null;

    this.broadcast('closed', { reason: 'stopped' });
    for (const res of Array.from(this.clients)) {
      try {
        res.end();
      } catch {
        // ignore
      }
    }
    this.clients.clear();

    if (this.options.cdp.isOpen()) {
      await this.options.cdp
        .send('Page.stopScreencast', {}, this.options.getSessionId(), 2_000)
        .catch(() => {});
    }

    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }

    this.options.onStopped?.();
  }
}

function readBodyLimited(req: http.IncomingMessage, maxBytes: number): Promise<string> {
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
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
