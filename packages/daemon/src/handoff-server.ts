import { randomBytes, timingSafeEqual } from 'node:crypto';
import http from 'node:http';
import { evaluateUrlPolicy, redactUrl, type KurokoPolicy } from '@kuroko/core';

export interface HandoffCookieInput {
  name: string;
  value: string;
  domain: string;
  path?: string;
  secure?: boolean;
  httpOnly?: boolean;
  sameSite?: 'Strict' | 'Lax' | 'None' | string;
  expirationDate?: number;
}

export interface HandoffPayload {
  url: string;
  cookies: HandoffCookieInput[];
  localStorage?: Record<string, string>;
}

export interface HandoffSessionInfo {
  profile: string;
  port: number;
  pairingCode: string;
  endpointUrl: string;
  expiresAt: string;
  consumed: boolean;
}

export interface HandoffResult {
  origin: string;
  host: string;
  safeUrl: string;
  cookiesImported: number;
  cookiesRejectedDomain: number;
  localStorageImported: number;
}

function constantTimeMatch(expected: string, provided: string | null | undefined): boolean {
  if (!provided) return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Ensures a cookie domain belongs strictly to the target tab's host (exact host or
 * valid parent domain of that host, rejecting broad TLD cookies and unrelated domains).
 */
export function isCookieDomainScopedToHost(cookieDomain: string, tabHost: string): boolean {
  const normCookie = cookieDomain.trim().toLowerCase().replace(/^\./, '');
  const normHost = tabHost.trim().toLowerCase();
  if (!normCookie || !normHost) return false;
  if (normCookie === normHost) return true;

  // Allow parent domain only if it has at least one dot (never bare TLD like ".com")
  if (!normCookie.includes('.')) return false;
  return normHost.endsWith(`.${normCookie}`);
}

export function normalizeSameSite(raw?: string): 'Strict' | 'Lax' | 'None' | undefined {
  if (!raw) return undefined;
  const lower = raw.toLowerCase();
  if (lower === 'strict') return 'Strict';
  if (lower === 'lax') return 'Lax';
  if (lower === 'none' || lower === 'no_restriction') return 'None';
  return undefined;
}

/**
 * Ephemeral single-use loopback HTTP receiver for the Chrome session-handoff companion extension.
 * Enforces:
 *  - Loopback-only 127.0.0.1:<random_port>
 *  - Strict Host header validation (anti-DNS-Rebinding)
 *  - 256-bit single-use token (timingSafeEqual)
 *  - Policy validation via policy.yaml (refuses blocked banking/vault/security domains)
 *  - Strict single-domain cookie scoping (rejects cookies from any unrelated domain)
 *  - Auto-closes immediately upon first successful handoff or TTL expiry
 */
export class SessionHandoffServer {
  private readonly token = randomBytes(32).toString('hex');
  private server: http.Server | null = null;
  private port = 0;
  private expiresAtMs = 0;
  private ttlTimer: NodeJS.Timeout | null = null;
  private consumed = false;
  private stopped = false;

  constructor(
    private readonly options: {
      profile: string;
      policy: KurokoPolicy;
      stripQueryParams: string[];
      ttlMs: number;
      onApply: (
        targetUrl: string,
        origin: string,
        cookies: HandoffCookieInput[],
        localStorage: Record<string, string>,
      ) => Promise<{ cookiesImported: number; localStorageImported: number }>;
      onCompleted?: (result: HandoffResult) => void;
      onStopped?: () => void;
    },
  ) {}

  async start(): Promise<HandoffSessionInfo> {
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

    this.ttlTimer = setTimeout(() => {
      void this.stop();
    }, this.options.ttlMs);
    this.ttlTimer.unref();

    return this.getInfo();
  }

  getInfo(): HandoffSessionInfo {
    return {
      profile: this.options.profile,
      port: this.port,
      pairingCode: `kuroko-handoff:127.0.0.1:${this.port}:${this.token}`,
      endpointUrl: `http://127.0.0.1:${this.port}/handoff`,
      expiresAt: new Date(this.expiresAtMs).toISOString(),
      consumed: this.consumed,
    };
  }

  private setCorsHeaders(req: http.IncomingMessage, res: http.ServerResponse): void {
    const origin = req.headers.origin;
    if (origin && (origin.startsWith('chrome-extension://') || origin.startsWith('moz-extension://'))) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Kuroko-Token');
    }
    res.setHeader('Cache-Control', 'no-store');
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    this.setCorsHeaders(req, res);

    const expectedHost = `127.0.0.1:${this.port}`;
    if (req.headers.host !== expectedHost) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Forbidden host' }));
      return;
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const parsedUrl = new URL(req.url ?? '/', `http://${expectedHost}`);
    if (req.method !== 'POST' || parsedUrl.pathname !== '/handoff') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Not found' }));
      return;
    }

    const headerToken =
      typeof req.headers['x-kuroko-token'] === 'string' ? req.headers['x-kuroko-token'] : null;
    if (!constantTimeMatch(this.token, headerToken)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Invalid or missing pairing token' }));
      return;
    }

    if (this.consumed) {
      res.writeHead(410, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Single-use handoff token already consumed' }));
      return;
    }

    let payload: HandoffPayload;
    try {
      const bodyStr = await readBodyLimited(req, 512 * 1024);
      payload = JSON.parse(bodyStr) as HandoffPayload;
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: false,
          error: `Invalid handoff payload: ${err instanceof Error ? err.message : String(err)}`,
        }),
      );
      return;
    }

    if (!payload.url || !Array.isArray(payload.cookies)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Payload requires url and cookies[]' }));
      return;
    }

    const decision = evaluateUrlPolicy(payload.url, this.options.policy);
    if (!decision.allowed) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: false,
          status: 'BLOCKED_BY_POLICY',
          error: decision.blockedReason ?? 'Domain is blocked by policy.yaml',
        }),
      );
      return;
    }

    const targetUrlObj = new URL(payload.url);
    const tabHost = targetUrlObj.hostname.toLowerCase();
    const origin = targetUrlObj.origin;

    // Enforce strict single-domain cookie scoping
    const acceptedCookies: HandoffCookieInput[] = [];
    let cookiesRejectedDomain = 0;
    for (const c of payload.cookies) {
      if (!c || typeof c.name !== 'string' || typeof c.value !== 'string') continue;
      const domain = typeof c.domain === 'string' && c.domain.trim() ? c.domain : tabHost;
      if (!isCookieDomainScopedToHost(domain, tabHost)) {
        cookiesRejectedDomain++;
        continue;
      }
      acceptedCookies.push({ ...c, domain });
    }

    const localStorageObj: Record<string, string> = {};
    if (payload.localStorage && typeof payload.localStorage === 'object') {
      for (const [k, v] of Object.entries(payload.localStorage)) {
        if (typeof k === 'string' && typeof v === 'string') {
          localStorageObj[k] = v;
        }
      }
    }

    // Mark consumed before applying so concurrent replay is impossible
    this.consumed = true;

    try {
      const applied = await this.options.onApply(
        payload.url,
        origin,
        acceptedCookies,
        localStorageObj,
      );

      const result: HandoffResult = {
        origin,
        host: tabHost,
        safeUrl: redactUrl(payload.url, this.options.stripQueryParams),
        cookiesImported: applied.cookiesImported,
        cookiesRejectedDomain,
        localStorageImported: applied.localStorageImported,
      };

      this.options.onCompleted?.(result);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, profile: this.options.profile, result }));

      // Shut down immediately after single-use handoff completes
      setTimeout(() => {
        void this.stop();
      }, 50);
    } catch (err) {
      this.consumed = false;
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    }
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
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

function readBodyLimited(req: http.IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error('Handoff payload exceeds 512KB limit'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
