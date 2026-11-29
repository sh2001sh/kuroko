import { createHash, randomBytes } from 'node:crypto';
import http from 'node:http';
import type { KurokoConfig } from '@kuroko/core';
import type { VaultProvider } from '@kuroko/vault';
import {
  htmlToSearchableText,
  senderMatchesDomain,
  type ParsedEmailMessage,
} from './mime-parser.js';

export interface GmailTokenBundle {
  access_token: string;
  refresh_token?: string;
  expires_at: number; // unix ms
  scope?: string;
  token_type?: string;
}

export interface GmailOAuthFlowOptions {
  clientId: string;
  clientSecret?: string;
  scope?: string;
  authBaseUrl?: string;
  tokenUrl?: string;
  timeoutMs?: number;
  onAuthUrl?: (authUrl: string, redirectUri: string) => void;
}

const DEFAULT_GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const DEFAULT_GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const DEFAULT_GMAIL_API_BASE = 'https://gmail.googleapis.com';
const DEFAULT_GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.readonly';

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeBase64Url(input: string): string {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(padded, 'base64').toString('utf8');
}

/**
 * Runs a local RFC 7636 PKCE OAuth 2.0 loopback flow on 127.0.0.1:<random_port>
 * and returns the resulting token bundle (which the caller encrypts directly into Vault).
 */
export async function runGmailPkceOAuthFlow(
  options: GmailOAuthFlowOptions,
): Promise<GmailTokenBundle> {
  const codeVerifier = toBase64Url(randomBytes(32));
  const codeChallenge = toBase64Url(createHash('sha256').update(codeVerifier).digest());
  const state = toBase64Url(randomBytes(24));
  const scope = options.scope || DEFAULT_GMAIL_SCOPE;
  const authBaseUrl = options.authBaseUrl || DEFAULT_GOOGLE_AUTH_URL;
  const tokenUrl = options.tokenUrl || DEFAULT_GOOGLE_TOKEN_URL;
  const timeoutMs = options.timeoutMs ?? 180_000;

  let codeReceived!: (code: string) => void;
  let codeFailed!: (err: Error) => void;
  const codePromise = new Promise<string>((resolve, reject) => {
    codeReceived = resolve;
    codeFailed = reject;
  });

  const server = http.createServer((req, res) => {
    try {
      const parsed = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (parsed.pathname !== '/oauth/callback') {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }

      const errParam = parsed.searchParams.get('error');
      if (errParam) {
        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<h2>Authorization cancelled or denied. You may close this tab.</h2>');
        codeFailed(new Error(`Google OAuth error: ${errParam}`));
        return;
      }

      const returnedState = parsed.searchParams.get('state');
      const code = parsed.searchParams.get('code');
      if (!code || returnedState !== state) {
        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<h2>Invalid OAuth state or missing code.</h2>');
        codeFailed(new Error('OAuth callback state mismatch or missing authorization code.'));
        return;
      }

      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><body style="font-family:system-ui;background:#0f0a1a;color:#f5f3ff;padding:2rem;">' +
          '<h2>kuroko Gmail authorization complete</h2>' +
          '<p>Tokens have been encrypted directly into your local kuroko Vault. You may close this tab.</p>' +
          '</body></html>',
      );
      codeReceived(code);
    } catch (err) {
      codeFailed(err instanceof Error ? err : new Error(String(err)));
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address() as { port: number };
  const redirectUri = `http://127.0.0.1:${addr.port}/oauth/callback`;

  const authUrl = new URL(authBaseUrl);
  authUrl.searchParams.set('client_id', options.clientId);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('scope', scope);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('access_type', 'offline');
  authUrl.searchParams.set('prompt', 'consent');
  authUrl.searchParams.set('state', state);

  options.onAuthUrl?.(authUrl.toString(), redirectUri);

  const timer = setTimeout(() => {
    codeFailed(new Error(`Timed out waiting for Gmail OAuth callback after ${Math.round(timeoutMs / 1000)}s`));
  }, timeoutMs);

  try {
    const code = await codePromise;
    clearTimeout(timer);

    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      client_id: options.clientId,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
    });
    if (options.clientSecret) {
      form.set('client_secret', options.clientSecret);
    }

    const tokenRes = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    });
    if (!tokenRes.ok) {
      const body = await tokenRes.text();
      throw new Error(`Gmail token exchange failed (${tokenRes.status}): ${body.slice(0, 200)}`);
    }

    const tokenJson = (await tokenRes.json()) as {
      access_token: string;
      refresh_token?: string;
      expires_in?: number;
      scope?: string;
      token_type?: string;
    };
    if (!tokenJson.access_token) {
      throw new Error('Gmail token endpoint returned response without access_token');
    }

    return {
      access_token: tokenJson.access_token,
      refresh_token: tokenJson.refresh_token,
      expires_at: Date.now() + (tokenJson.expires_in ?? 3600) * 1000,
      scope: tokenJson.scope ?? scope,
      token_type: tokenJson.token_type ?? 'Bearer',
    };
  } finally {
    clearTimeout(timer);
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function getValidGmailAccessToken(
  config: KurokoConfig,
  vault: VaultProvider,
): Promise<string> {
  const tokenKey = config.mail.gmail.token_vault_key || 'GMAIL_OAUTH_TOKENS';
  const raw = await vault.getSecretInternal(tokenKey);
  if (!raw) {
    throw new Error(
      `No Gmail OAuth tokens found in vault://${tokenKey}. Run "kuroko mail auth gmail --client-id <CLIENT_ID>" first.`,
    );
  }

  const bundle = JSON.parse(raw) as GmailTokenBundle;
  if (bundle.access_token && bundle.expires_at > Date.now() + 60_000) {
    return bundle.access_token;
  }

  if (!bundle.refresh_token) {
    throw new Error(
      'Gmail access token expired and no refresh_token is stored. Re-run "kuroko mail auth gmail".',
    );
  }

  const clientId = config.mail.gmail.client_id;
  if (!clientId) {
    throw new Error('mail.gmail.client_id is missing in config.yaml.');
  }
  const clientSecret = config.mail.gmail.client_secret_vault_key
    ? await vault.getSecretInternal(config.mail.gmail.client_secret_vault_key)
    : null;

  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: bundle.refresh_token,
    client_id: clientId,
  });
  if (clientSecret) {
    form.set('client_secret', clientSecret);
  }

  const tokenUrl = config.mail.gmail.token_url || DEFAULT_GOOGLE_TOKEN_URL;
  const res = await fetch(tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });
  if (!res.ok) {
    throw new Error(`Gmail token refresh failed (${res.status}). Re-run "kuroko mail auth gmail".`);
  }

  const refreshed = (await res.json()) as {
    access_token: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
  };
  const updated: GmailTokenBundle = {
    access_token: refreshed.access_token,
    refresh_token: refreshed.refresh_token ?? bundle.refresh_token,
    expires_at: Date.now() + (refreshed.expires_in ?? 3600) * 1000,
    scope: refreshed.scope ?? bundle.scope,
    token_type: 'Bearer',
  };

  await vault.setSecret(tokenKey, JSON.stringify(updated), {
    site: 'gmail.googleapis.com',
    field: 'oauth_tokens',
  });
  return updated.access_token;
}

interface RawGmailPart {
  mimeType?: string;
  body?: { data?: string };
  parts?: RawGmailPart[];
}

function collectGmailPartBodies(part: RawGmailPart | undefined, out: { text: string[]; html: string[] }): void {
  if (!part) return;
  const mime = (part.mimeType ?? '').toLowerCase();
  if (part.body?.data) {
    const decoded = decodeBase64Url(part.body.data);
    if (mime === 'text/html') out.html.push(decoded);
    else if (mime === 'text/plain' || !mime) out.text.push(decoded);
  }
  for (const child of part.parts ?? []) {
    collectGmailPartBodies(child, out);
  }
}

export async function fetchGmailMessagesFromDomain(options: {
  config: KurokoConfig;
  vault: VaultProvider;
  fromDomain: string;
  sinceMs: number;
  maxMessages?: number;
}): Promise<ParsedEmailMessage[]> {
  const { config, vault, fromDomain, sinceMs } = options;
  const maxMessages = Math.max(1, Math.min(10, options.maxMessages ?? 5));
  const accessToken = await getValidGmailAccessToken(config, vault);
  const apiBase = (config.mail.gmail.api_base_url || DEFAULT_GMAIL_API_BASE).replace(/\/+$/, '');
  const cutoffMs = Date.now() - sinceMs;
  const lookbackDays = Math.max(1, Math.ceil(sinceMs / (24 * 60 * 60 * 1000)));

  const listUrl = new URL(`${apiBase}/gmail/v1/users/me/messages`);
  listUrl.searchParams.set('q', `from:${fromDomain} newer_than:${lookbackDays}d`);
  listUrl.searchParams.set('maxResults', String(maxMessages));

  const listRes = await fetch(listUrl, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!listRes.ok) {
    throw new Error(`Gmail messages.list failed (${listRes.status})`);
  }

  const listJson = (await listRes.json()) as { messages?: Array<{ id: string }> };
  const ids = (listJson.messages ?? []).map((m) => m.id);
  if (ids.length === 0) return [];

  const results: ParsedEmailMessage[] = [];
  for (const id of ids) {
    const msgRes = await fetch(
      `${apiBase}/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=full`,
      { headers: { Authorization: `Bearer ${accessToken}` } },
    );
    if (!msgRes.ok) continue;

    const msg = (await msgRes.json()) as {
      internalDate?: string;
      snippet?: string;
      payload?: RawGmailPart & { headers?: Array<{ name: string; value: string }> };
    };

    const headers = new Map<string, string>();
    for (const h of msg.payload?.headers ?? []) {
      headers.set(h.name.toLowerCase(), h.value);
    }

    const from = headers.get('from') ?? '';
    const subject = headers.get('subject') ?? '';
    const receivedAtMs = msg.internalDate ? Number(msg.internalDate) : Date.now();

    if (!senderMatchesDomain(from, fromDomain)) continue;
    if (receivedAtMs < cutoffMs) continue;

    const bodies = { text: [] as string[], html: [] as string[] };
    collectGmailPartBodies(msg.payload, bodies);
    const textBody = bodies.text.join('\n').trim() || msg.snippet || '';
    const htmlBody = bodies.html.join('\n').trim();
    const combinedText = [textBody, htmlBody ? htmlToSearchableText(htmlBody) : '']
      .filter(Boolean)
      .join('\n')
      .trim();

    results.push({
      from,
      subject,
      date: headers.get('date'),
      receivedAtMs,
      textBody,
      htmlBody,
      combinedText,
    });
  }

  return results.sort((a, b) => (b.receivedAtMs ?? 0) - (a.receivedAtMs ?? 0));
}
