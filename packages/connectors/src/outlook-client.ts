import { createHash, randomBytes } from 'node:crypto';
import http from 'node:http';
import type { KurokoConfig } from '@kuroko/core';
import type { VaultProvider } from '@kuroko/vault';
import {
  htmlToSearchableText,
  senderMatchesDomain,
  type ParsedEmailMessage,
} from './mime-parser.js';

export interface OutlookTokenBundle {
  access_token: string;
  refresh_token?: string;
  expires_at: number; // unix ms
  scope?: string;
  token_type?: string;
}

export interface OutlookOAuthFlowOptions {
  clientId: string;
  tenant?: string;
  scope?: string;
  authBaseUrl?: string;
  tokenUrl?: string;
  timeoutMs?: number;
  onAuthUrl?: (authUrl: string, redirectUri: string) => void;
}

const DEFAULT_OUTLOOK_SCOPE = 'offline_access https://graph.microsoft.com/Mail.Read';
const DEFAULT_GRAPH_API_BASE = 'https://graph.microsoft.com';

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Runs a local RFC 7636 PKCE OAuth 2.0 loopback flow against Microsoft Identity Platform
 * for strictly read-only Outlook/Microsoft 365 Mail.Read access.
 */
export async function runOutlookPkceOAuthFlow(
  options: OutlookOAuthFlowOptions,
): Promise<OutlookTokenBundle> {
  const tenant = (options.tenant || 'common').trim();
  const codeVerifier = toBase64Url(randomBytes(32));
  const codeChallenge = toBase64Url(createHash('sha256').update(codeVerifier).digest());
  const state = toBase64Url(randomBytes(24));
  const scope = options.scope || DEFAULT_OUTLOOK_SCOPE;
  const authBaseUrl =
    options.authBaseUrl ||
    `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/authorize`;
  const tokenUrl =
    options.tokenUrl ||
    `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`;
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
        const desc = parsed.searchParams.get('error_description') ?? '';
        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<h2>Outlook authorization cancelled or denied. You may close this tab.</h2>');
        codeFailed(new Error(`Microsoft OAuth error: ${errParam}${desc ? ` (${desc})` : ''}`));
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
        '<!doctype html><html><body style="font-family:system-ui;background:#0d0d0d;color:#f5f5f5;padding:2rem;">' +
          '<h2>kuroko Outlook authorization complete</h2>' +
          '<p>Read-only Mail.Read tokens have been encrypted directly into your local kuroko Vault. You may close this tab.</p>' +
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
  authUrl.searchParams.set('response_mode', 'query');
  authUrl.searchParams.set('scope', scope);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('state', state);

  options.onAuthUrl?.(authUrl.toString(), redirectUri);

  const timer = setTimeout(() => {
    codeFailed(
      new Error(`Timed out waiting for Outlook OAuth callback after ${Math.round(timeoutMs / 1000)}s`),
    );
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
      scope,
    });

    const tokenRes = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    });
    if (!tokenRes.ok) {
      const body = await tokenRes.text();
      throw new Error(`Outlook token exchange failed (${tokenRes.status}): ${body.slice(0, 200)}`);
    }

    const tokenJson = (await tokenRes.json()) as {
      access_token: string;
      refresh_token?: string;
      expires_in?: number;
      scope?: string;
      token_type?: string;
    };
    if (!tokenJson.access_token) {
      throw new Error('Outlook token endpoint returned response without access_token');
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

async function getValidOutlookAccessToken(
  config: KurokoConfig,
  vault: VaultProvider,
): Promise<string> {
  const tokenKey = config.mail.outlook.token_vault_key || 'OUTLOOK_OAUTH_TOKENS';
  const raw = await vault.getSecretInternal(tokenKey);
  if (!raw) {
    throw new Error(
      `No Outlook OAuth tokens found in vault://${tokenKey}. Run "kuroko mail auth outlook --client-id <AZURE_CLIENT_ID>" first.`,
    );
  }

  const bundle = JSON.parse(raw) as OutlookTokenBundle;
  if (bundle.access_token && bundle.expires_at > Date.now() + 60_000) {
    return bundle.access_token;
  }

  if (!bundle.refresh_token) {
    throw new Error(
      'Outlook access token expired and no refresh_token is stored. Re-run "kuroko mail auth outlook".',
    );
  }

  const clientId = config.mail.outlook.client_id;
  if (!clientId) {
    throw new Error('mail.outlook.client_id is missing in config.yaml.');
  }

  const tenant = (config.mail.outlook.tenant || 'common').trim();
  const scope = config.mail.outlook.scope || DEFAULT_OUTLOOK_SCOPE;
  const tokenUrl =
    config.mail.outlook.token_url ||
    `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`;

  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: bundle.refresh_token,
    client_id: clientId,
    scope,
  });

  const res = await fetch(tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });
  if (!res.ok) {
    throw new Error(`Outlook token refresh failed (${res.status}). Re-run "kuroko mail auth outlook".`);
  }

  const refreshed = (await res.json()) as {
    access_token: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
  };
  const updated: OutlookTokenBundle = {
    access_token: refreshed.access_token,
    refresh_token: refreshed.refresh_token ?? bundle.refresh_token,
    expires_at: Date.now() + (refreshed.expires_in ?? 3600) * 1000,
    scope: refreshed.scope ?? bundle.scope,
    token_type: 'Bearer',
  };

  await vault.setSecret(tokenKey, JSON.stringify(updated), {
    site: 'graph.microsoft.com',
    field: 'oauth_tokens',
  });
  return updated.access_token;
}

interface RawGraphMessage {
  subject?: string;
  receivedDateTime?: string;
  from?: {
    emailAddress?: {
      name?: string;
      address?: string;
    };
  };
  bodyPreview?: string;
  body?: {
    contentType?: string;
    content?: string;
  };
}

export async function fetchOutlookMessagesFromDomain(options: {
  config: KurokoConfig;
  vault: VaultProvider;
  fromDomain: string;
  sinceMs: number;
  maxMessages?: number;
}): Promise<ParsedEmailMessage[]> {
  const { config, vault, fromDomain, sinceMs } = options;
  const maxMessages = Math.max(1, Math.min(25, options.maxMessages ?? 15));
  const accessToken = await getValidOutlookAccessToken(config, vault);
  const apiBase = (config.mail.outlook.api_base_url || DEFAULT_GRAPH_API_BASE).replace(/\/+$/, '');
  const cutoffMs = Date.now() - sinceMs;

  const listUrl = new URL(`${apiBase}/v1.0/me/messages`);
  listUrl.searchParams.set('$top', String(maxMessages));
  listUrl.searchParams.set('$orderby', 'receivedDateTime desc');
  listUrl.searchParams.set('$select', 'subject,from,receivedDateTime,body,bodyPreview');

  const res = await fetch(listUrl, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    },
  });
  if (!res.ok) {
    throw new Error(`Microsoft Graph /me/messages failed (${res.status})`);
  }

  const json = (await res.json()) as { value?: RawGraphMessage[] };
  const results: ParsedEmailMessage[] = [];

  for (const msg of json.value ?? []) {
    const addr = msg.from?.emailAddress?.address ?? '';
    const displayName = msg.from?.emailAddress?.name ?? '';
    const from = displayName && addr ? `${displayName} <${addr}>` : addr || displayName;
    if (!senderMatchesDomain(from, fromDomain)) continue;

    const receivedAtMs = msg.receivedDateTime ? Date.parse(msg.receivedDateTime) : Date.now();
    if (!Number.isFinite(receivedAtMs) || receivedAtMs < cutoffMs) continue;

    const contentType = (msg.body?.contentType ?? 'text').toLowerCase();
    const rawBody = msg.body?.content ?? '';
    const htmlBody = contentType === 'html' ? rawBody : '';
    const textBody = contentType === 'html' ? msg.bodyPreview ?? '' : rawBody || msg.bodyPreview || '';
    const combinedText = [textBody, htmlBody ? htmlToSearchableText(htmlBody) : '']
      .filter(Boolean)
      .join('\n')
      .trim();

    results.push({
      from,
      subject: msg.subject ?? '',
      date: msg.receivedDateTime,
      receivedAtMs,
      textBody,
      htmlBody,
      combinedText,
    });
  }

  return results.sort((a, b) => (b.receivedAtMs ?? 0) - (a.receivedAtMs ?? 0));
}
