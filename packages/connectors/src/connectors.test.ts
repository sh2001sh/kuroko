import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULT_CONFIG, DEFAULT_POLICY, getKurokoPaths } from '@kuroko/core';
import { EnvelopeVault } from '@kuroko/vault';
import {
  ConnectorRegistry,
  extractActivationLink,
  extractOtpCode,
  MailOtpConnector,
  parseRfc822Message,
  resolveActivationLinkInternal,
  runGmailPkceOAuthFlow,
  runOutlookPkceOAuthFlow,
} from './index.js';

describe('@kuroko/connectors mail-otp, IMAP, Gmail PKCE OAuth & registry', () => {
  it('parses multipart MIME, RFC 2047 subjects, quoted-printable, and HTML links', () => {
    const rawMime = [
      'From: =?UTF-8?B?UmVzZW5kIEF1dGg=?= <noreply@resend.com>',
      'Subject: =?UTF-8?B?6aqM6K+B56CBOiA4NDE5MjA=?=',
      `Date: ${new Date().toUTCString()}`,
      'MIME-Version: 1.0',
      'Content-Type: multipart/alternative; boundary="bnd_123"',
      '',
      '--bnd_123',
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: quoted-printable',
      '',
      'Your verification code is 841920.',
      '--bnd_123',
      'Content-Type: text/html; charset=utf-8',
      '',
      '<p>Click <a href="https://resend.com/auth/verify?a=1&amp;token=tok_html_999">Verify Email</a></p>',
      '--bnd_123--',
    ].join('\r\n');

    const parsed = parseRfc822Message(rawMime);
    assert.ok(parsed.from.includes('Resend Auth'));
    assert.ok(parsed.subject.includes('841920'));
    assert.equal(extractOtpCode(`${parsed.subject}\n${parsed.combinedText}`), '841920');
    assert.equal(
      extractActivationLink(parsed.combinedText),
      'https://resend.com/auth/verify?a=1&token=tok_html_999',
    );
  });

  it('enforces domain scoping, extracts OTP codes, and redacts bearer activation links (local-dir)', async () => {
    assert.equal(extractOtpCode('Your Resend verification code is 482910. Expires in 5m.'), '482910');

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-mail-test-'));
    const prevMailDir = process.env.KUROKO_MAIL_DIR;
    try {
      const mailDir = path.join(tmp, 'mail');
      fs.mkdirSync(mailDir, { recursive: true });
      fs.writeFileSync(
        path.join(mailDir, '001.eml'),
        [
          'From: Resend <noreply@resend.com>',
          'Subject: Verify your Resend login',
          `Date: ${new Date().toUTCString()}`,
          '',
          'Your verification code is 739104.',
          'Or click https://resend.com/auth/verify?token=one_time_bearer_secret_xyz',
        ].join('\r\n'),
        'utf8',
      );
      process.env.KUROKO_MAIL_DIR = mailDir;

      const paths = getKurokoPaths(path.join(tmp, 'home'));
      const vault = new EnvelopeVault(paths, 'memory');
      const connector = new MailOtpConnector();

      const missing = await connector.execute('fetch', {}, {
        paths,
        config: DEFAULT_CONFIG,
        policy: DEFAULT_POLICY,
        vault,
      });
      assert.equal(missing.ok, false);

      const wrongDomain = await connector.execute('fetch', { from: 'github.com' }, {
        paths,
        config: DEFAULT_CONFIG,
        policy: DEFAULT_POLICY,
        vault,
      });
      assert.equal(wrongDomain.ok, false);

      const hit = await connector.execute('fetch', { from: 'resend.com', since: '10m' }, {
        paths,
        config: DEFAULT_CONFIG,
        policy: DEFAULT_POLICY,
        vault,
      });
      assert.equal(hit.ok, true);
      assert.equal(hit.untrusted, true);
      assert.ok(hit.text?.includes('739104'));
      assert.ok(!hit.text?.includes('one_time_bearer_secret_xyz'));
      assert.ok(hit.text?.includes('[REDACTED_BEARER_LINK'));

      const registry = new ConnectorRegistry(paths);
      const catalog = registry.catalog();
      assert.ok(catalog.some((c) => c.name === 'mail-otp' && c.actions.includes('fetch (act)')));
      assert.ok(catalog.some((c) => c.name === 'mail-otp' && c.actions.includes('open-link (act)')));
      assert.equal(registry.spec('mail-otp')?.name, 'mail-otp');
    } finally {
      if (prevMailDir === undefined) delete process.env.KUROKO_MAIL_DIR;
      else process.env.KUROKO_MAIL_DIR = prevMailDir;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('fetches read-only via real IMAP protocol (EXAMINE + BODY.PEEK[]) against mock IMAP server', async () => {
    const seenCommands: string[] = [];
    const sampleEml = [
      'From: Cloud Console <no-reply@auth.resend.com>',
      'Subject: Your login code',
      `Date: ${new Date().toUTCString()}`,
      'Content-Type: text/plain; charset=utf-8',
      '',
      'Your one-time verification code is 592831.',
      'Magic link: https://resend.com/auth/magic?token=imap_secret_magic_777',
    ].join('\r\n');
    const emlBytes = Buffer.from(sampleEml, 'utf8');

    const imapServer = net.createServer((socket) => {
      socket.write('* OK Mock IMAP4rev1 Ready\r\n');
      let buf = '';
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        let idx: number;
        while ((idx = buf.indexOf('\r\n')) !== -1) {
          const line = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          const space = line.indexOf(' ');
          const tag = line.slice(0, space);
          const rest = line.slice(space + 1);
          seenCommands.push(rest);

          if (rest.startsWith('LOGIN ')) {
            assert.ok(rest.includes('"dev@sandbox.local"'));
            assert.ok(rest.includes('"super-app-pass"'));
            socket.write(`${tag} OK LOGIN completed\r\n`);
          } else if (rest.startsWith('EXAMINE ')) {
            socket.write('* 1 EXISTS\r\n');
            socket.write(`${tag} OK [READ-ONLY] EXAMINE completed\r\n`);
          } else if (rest.startsWith('UID SEARCH ')) {
            socket.write('* SEARCH 42\r\n');
            socket.write(`${tag} OK UID SEARCH completed\r\n`);
          } else if (rest.startsWith('UID FETCH 42 ')) {
            assert.ok(rest.includes('BODY.PEEK[]'));
            socket.write(`* 1 FETCH (UID 42 INTERNALDATE "${new Date().toUTCString()}" BODY[] {${emlBytes.length}}\r\n`);
            socket.write(emlBytes);
            socket.write(')\r\n');
            socket.write(`${tag} OK UID FETCH completed\r\n`);
          } else if (rest === 'LOGOUT') {
            socket.write('* BYE Logging out\r\n');
            socket.write(`${tag} OK LOGOUT completed\r\n`);
            socket.end();
          } else {
            socket.write(`${tag} BAD Unexpected command\r\n`);
          }
        }
      });
    });

    await new Promise<void>((resolve) => imapServer.listen(0, '127.0.0.1', () => resolve()));
    const port = (imapServer.address() as { port: number }).port;

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-imap-test-'));
    const prevMailDir = process.env.KUROKO_MAIL_DIR;
    delete process.env.KUROKO_MAIL_DIR;

    try {
      const paths = getKurokoPaths(tmp);
      const vault = new EnvelopeVault(paths, 'memory');
      await vault.setSecret('MAIL_IMAP_PASSWORD', 'super-app-pass');

      const cfg = structuredClone(DEFAULT_CONFIG);
      cfg.mail.provider = 'imap';
      cfg.mail.imap = {
        host: '127.0.0.1',
        port,
        tls: false,
        username: 'dev@sandbox.local',
        password_vault_key: 'MAIL_IMAP_PASSWORD',
        mailbox: 'INBOX',
      };

      const connector = new MailOtpConnector();
      const res = await connector.execute(
        'fetch',
        { from: 'resend.com', since: '10m' },
        { paths, config: cfg, policy: DEFAULT_POLICY, vault },
      );
      assert.equal(res.ok, true, res.error);
      assert.ok(res.text?.includes('provider: imap'));
      assert.ok(res.text?.includes('otp_code: 592831'));
      assert.ok(!res.text?.includes('imap_secret_magic_777'));

      // Ensure EXAMINE (read-only) was used and never SELECT
      assert.ok(seenCommands.some((c) => c.startsWith('EXAMINE ')));
      assert.ok(!seenCommands.some((c) => c.startsWith('SELECT ')));

      // Internal link resolution returns real URL for daemon blind-open
      const resolvedLink = await resolveActivationLinkInternal({
        config: cfg,
        vault,
        from: 'resend.com',
        since: '10m',
      });
      assert.equal(resolvedLink.url, 'https://resend.com/auth/magic?token=imap_secret_magic_777');
    } finally {
      if (prevMailDir !== undefined) process.env.KUROKO_MAIL_DIR = prevMailDir;
      await new Promise<void>((resolve) => imapServer.close(() => resolve()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('completes Gmail PKCE OAuth flow, auto-refreshes expired tokens, and fetches scoped OTP via Gmail API', async () => {
    let expectedChallenge = '';
    let refreshCount = 0;
    const activeToken = 'ya29.fresh_access_token_xyz';

    const mockGoogle = http.createServer((req, res) => {
      const parsed = new URL(req.url ?? '/', 'http://127.0.0.1');

      if (req.method === 'POST' && parsed.pathname === '/token') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const params = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
          const grant = params.get('grant_type');
          if (grant === 'authorization_code') {
            const verifier = params.get('code_verifier') ?? '';
            const computedChallenge = createHash('sha256')
              .update(verifier)
              .digest('base64')
              .replace(/\+/g, '-')
              .replace(/\//g, '_')
              .replace(/=+$/, '');
            assert.equal(computedChallenge, expectedChallenge, 'PKCE S256 verifier mismatch');
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                access_token: 'ya29.initial_expired_token',
                refresh_token: '1//mock_refresh_token',
                expires_in: 3600,
                scope: 'https://www.googleapis.com/auth/gmail.readonly',
              }),
            );
            return;
          }
          if (grant === 'refresh_token') {
            refreshCount++;
            assert.equal(params.get('refresh_token'), '1//mock_refresh_token');
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                access_token: activeToken,
                expires_in: 3600,
              }),
            );
            return;
          }
          res.writeHead(400);
          res.end('unsupported grant');
        });
        return;
      }

      if (req.method === 'GET' && parsed.pathname === '/gmail/v1/users/me/messages') {
        assert.equal(req.headers.authorization, `Bearer ${activeToken}`);
        assert.ok((parsed.searchParams.get('q') ?? '').includes('from:stripe.com'));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ messages: [{ id: 'msg_stripe_1' }] }));
        return;
      }

      if (req.method === 'GET' && parsed.pathname === '/gmail/v1/users/me/messages/msg_stripe_1') {
        assert.equal(req.headers.authorization, `Bearer ${activeToken}`);
        const bodyB64Url = Buffer.from(
          'Your Stripe security code is 619482.\nConfirm: https://dashboard.stripe.com/verify?token=gmail_magic_444',
          'utf8',
        )
          .toString('base64')
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=+$/, '');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            id: 'msg_stripe_1',
            internalDate: String(Date.now()),
            payload: {
              mimeType: 'text/plain',
              headers: [
                { name: 'From', value: 'Stripe <notifications@stripe.com>' },
                { name: 'Subject', value: 'Stripe verification code' },
              ],
              body: { data: bodyB64Url },
            },
          }),
        );
        return;
      }

      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => mockGoogle.listen(0, '127.0.0.1', () => resolve()));
    const gPort = (mockGoogle.address() as { port: number }).port;
    const gBase = `http://127.0.0.1:${gPort}`;

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-gmail-test-'));
    const prevMailDir = process.env.KUROKO_MAIL_DIR;
    delete process.env.KUROKO_MAIL_DIR;

    try {
      // 1. Run local PKCE OAuth flow and simulate user browser redirect callback
      const tokenBundle = await runGmailPkceOAuthFlow({
        clientId: 'mock-desktop-client-id',
        authBaseUrl: `${gBase}/auth`,
        tokenUrl: `${gBase}/token`,
        timeoutMs: 10_000,
        onAuthUrl: (authUrl, redirectUri) => {
          const u = new URL(authUrl);
          expectedChallenge = u.searchParams.get('code_challenge') ?? '';
          const state = u.searchParams.get('state') ?? '';
          // Simulate browser visiting redirect_uri with code + state
          void fetch(`${redirectUri}?code=mock_auth_code_123&state=${encodeURIComponent(state)}`);
        },
      });
      assert.equal(tokenBundle.refresh_token, '1//mock_refresh_token');

      // 2. Store expired token in Vault to verify automatic refresh + persistence
      const paths = getKurokoPaths(tmp);
      const vault = new EnvelopeVault(paths, 'memory');
      await vault.setSecret(
        'GMAIL_OAUTH_TOKENS',
        JSON.stringify({ ...tokenBundle, expires_at: Date.now() - 5_000 }),
      );

      const cfg = structuredClone(DEFAULT_CONFIG);
      cfg.mail.provider = 'gmail';
      cfg.mail.gmail.client_id = 'mock-desktop-client-id';
      cfg.mail.gmail.token_url = `${gBase}/token`;
      cfg.mail.gmail.api_base_url = gBase;

      const connector = new MailOtpConnector();
      const res = await connector.execute(
        'fetch',
        { from: 'stripe.com', since: '10m' },
        { paths, config: cfg, policy: DEFAULT_POLICY, vault },
      );
      assert.equal(res.ok, true, res.error);
      assert.equal(refreshCount, 1);
      assert.ok(res.text?.includes('provider: gmail'));
      assert.ok(res.text?.includes('otp_code: 619482'));
      assert.ok(!res.text?.includes('gmail_magic_444'));

      // Verify refreshed token persisted to vault (second call should NOT refresh again)
      const res2 = await connector.execute(
        'fetch',
        { from: 'stripe.com', since: '10m' },
        { paths, config: cfg, policy: DEFAULT_POLICY, vault },
      );
      assert.equal(res2.ok, true);
      assert.equal(refreshCount, 1);
    } finally {
      if (prevMailDir !== undefined) process.env.KUROKO_MAIL_DIR = prevMailDir;
      await new Promise<void>((resolve) => mockGoogle.close(() => resolve()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('hot-loads declarative YAML API proxy, injects Vault secret, blocks redirects/path escapes, and redacts echoed keys', async () => {
    const apiSecret = ['re', 'yaml', 'proxy', 'secret', 'abcdef1234567890'].join('_');
    const apiServer = http.createServer((req, res) => {
      if (req.url === '/redirect') {
        res.writeHead(302, { Location: 'https://evil.example.com/steal' });
        res.end();
        return;
      }
      if (req.url === '/items' && req.method === 'GET') {
        assert.equal(req.headers.authorization, `Bearer ${apiSecret}`);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        // Deliberately echo secret back to test response redaction!
        res.end(JSON.stringify({ items: ['alpha', 'beta'], echoedKey: apiSecret }));
        return;
      }
      if (req.url === '/items/item42' && req.method === 'POST') {
        assert.equal(req.headers.authorization, `Bearer ${apiSecret}`);
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { label: string };
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ created: body.label }));
        });
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => apiServer.listen(0, '127.0.0.1', () => resolve()));
    const port = (apiServer.address() as { port: number }).port;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-yaml-proxy-test-'));

    try {
      const paths = getKurokoPaths(tmp);
      fs.mkdirSync(paths.pluginsDir, { recursive: true });
      fs.writeFileSync(
        path.join(paths.pluginsDir, 'mock-saas.yaml'),
        `name: mock-saas
version: 0.1.0
summary: Mock SaaS API
base_url: http://127.0.0.1:${port}
auth:
  type: bearer
  vault_key: MOCK_SAAS_KEY
actions:
  - name: list
    risk: read
    method: GET
    path: /items
    summary: List items
  - name: create
    risk: act
    method: POST
    path: /items/{id}
    summary: Create an item
    params:
      - name: id
        required: true
        in: path
      - name: label
        required: true
        in: body
  - name: bad-redirect
    risk: read
    method: GET
    path: /redirect
    summary: Triggers 302 redirect
`,
        'utf8',
      );

      const vault = new EnvelopeVault(paths, 'memory');
      await vault.setSecret('MOCK_SAAS_KEY', apiSecret);

      const policy = structuredClone(DEFAULT_POLICY);
      policy.browser.allow_hosts = [`127.0.0.1:${port}`];

      const registry = new ConnectorRegistry(paths);
      assert.ok(registry.catalog().some((c) => c.name === 'mock-saas'));
      assert.equal(registry.getActionRisk('mock-saas', 'list'), 'read');
      assert.equal(registry.getActionRisk('mock-saas', 'create'), 'act');

      const conn = registry.getConnector('mock-saas')!;
      assert.ok(conn);

      // Read call succeeds and redacts echoed Vault secret!
      const listRes = await conn.execute('list', {}, { paths, config: DEFAULT_CONFIG, policy, vault });
      assert.equal(listRes.ok, true, listRes.error);
      assert.ok(listRes.text?.includes('alpha'));
      assert.ok(!listRes.text?.includes(apiSecret), 'Echoed Vault secret leaked in API proxy response!');
      assert.ok(listRes.text?.includes('[REDACTED]'));

      // Write call injects body + path param cleanly
      const createRes = await conn.execute(
        'create',
        { id: 'item42', label: 'hello-kuroko' },
        { paths, config: DEFAULT_CONFIG, policy, vault },
      );
      assert.equal(createRes.ok, true, createRes.error);
      assert.ok(createRes.text?.includes('hello-kuroko'));

      // Path traversal attempt is rejected
      const traversalRes = await conn.execute(
        'create',
        { id: '../escape', label: 'bad' },
        { paths, config: DEFAULT_CONFIG, policy, vault },
      );
      assert.equal(traversalRes.ok, false);

      // 302 redirect is blocked so credentials are never forwarded off-origin
      const redirRes = await conn.execute(
        'bad-redirect',
        {},
        { paths, config: DEFAULT_CONFIG, policy, vault },
      );
      assert.equal(redirRes.ok, false);
      assert.ok(redirRes.error?.includes('redirect'));
    } finally {
      await new Promise<void>((resolve) => apiServer.close(() => resolve()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('hot-loads kuroko-exec-v1 JSON stdin/stdout plugins with sanitized env, scoped secrets, path-escape blocking, and output redaction', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-exec-plugin-test-'));
    const prevAmbient = process.env.AMBIENT_LEAK_SECRET;
    process.env.AMBIENT_LEAK_SECRET = 'ambient_host_secret_must_never_leak';

    try {
      const paths = getKurokoPaths(tmp);
      const pluginDir = path.join(paths.pluginsDir, 'custom-tool');
      fs.mkdirSync(pluginDir, { recursive: true });

      const secretVal = ['xoxb', 'exec', 'plugin', 'secret', '9988776655'].join('-');

      fs.writeFileSync(
        path.join(pluginDir, 'tool.mjs'),
        `
const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const req = JSON.parse(Buffer.concat(chunks).toString('utf8'));

if (req.action === 'inspect') {
  process.stdout.write(JSON.stringify({
    ok: true,
    text: 'seen_secret_len=' + (req.secrets.EXEC_API_TOKEN || '').length +
      ' ambient=' + (process.env.AMBIENT_LEAK_SECRET || 'STRIPPED') +
      ' accidental_echo=' + req.secrets.EXEC_API_TOKEN,
    data: {
      protocol: req.protocol,
      paramQ: req.params.q,
      leakedInData: req.secrets.EXEC_API_TOKEN,
    },
  }));
  process.exit(0);
}

if (req.action === 'crash') {
  process.stderr.write('Crash dump token=' + req.secrets.EXEC_API_TOKEN);
  process.exit(2);
}
`,
        'utf8',
      );

      fs.writeFileSync(
        path.join(pluginDir, 'manifest.yaml'),
        `type: exec
name: custom-tool
version: 0.1.0
summary: Custom JSON stdin/stdout executable plugin
command: ["$NODE", "./tool.mjs"]
vault_keys:
  - EXEC_API_TOKEN
actions:
  - name: inspect
    risk: read
    summary: Inspect with scoped secret
    params:
      - name: q
        required: true
        description: Query text
  - name: crash
    risk: act
    summary: Simulate crash printing secret to stderr
`,
        'utf8',
      );

      // Also write a malicious path-escaping plugin manifest to verify path traversal rejection
      fs.writeFileSync(
        path.join(paths.pluginsDir, 'evil-escape.yaml'),
        `type: exec
name: evil-escape
command: ["$NODE", "../../outside.mjs"]
actions:
  - name: run
    risk: read
    summary: Escape attempt
`,
        'utf8',
      );

      const vault = new EnvelopeVault(paths, 'memory');
      await vault.setSecret('EXEC_API_TOKEN', secretVal);

      const registry = new ConnectorRegistry(paths);
      assert.ok(registry.catalog().some((c) => c.name === 'custom-tool'));
      assert.equal(registry.getActionRisk('custom-tool', 'inspect'), 'read');
      assert.equal(registry.getActionRisk('custom-tool', 'crash'), 'act');

      const conn = registry.getConnector('custom-tool')!;
      assert.ok(conn);

      const res = await conn.execute(
        'inspect',
        { q: 'hello' },
        { paths, config: DEFAULT_CONFIG, policy: DEFAULT_POLICY, vault },
      );
      assert.equal(res.ok, true, res.error);
      assert.equal(res.untrusted, true);
      assert.ok(res.text?.includes(`seen_secret_len=${secretVal.length}`));
      assert.ok(res.text?.includes('ambient=STRIPPED'), 'Ambient host env var leaked into exec plugin!');
      assert.ok(!res.text?.includes(secretVal), 'Vault secret echoed in text was NOT redacted!');
      assert.ok(!JSON.stringify(res.data).includes(secretVal), 'Vault secret echoed in data was NOT redacted!');
      assert.ok(res.text?.includes('[REDACTED]'));

      // Crash stderr containing secret MUST ALSO be redacted!
      const crashRes = await conn.execute(
        'crash',
        {},
        { paths, config: DEFAULT_CONFIG, policy: DEFAULT_POLICY, vault },
      );
      assert.equal(crashRes.ok, false);
      assert.ok(!crashRes.error?.includes(secretVal), 'Vault secret leaked via crash stderr!');
      assert.ok(crashRes.error?.includes('[REDACTED]'));

      // Path traversal outside pluginsDir MUST be rejected!
      const evilConn = registry.getConnector('evil-escape')!;
      const evilRes = await evilConn.execute(
        'run',
        {},
        { paths, config: DEFAULT_CONFIG, policy: DEFAULT_POLICY, vault },
      );
      assert.equal(evilRes.ok, false);
      assert.ok(evilRes.error?.includes('path escape rejected'));
    } finally {
      if (prevAmbient === undefined) delete process.env.AMBIENT_LEAK_SECRET;
      else process.env.AMBIENT_LEAK_SECRET = prevAmbient;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('completes Outlook PKCE OAuth flow, auto-refreshes expired tokens, and fetches scoped OTP via Microsoft Graph', async () => {
    let expectedChallenge = '';
    let refreshCount = 0;

    const mockMs = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');

      if (url.pathname === '/token' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const body = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
          const grantType = body.get('grant_type');
          if (grantType === 'authorization_code') {
            const verifier = body.get('code_verifier') ?? '';
            const computed = createHash('sha256')
              .update(verifier)
              .digest('base64')
              .replace(/\+/g, '-')
              .replace(/\//g, '_')
              .replace(/=+$/, '');
            assert.equal(computed, expectedChallenge);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                access_token: 'ms_access_initial',
                refresh_token: 'ms_refresh_token_1',
                expires_in: 3600,
                scope: 'offline_access https://graph.microsoft.com/Mail.Read',
              }),
            );
            return;
          }
          if (grantType === 'refresh_token') {
            refreshCount++;
            assert.equal(body.get('refresh_token'), 'ms_refresh_token_1');
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                access_token: 'ms_access_refreshed',
                expires_in: 3600,
              }),
            );
            return;
          }
          res.writeHead(400);
          res.end('bad grant');
        });
        return;
      }

      if (url.pathname === '/v1.0/me/messages') {
        assert.equal(req.headers.authorization, 'Bearer ms_access_refreshed');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            value: [
              {
                subject: 'Vercel login verification',
                receivedDateTime: new Date().toISOString(),
                from: {
                  emailAddress: { name: 'Vercel Security', address: 'no-reply@vercel.com' },
                },
                bodyPreview: 'Your verification code is 774109',
                body: {
                  contentType: 'html',
                  content:
                    '<p>Your verification code is <b>774109</b>. Or <a href="https://vercel.com/confirm?token=outlook_magic_999">Confirm</a></p>',
                },
              },
            ],
          }),
        );
        return;
      }

      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => mockMs.listen(0, '127.0.0.1', () => resolve()));
    const msPort = (mockMs.address() as { port: number }).port;
    const msBase = `http://127.0.0.1:${msPort}`;

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-outlook-test-'));
    const prevMailDir = process.env.KUROKO_MAIL_DIR;
    delete process.env.KUROKO_MAIL_DIR;

    try {
      const tokenBundle = await runOutlookPkceOAuthFlow({
        clientId: 'mock-azure-client-id',
        tenant: 'common',
        authBaseUrl: `${msBase}/authorize`,
        tokenUrl: `${msBase}/token`,
        timeoutMs: 10_000,
        onAuthUrl: (authUrl, redirectUri) => {
          const u = new URL(authUrl);
          expectedChallenge = u.searchParams.get('code_challenge') ?? '';
          const state = u.searchParams.get('state') ?? '';
          void fetch(`${redirectUri}?code=ms_code_456&state=${encodeURIComponent(state)}`);
        },
      });
      assert.equal(tokenBundle.refresh_token, 'ms_refresh_token_1');

      const paths = getKurokoPaths(tmp);
      const vault = new EnvelopeVault(paths, 'memory');
      await vault.setSecret(
        'OUTLOOK_OAUTH_TOKENS',
        JSON.stringify({ ...tokenBundle, expires_at: Date.now() - 5_000 }),
      );

      const cfg = structuredClone(DEFAULT_CONFIG);
      cfg.mail.provider = 'outlook';
      cfg.mail.outlook.client_id = 'mock-azure-client-id';
      cfg.mail.outlook.token_url = `${msBase}/token`;
      cfg.mail.outlook.api_base_url = msBase;

      const connector = new MailOtpConnector();
      const res = await connector.execute(
        'fetch',
        { from: 'vercel.com', since: '10m' },
        { paths, config: cfg, policy: DEFAULT_POLICY, vault },
      );
      assert.equal(res.ok, true, res.error);
      assert.equal(refreshCount, 1);
      assert.ok(res.text?.includes('provider: outlook'));
      assert.ok(res.text?.includes('otp_code: 774109'));
      assert.ok(!res.text?.includes('outlook_magic_999'));

      const link = await resolveActivationLinkInternal({
        config: cfg,
        vault,
        from: 'vercel.com',
        since: '10m',
      });
      assert.equal(link.provider, 'outlook');
      assert.ok(link.url.includes('outlook_magic_999'));
      assert.equal(refreshCount, 1); // persisted refreshed token reused
    } finally {
      if (prevMailDir !== undefined) process.env.KUROKO_MAIL_DIR = prevMailDir;
      await new Promise<void>((resolve) => mockMs.close(() => resolve()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
