import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { DEFAULT_CONFIG, DEFAULT_POLICY, getKurokoPaths } from '@kuroko/core';
import { EnvelopeVault } from '@kuroko/vault';
import {
  ConnectorRegistry,
  DeclarativeYamlProxyConnector,
  extractOtpCode,
  isYamlProxyManifest,
  MailOtpConnector,
  senderMatchesDomain,
} from './index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..', '..', '..');

describe('@kuroko/connectors hardening, bundled catalog & edge cases', () => {
  it('validates all 8 bundled native YAML API plugins in recipes/plugins/', () => {
    const pluginsRoot = path.join(repoRoot, 'recipes', 'plugins');
    const catalog = JSON.parse(fs.readFileSync(path.join(pluginsRoot, 'catalog.json'), 'utf8')) as {
      plugins: Array<{ id: string; filename?: string; file?: string; kind?: string }>;
    };
    const yamlEntries = catalog.plugins
      .map((p) => ({ ...p, targetFile: p.filename ?? p.file ?? '' }))
      .filter((p) => p.targetFile.endsWith('.yaml'));
    assert.ok(yamlEntries.length >= 8, `Expected at least 8 YAML plugins, found ${yamlEntries.length}`);

    for (const entry of yamlEntries) {
      const fullPath = path.join(pluginsRoot, entry.targetFile);
      assert.ok(fs.existsSync(fullPath), `Missing bundled plugin file: ${entry.targetFile}`);
      const parsed = YAML.parse(fs.readFileSync(fullPath, 'utf8')) as unknown;
      assert.equal(isYamlProxyManifest(parsed), true, `Invalid YAML proxy manifest: ${entry.targetFile}`);
      if (!isYamlProxyManifest(parsed)) continue;

      assert.ok(parsed.base_url.startsWith('https://'), `${entry.targetFile} base_url must use HTTPS`);
      assert.ok(parsed.auth?.vault_key, `${entry.targetFile} must declare auth.vault_key`);
      assert.ok(parsed.actions.length >= 1, `${entry.targetFile} must define at least 1 action`);

      const conn = new DeclarativeYamlProxyConnector(parsed);
      const seenNames = new Set<string>();
      for (const act of conn.descriptor.actions) {
        assert.ok(!seenNames.has(act.name), `Duplicate action "${act.name}" in ${entry.targetFile}`);
        seenNames.add(act.name);
        assert.ok(act.risk === 'read' || act.risk === 'act');
      }
    }
  });

  it('blocks YAML proxy CRLF header injection, forbidden header override, missing keys, SSRF, and truncates >64KB responses', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-yaml-hard-'));
    const server = http.createServer((req, res) => {
      if (req.url === '/big') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('A'.repeat(90 * 1024));
        return;
      }
      if (req.url === '/hdr-check') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            apiKeyHeader: req.headers['x-custom-key'] ?? '',
            customParam: req.headers['x-trace'] ?? '',
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;

    try {
      const paths = getKurokoPaths(tmp);
      const vault = new EnvelopeVault(paths, 'file-key');
      const secretVal = ['hdr', 'secret', 'token', '5544332211'].join('_');
      await vault.setSecret('CUSTOM_API_KEY', secretVal);

      const allowLocalPolicy = structuredClone(DEFAULT_POLICY);
      allowLocalPolicy.browser.allow_hosts = [`127.0.0.1:${port}`];

      const conn = new DeclarativeYamlProxyConnector({
        name: 'hard-api',
        base_url: `http://127.0.0.1:${port}`,
        auth: { type: 'header', header_name: 'X-Custom-Key', prefix: 'Key ', vault_key: 'CUSTOM_API_KEY' },
        actions: [
          {
            name: 'hdr-check',
            risk: 'read',
            method: 'GET',
            path: '/hdr-check',
            summary: 'Check headers',
            params: [
              { name: 'X-Trace', in: 'header', required: false, description: 'Trace header' },
              { name: 'Authorization', in: 'header', required: false, description: 'Forbidden auth override' },
              { name: 'Host', in: 'header', required: false, description: 'Forbidden host override' },
            ],
          },
          { name: 'big', risk: 'read', method: 'GET', path: '/big', summary: 'Large response', params: [] },
        ],
      });

      const ctx = { paths, config: DEFAULT_CONFIG, policy: allowLocalPolicy, vault };

      // 1. Forbidden header override rejected
      const badAuthHdr = await conn.execute('hdr-check', { Authorization: 'Bearer spoofed' }, ctx);
      assert.equal(badAuthHdr.ok, false);
      assert.ok(badAuthHdr.error?.includes('forbidden'));

      const badHostHdr = await conn.execute('hdr-check', { Host: 'evil.com' }, ctx);
      assert.equal(badHostHdr.ok, false);
      assert.ok(badHostHdr.error?.includes('forbidden'));

      // 2. CRLF header injection rejected
      const crlf = await conn.execute('hdr-check', { 'X-Trace': 'ok\r\nX-Injected: pwned' }, ctx);
      assert.equal(crlf.ok, false);
      assert.ok(crlf.error?.includes('CR/LF'));

      // 3. Valid custom header auth injects prefix + redacts echoed secret
      const okHdr = await conn.execute('hdr-check', { 'X-Trace': 'trace-123' }, ctx);
      assert.equal(okHdr.ok, true, okHdr.error);
      assert.ok(okHdr.text?.includes('trace-123'));
      assert.ok(!okHdr.text?.includes(secretVal), 'Header auth secret echoed unredacted!');

      // 4. Oversized >64KB response truncated safely
      const bigRes = await conn.execute('big', {}, ctx);
      assert.equal(bigRes.ok, true);
      assert.equal((bigRes.data as { truncated?: boolean }).truncated, true);
      assert.ok(bigRes.text?.includes('truncated to 64KB'));

      // 5. Outbound SSRF blocked when policy does NOT allow localhost
      const ssrfBlocked = await conn.execute('hdr-check', {}, { ...ctx, policy: DEFAULT_POLICY });
      assert.equal(ssrfBlocked.ok, false);
      assert.ok(ssrfBlocked.error?.toLowerCase().includes('private') || ssrfBlocked.error?.toLowerCase().includes('blocked'));

      // 6. Missing vault secret fails cleanly
      await vault.deleteSecret('CUSTOM_API_KEY');
      const missingKey = await conn.execute('hdr-check', {}, ctx);
      assert.equal(missingKey.ok, false);
      assert.ok(missingKey.error?.includes('not found'));
    } finally {
      server.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('hardens kuroko-exec-v1 against timeouts, stderr secret leaks, undeclared key access, and malformed JSON', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-exec-hard-'));
    try {
      const paths = getKurokoPaths(tmp);
      const vault = new EnvelopeVault(paths, 'file-key');
      const allowedSecret = ['exec', 'allowed', 'secret', '11223344'].join('_');
      const forbiddenSecret = ['exec', 'forbidden', 'secret', '99887766'].join('_');
      await vault.setSecret('ALLOWED_KEY', allowedSecret);
      await vault.setSecret('FORBIDDEN_KEY', forbiddenSecret);

      const pluginDir = path.join(paths.pluginsDir, 'hard-exec');
      fs.mkdirSync(pluginDir, { recursive: true });
      fs.writeFileSync(
        path.join(pluginDir, 'manifest.yaml'),
        `type: exec
name: hard-exec
version: 0.2.0
summary: Hardening test exec plugin
command:
  - $NODE
  - ./handler.mjs
timeout_ms: 400
vault_keys:
  - ALLOWED_KEY
actions:
  - name: check-isolation
    risk: read
    summary: Verify only ALLOWED_KEY is passed
  - name: leak-stderr
    risk: read
    summary: Fail while printing secret to stderr
  - name: hang
    risk: read
    summary: Sleep past timeout_ms
  - name: bad-json
    risk: read
    summary: Print malformed JSON
`,
        'utf8',
      );
      fs.writeFileSync(
        path.join(pluginDir, 'handler.mjs'),
        `let raw = '';
for await (const c of process.stdin) raw += c;
const req = JSON.parse(raw);
if (req.action === 'check-isolation') {
  const keys = Object.keys(req.secrets || {});
  process.stdout.write(JSON.stringify({ ok: true, text: 'KEYS=' + keys.join(','), data: { hasForbidden: Boolean(req.secrets?.FORBIDDEN_KEY) } }));
} else if (req.action === 'leak-stderr') {
  process.stderr.write('CRASH_SECRET=' + (req.secrets?.ALLOWED_KEY || ''));
  process.exit(2);
} else if (req.action === 'hang') {
  setTimeout(() => process.stdout.write('{}'), 10000);
} else if (req.action === 'bad-json') {
  process.stdout.write('PLAIN_TEXT_FALLBACK=' + (req.secrets?.ALLOWED_KEY || ''));
}
`,
        'utf8',
      );

      const registry = new ConnectorRegistry(paths);
      const conn = registry.getConnector('hard-exec');
      assert.ok(conn);
      const ctx = { paths, config: DEFAULT_CONFIG, policy: DEFAULT_POLICY, vault };

      // 1. Undeclared Vault key is NEVER passed
      const iso = await conn.execute('check-isolation', {}, ctx);
      assert.equal(iso.ok, true, iso.error);
      assert.ok(iso.text?.includes('KEYS=ALLOWED_KEY'));
      assert.equal((iso.data as { hasForbidden?: boolean }).hasForbidden, false);

      // 2. Non-zero exit stderr containing secret MUST be redacted
      const leak = await conn.execute('leak-stderr', {}, ctx);
      assert.equal(leak.ok, false);
      assert.ok(!leak.error?.includes(allowedSecret), 'Exec plugin stderr leaked plaintext secret!');

      // 3. Timeout kills hung child cleanly (either rejects or returns ok:false)
      await assert.rejects(() => conn.execute('hang', {}, ctx), /timed out/i);

      // 4. Plain-text non-JSON stdout fallback still redacts secrets and marks untrusted
      const plainFallback = await conn.execute('bad-json', {}, ctx);
      assert.equal(plainFallback.ok, true);
      assert.equal(plainFallback.untrusted, true);
      assert.ok(!plainFallback.text?.includes(allowedSecret), 'Plain-text stdout fallback leaked secret!');
      assert.ok(plainFallback.text?.includes('[REDACTED]'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 6, retryDelay: 100 });
    }
  });

  it('enforces MailOtp sender anti-spoofing, --since window, Chinese OTP extraction, and registry path-traversal guards', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-mail-reg-'));
    const prevMailDir = process.env.KUROKO_MAIL_DIR;
    try {
      // Sender domain anti-spoofing
      assert.equal(senderMatchesDomain('noreply@github.com', 'github.com'), true);
      assert.equal(senderMatchesDomain('Alerts <notify@mail.github.com>', 'github.com'), true);
      assert.equal(senderMatchesDomain('phish@evil-github.com', 'github.com'), false);
      assert.equal(senderMatchesDomain('phish@github.com.evil.com', 'github.com'), false);

      // OTP extraction (Chinese + avoiding year false positive)
      assert.equal(extractOtpCode('您的登录验证码：849201，5分钟内有效。'), '849201');
      assert.equal(extractOtpCode('Copyright 2026 Acme Corp. No code here.'), undefined);

      // MailOtp --since window & invalid --from domain rejection
      const mailDir = path.join(tmp, 'mail');
      fs.mkdirSync(mailDir, { recursive: true });
      const oldDate = new Date(Date.now() - 2 * 3_600_000).toUTCString();
      fs.writeFileSync(
        path.join(mailDir, 'old.eml'),
        `From: noreply@example.org\r\nSubject: Old Code\r\nDate: ${oldDate}\r\n\r\nYour verification code is 111222\r\n`,
        'utf8',
      );
      process.env.KUROKO_MAIL_DIR = mailDir;

      const paths = getKurokoPaths(tmp);
      const vault = new EnvelopeVault(paths, 'file-key');
      const mailConn = new MailOtpConnector();
      const ctx = { paths, config: DEFAULT_CONFIG, policy: DEFAULT_POLICY, vault };

      const expired = await mailConn.execute('fetch', { from: 'example.org', since: '5m' }, ctx);
      assert.equal(expired.ok, false);

      const inWindow = await mailConn.execute('fetch', { from: 'example.org', since: '4h' }, ctx);
      assert.equal(inWindow.ok, true, inWindow.error);
      assert.equal((inWindow.data as { code?: string }).code, '111222');

      const badDomain = await mailConn.execute('fetch', { from: '../etc' }, ctx);
      assert.equal(badDomain.ok, false);

      // Registry scaffolding, listing, deletion, and path-traversal / builtin-override guards
      const reg = new ConnectorRegistry(paths);
      const yml = reg.scaffoldPlugin('acme-api', 'yaml');
      assert.equal(yml.connectorName, 'acme-api');
      const exe = reg.scaffoldPlugin('acme-exec', 'exec');
      assert.equal(exe.connectorName, 'acme-exec');

      const files = reg.listPluginFiles();
      assert.ok(files.some((f) => f.connectorName === 'acme-api' && f.kind === 'yaml-proxy'));
      assert.ok(files.some((f) => f.connectorName === 'acme-exec' && f.kind === 'exec'));

      assert.throws(() => reg.scaffoldPlugin('mail-otp', 'yaml'));
      assert.throws(() => reg.saveYamlPlugin('../escape.yaml', 'name: evil\nbase_url: https://x.com\nactions: []'));
      assert.equal(reg.deleteYamlPlugin('acme-api.yaml').deleted, true);
    } finally {
      if (prevMailDir === undefined) delete process.env.KUROKO_MAIL_DIR;
      else process.env.KUROKO_MAIL_DIR = prevMailDir;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
