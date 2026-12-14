import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { promisify } from 'node:util';
import YAML from 'yaml';
import {
  DEFAULT_CONFIG,
  DEFAULT_POLICY,
  ensureKurokoDirs,
  getKurokoPaths,
} from '@kuroko/core';
import { EnvelopeVault, generateTotpCode } from '@kuroko/vault';
import { detectBrowserExecutable, KurokoDaemonServer } from './index.js';

const execFileAsync = promisify(execFile);
const CLI_BIN = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../cli/dist/bin.js',
);

const MOCK_DOM_SECRET = ['re', 'test', '9f8e7d6c5b4a3210abcdef1234567890'].join('_');
const MOCK_CLIP_ASYNC_SECRET = ['sk', 'live', 'asyncClipCapture9876543210zyxwvut'].join('_');
const MOCK_CLIP_EXEC_SECRET = ['ghp', 'LegacyExecCmdCopy1234567890abcdef123456'].join('_');

function startMockConsoleServer(): Promise<{ server: http.Server; baseUrl: string; port: number }> {
  const server = http.createServer((req, res) => {
    const url = req.url ?? '/';

    if (url === '/docs-article') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>kuroko Runtime Architecture</title></head>
<body>
  <nav><a href="/home">Nav Home</a></nav>
  <main>
    <article>
      <h1>Authenticated AI-Native Browser</h1>
      <p>Atomic batch execution reduces round-trips and saves context tokens.</p>
      <p>Accidental leak in docs: ${MOCK_DOM_SECRET}</p>
      <ul>
        <li>Per-Tab Session Leases</li>
        <li>WebMCP Bridge</li>
      </ul>
    </article>
  </main>
</body>
</html>`);
      return;
    }

    if (url === '/api-keys') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Mock Mail API Console</title></head>
<body>
  <h1>API Keys</h1>
  <label for="key-name">Key Name</label>
  <input id="key-name" aria-label="Key Name" type="text" />
  <label for="perm">Permission</label>
  <select id="perm" aria-label="Permission">
    <option value="full">Full access</option>
    <option value="sending">Sending access</option>
  </select>
  <button id="create-btn" type="button">Create API Key</button>

  <section id="result" style="display:none">
    <h2>Your new API key</h2>
    <input id="key-output" aria-label="Generated API Key" type="text" readonly value="" />
    <div id="masked-row">
      <span>Stripe Secret: ••••••••••••</span>
      <button id="copy-async-btn" type="button">Copy Async Secret</button>
    </div>
    <div id="legacy-row">
      <span>Legacy Token: ••••••••••••</span>
      <button id="copy-exec-btn" type="button">Copy Legacy Secret</button>
    </div>
  </section>

  <script>
    document.getElementById('create-btn').addEventListener('click', () => {
      const name = document.getElementById('key-name').value;
      const perm = document.getElementById('perm').value;
      if (!name || perm !== 'sending') return;
      document.getElementById('key-output').value = ${JSON.stringify(MOCK_DOM_SECRET)};
      document.getElementById('result').style.display = 'block';
    });

    document.getElementById('copy-async-btn').addEventListener('click', () => {
      setTimeout(() => {
        navigator.clipboard.writeText(${JSON.stringify(MOCK_CLIP_ASYNC_SECRET)});
      }, 150);
    });

    document.getElementById('copy-exec-btn').addEventListener('click', () => {
      const handler = (e) => {
        e.preventDefault();
        e.clipboardData.setData('text/plain', ${JSON.stringify(MOCK_CLIP_EXEC_SECRET)});
      };
      document.addEventListener('copy', handler, { once: true });
      document.execCommand('copy');
    });
  </script>
</body>
</html>`);
      return;
    }

    if (url === '/signup') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Create Sandbox Account</title></head>
<body>
  <h1>Sign Up</h1>
  <input id="email" aria-label="Email" type="email" />
  <input id="password" aria-label="Password" type="password" />
  <button id="submit-signup" type="button">Register</button>
  <div id="signup-status"></div>
  <script>
    document.getElementById('submit-signup').addEventListener('click', () => {
      const pw = document.getElementById('password').value;
      document.getElementById('signup-status').textContent = 'REGISTERED_PW_LEN=' + pw.length;
    });
  </script>
</body>
</html>`);
      return;
    }

    if (url === '/redirect-blocked') {
      res.writeHead(302, { Location: 'https://github.com/settings/tokens' });
      res.end();
      return;
    }

    if (url === '/captcha') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Just a moment...</title></head>
<body>
  <h1>Verify you are human</h1>
  <p>Checking your browser before accessing the site.</p>
</body>
</html>`);
      return;
    }

    if (url === '/oauth/authorize') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Authorize Application</title></head>
<body>
  <h1>Authorize Demo App</h1>
  <ul>
    <li>Read your email address</li>
    <li>View your basic profile information</li>
  </ul>
  <button type="button">Allow Access</button>
</body>
</html>`);
      return;
    }

    if (url.startsWith('/activate?')) {
      const parsed = new URL(url, 'http://127.0.0.1');
      const ok = parsed.searchParams.get('token') === 'secret_magic_token_999';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Activation Result</title></head>
<body>
  <h1>${ok ? 'ACCOUNT_ACTIVATED=YES' : 'INVALID_TOKEN'}</h1>
</body>
</html>`);
      return;
    }

    if (url === '/iframe-shadow') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Shadow and Iframe Lab</title></head>
<body>
  <h1>Main Frame</h1>
  <div id="shadow-host"></div>
  <div id="shadow-status"></div>
  <iframe id="child-frame" src="/iframe-inner" width="420" height="220" style="border:1px solid #ccc;margin-top:12px;"></iframe>
  <script>
    const host = document.getElementById('shadow-host');
    const root = host.attachShadow({ mode: 'open' });
    root.innerHTML = '<button id="sh-btn" type="button">Shadow Action</button>';
    root.getElementById('sh-btn').addEventListener('click', () => {
      document.getElementById('shadow-status').textContent = 'SHADOW_CLICKED=YES';
    });
  </script>
</body>
</html>`);
      return;
    }

    if (url === '/iframe-inner') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Inner Frame</title></head>
<body>
  <input id="f-inp" aria-label="Iframe Input" type="text" />
  <button id="f-btn" type="button">Iframe Submit</button>
  <div id="f-out"></div>
  <script>
    document.getElementById('f-btn').addEventListener('click', () => {
      document.getElementById('f-out').textContent = 'IFRAME_VAL=' + document.getElementById('f-inp').value;
    });
  </script>
</body>
</html>`);
      return;
    }

    if (url === '/totp-check') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>TOTP Challenge</title></head>
<body>
  <h1>Confirm Authenticator</h1>
  <input id="otp" aria-label="TOTP Code" type="text" />
  <button id="otp-btn" type="button">Verify TOTP</button>
  <div id="otp-out"></div>
  <script>
    document.getElementById('otp-btn').addEventListener('click', async () => {
      const code = document.getElementById('otp').value;
      const r = await fetch('/api/verify-totp?code=' + encodeURIComponent(code));
      const j = await r.json();
      document.getElementById('otp-out').textContent = j.ok ? 'TOTP_VERIFIED=YES' : 'TOTP_VERIFIED=NO';
    });
  </script>
</body>
</html>`);
      return;
    }

    if (url.startsWith('/api/verify-totp')) {
      const parsed = new URL(url, 'http://127.0.0.1');
      const code = parsed.searchParams.get('code') ?? '';
      const validNow = generateTotpCode('JBSWY3DPEHPK3PXP', Date.now()).code;
      const validPrev = generateTotpCode('JBSWY3DPEHPK3PXP', Date.now() - 30_000).code;
      const ok = code === validNow || code === validPrev;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok }));
      return;
    }

    if (url === '/files-and-net') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Files and Network</title></head>
<body>
  <input id="file-inp" aria-label="Attachment Upload" type="file" />
  <div id="file-out"></div>
  <a id="dl-link" href="/download-cred" download="gcp-sa-key.json">Download Service Account</a>
  <script>
    document.getElementById('file-inp').addEventListener('change', (e) => {
      const f = e.target.files && e.target.files[0];
      document.getElementById('file-out').textContent = f ? ('UPLOADED_FILE=' + f.name) : '';
    });
    fetch('/api/net-ping?token=net_secret_888').catch(() => {});
    fetch('/api/net-missing').catch(() => {});
  </script>
</body>
</html>`);
      return;
    }

    if (url.startsWith('/api/net-ping')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (url === '/download-cred') {
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Content-Disposition': 'attachment; filename="gcp-sa-key.json"',
      });
      res.end(JSON.stringify({ type: 'service_account', private_key: 'DOWNLOAD_CRED_SECRET_XYZ99887766' }));
      return;
    }

    if (url === '/watch-demo') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Watch Stream Interactive Demo</title></head>
<body style="margin:0;padding:0;background:#111;color:#fff;">
  <button id="watch-btn" style="position:fixed;left:40px;top:40px;width:220px;height:80px;font-size:20px;">Human Solve Button</button>
  <div id="watch-out" style="position:fixed;left:40px;top:150px;">WATCH_CLICK_COUNT=0</div>
  <script>
    let count = 0;
    document.getElementById('watch-btn').addEventListener('click', () => {
      count += 1;
      document.getElementById('watch-out').textContent = 'WATCH_CLICK_COUNT=' + count;
    });
  </script>
</body>
</html>`);
      return;
    }

    if (url === '/handoff-verify') {
      const cookieHeader = String(req.headers.cookie ?? '');
      const hasValidSession =
        cookieHeader.includes('session_id=handoff_cookie_ok_777') &&
        !cookieHeader.includes('evil_other');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Handoff Verified Console</title></head>
<body>
  <div id="cookie-info">COOKIE_AUTH=${hasValidSession ? 'VERIFIED' : 'FAILED'}</div>
  <div id="ls-info"></div>
  <script>
    document.getElementById('ls-info').textContent = 'LS_STATE=' + (window.localStorage.getItem('auth_state') || 'MISSING');
  </script>
</body>
</html>`);
      return;
    }

    if (url === '/captcha-autoclear') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><title>Challenge</title></head>
<body>
  <h1 id="msg">Verify you are human</h1>
  <script>
    setTimeout(() => {
      document.title = 'Dashboard Ready';
      document.getElementById('msg').textContent = 'WELCOME_BACK_HUMAN_PASSED';
    }, 550);
  </script>
</body>
</html>`);
      return;
    }

    if (url === '/proxy-api/ping' && req.method === 'GET') {
      const auth = String(req.headers.authorization ?? '');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: auth === `Bearer ${MOCK_DOM_SECRET}`, echo: auth }));
      return;
    }

    if (url === '/proxy-api/action' && req.method === 'POST') {
      const auth = String(req.headers.authorization ?? '');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ acted: auth === `Bearer ${MOCK_DOM_SECRET}` }));
      return;
    }

    if (url === '/plugin-remote.yaml' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/yaml; charset=utf-8' });
      res.end(`name: remote-demo
version: 1.0.0
summary: Remote imported demo plugin
base_url: https://api.example.com
auth:
  type: bearer
  vault_key: REMOTE_DEMO_KEY
actions:
  - name: status
    risk: read
    method: GET
    path: /v1/status
    summary: Check status
    params: []
`);
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as { port: number };
      resolve({ server, port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function runKuroko(
  args: string[],
  env: NodeJS.ProcessEnv,
  cwd: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const res = await execFileAsync(process.execPath, [CLI_BIN, ...args], {
      cwd,
      env,
      timeout: 30_000,
    });
    return { code: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

describe('kuroko end-to-end (Real Chrome CDP + Daemon + CLI + Vault + Redactor)', () => {
  it('completes zero-plaintext API key lifecycle, blind fill, clipboard capture, policy blocks, and kuroko run', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-e2e-'));
    const homeDir = path.join(tmp, 'kuroko-home');
    const workDir = path.join(tmp, 'project');
    fs.mkdirSync(workDir, { recursive: true });

    const paths = getKurokoPaths(homeDir);
    ensureKurokoDirs(paths);

    // Check if host browser is available
    const browser = detectBrowserExecutable(paths, DEFAULT_CONFIG);
    if (!browser) {
      fs.rmSync(tmp, { recursive: true, force: true });
      return;
    }

    const { server, baseUrl, port } = await startMockConsoleServer();

    // Configure headless mode for clean non-intrusive automated testing, and allow local mock server port
    const mailDir = path.join(tmp, 'mail-drop');
    fs.mkdirSync(mailDir, { recursive: true });
    fs.writeFileSync(
      path.join(mailDir, 'activate.eml'),
      [
        'From: Mock Platform <noreply@mockmail.test>',
        'Subject: Activate your account',
        `Date: ${new Date().toUTCString()}`,
        '',
        `Activate here: ${baseUrl}/activate?token=secret_magic_token_999`,
      ].join('\r\n'),
      'utf8',
    );

    const testConfig = structuredClone(DEFAULT_CONFIG);
    testConfig.browser.mode = 'headless';
    testConfig.vault.provider = 'file-key';
    testConfig.mail.provider = 'local-dir';
    testConfig.mail.local_dir = mailDir;
    fs.writeFileSync(paths.configFile, YAML.stringify(testConfig), 'utf8');

    const testPolicy = structuredClone(DEFAULT_POLICY);
    testPolicy.browser.allow_hosts = [`127.0.0.1:${port}`];
    testPolicy.browser.oauth_url_patterns = [
      ...DEFAULT_POLICY.browser.oauth_url_patterns,
      `127.0.0.1:${port}/oauth/authorize`,
    ];
    fs.writeFileSync(paths.policyFile, YAML.stringify(testPolicy), 'utf8');

    const vault = new EnvelopeVault(paths, 'file-key');
    const daemon = new KurokoDaemonServer(paths, vault);
    await daemon.start();

    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KUROKO_HOME: homeDir,
      KUROKO_VAULT_PROVIDER: 'file-key',
    };
    const adminEnv: NodeJS.ProcessEnv = {
      ...env,
      KUROKO_ADMIN_TOKEN: daemon.getControlToken(),
    };

    try {
      // 0. Legacy removed browser CLI subcommands return crisp v1.0 migration hints
      const legacyOpen = await runKuroko(['browser', 'open', `${baseUrl}/api-keys`], env, workDir);
      assert.notEqual(legacyOpen.code, 0);
      assert.ok(legacyOpen.stderr.includes('kuroko session'), legacyOpen.stderr);
      const legacyClick = await runKuroko(['act', 'browser-click', '@e1'], env, workDir);
      assert.notEqual(legacyClick.code, 0);
      assert.ok(legacyClick.stderr.includes('kuroko exec'), legacyClick.stderr);

      // 0b. Fast Markdown Reader (`kuroko read <url> --format markdown`) extracts clean Markdown & redacts secrets!
      const fastRead = await runKuroko(['read', `${baseUrl}/docs-article`, '--format', 'markdown'], env, workDir);
      assert.equal(fastRead.code, 0, fastRead.stderr);
      assert.ok(fastRead.stdout.includes('Authenticated AI-Native Browser'), fastRead.stdout);
      assert.ok(fastRead.stdout.includes('Per-Tab Session Leases'), fastRead.stdout);
      assert.ok(!fastRead.stdout.includes(MOCK_DOM_SECRET), 'kuroko read leaked plaintext secret in Markdown!');
      assert.ok(fastRead.stdout.includes('[REDACTED'), fastRead.stdout);

      // 1. Open Per-Tab Session Lease & verify private --remote-debugging-pipe (zero TCP port / no DevToolsActivePort)
      const openRes = await runKuroko(['session', 'open', `${baseUrl}/api-keys`, '--json'], env, workDir);
      assert.equal(openRes.code, 0, openRes.stderr);
      const openJson = JSON.parse(openRes.stdout) as {
        status: string;
        meta: { lease_id: string; snap_id: string };
        data: { untrusted_content: string };
      };
      assert.equal(openJson.status, 'READY');
      const leaseId = openJson.meta.lease_id;
      const snapId1 = openJson.meta.snap_id;
      assert.ok(leaseId.startsWith('sess_'), leaseId);

      const devToolsPortFile = path.join(paths.profilesDir, 'sandbox', 'DevToolsActivePort');
      assert.equal(
        fs.existsSync(devToolsPortFile),
        false,
        `Unexpected DevToolsActivePort file found at ${devToolsPortFile} — CDP TCP port should not be exposed!`,
      );
      const daemonStatus = await runKuroko(['daemon', 'status'], env, workDir);
      assert.equal(daemonStatus.code, 0, daemonStatus.stderr);
      assert.ok(daemonStatus.stdout.includes('cdp=pipe(private)'), daemonStatus.stdout);

      const listLeases = await runKuroko(['session', 'list'], env, workDir);
      assert.equal(listLeases.code, 0, listLeases.stderr);
      assert.ok(listLeases.stdout.includes(leaseId), listLeases.stdout);

      const content1 = openJson.data.untrusted_content;
      assert.ok(content1.includes('BEGIN UNTRUSTED EXTERNAL CONTENT'));

      const nameRef = /(@e\d+)\s+\[textbox[^\]]*\]\s+"Key Name"/.exec(content1)?.[1];
      const permRef = /(@e\d+)\s+\[combobox[^\]]*\]\s+"Permission"/.exec(content1)?.[1];
      const createRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Create API Key"/.exec(content1)?.[1];
      assert.ok(nameRef && permRef && createRef, `Missing expected refs in snapshot:\n${content1}`);

      // 2. Anti-blind-approval check inside `kuroko exec`: mismatched expect MUST short-circuit & fail!
      const badClick = await runKuroko(
        [
          'exec',
          leaseId,
          '--snap',
          snapId1,
          '--plan',
          JSON.stringify([{ op: 'click', ref: createRef, expect: 'Delete Everything' }]),
        ],
        env,
        workDir,
      );
      assert.notEqual(badClick.code, 0);
      assert.ok(badClick.stderr.includes('Element assertion failed'), badClick.stderr);

      // 3. Atomic 3-step `kuroko exec` plan (type + select + click) returning compact Delta (--return diff)
      //    AND Snapshot Shield MUST redact MOCK_DOM_SECRET!
      const batchCreate = await runKuroko(
        [
          'exec',
          leaseId,
          '--snap',
          snapId1,
          '--return',
          'diff',
          '--json',
          '--plan',
          JSON.stringify([
            { op: 'type', ref: nameRef, text: 'my-test-key' },
            { op: 'select', ref: permRef, value: 'Sending access' },
            { op: 'click', ref: createRef, expect: 'Create API Key' },
          ]),
        ],
        env,
        workDir,
      );
      assert.equal(batchCreate.code, 0, batchCreate.stderr);
      assert.ok(!batchCreate.stdout.includes(MOCK_DOM_SECRET), 'Plaintext API key leaked into exec delta!');
      const batchJson = JSON.parse(batchCreate.stdout) as {
        ok: boolean;
        meta: { snap_id: string; completed_steps: number; redacted_count: number };
        data: { delta?: { mode: string; changed: boolean }; untrusted_content: string };
      };
      assert.equal(batchJson.ok, true);
      assert.equal(batchJson.meta.completed_steps, 3);
      assert.equal(batchJson.data.delta?.mode, 'diff');
      assert.equal(batchJson.data.delta?.changed, true);
      assert.ok(batchJson.meta.redacted_count >= 1);
      assert.ok(batchJson.data.untrusted_content.includes('[REDACTED_SECRET'));

      // Stale snapId1 MUST now be rejected!
      const staleExec = await runKuroko(
        ['exec', leaseId, '--snap', snapId1, '--plan', JSON.stringify([{ op: 'click', ref: createRef }])],
        env,
        workDir,
      );
      assert.notEqual(staleExec.code, 0);
      assert.ok(staleExec.stderr.includes('Snapshot drifted'), staleExec.stderr);

      // Full snapshot on lease to read all newly visible refs
      const snap2 = await runKuroko(['session', 'snap', leaseId, '--full', '--json'], env, workDir);
      assert.equal(snap2.code, 0, snap2.stderr);
      assert.ok(!snap2.stdout.includes(MOCK_DOM_SECRET));
      const snap2Json = JSON.parse(snap2.stdout) as {
        meta: { snap_id: string; redacted_count: number };
        data: { untrusted_content: string };
      };
      const content2 = snap2Json.data.untrusted_content;
      const keyBoxRef = /(@e\d+)\s+\[textbox readonly[^\]]*\]\s+"Generated API Key"/.exec(content2)?.[1];
      const asyncCopyRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Copy Async Secret"/.exec(content2)?.[1];
      const execCopyRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Copy Legacy Secret"/.exec(content2)?.[1];
      assert.ok(keyBoxRef && asyncCopyRef && execCopyRef, `Missing secret refs:\n${content2}`);

      // 4. Atomic Blind Capture in ONE `kuroko exec` batch: DOM read + Async Clipboard + Legacy execCommand('copy')!
      const batchCap = await runKuroko(
        [
          'exec',
          leaseId,
          '--snap',
          snap2Json.meta.snap_id,
          '--return',
          'none',
          '--json',
          '--plan',
          JSON.stringify([
            { op: 'capture', fromRef: keyBoxRef, as: 'RESEND_API_KEY' },
            { op: 'capture', clickCopyRef: asyncCopyRef, as: 'STRIPE_KEY' },
            { op: 'capture', clickCopyRef: execCopyRef, as: 'GH_TOKEN' },
          ]),
        ],
        env,
        workDir,
      );
      assert.equal(batchCap.code, 0, batchCap.stderr);
      assert.ok(!batchCap.stdout.includes(MOCK_DOM_SECRET));
      assert.ok(!batchCap.stdout.includes(MOCK_CLIP_ASYNC_SECRET));
      assert.ok(!batchCap.stdout.includes(MOCK_CLIP_EXEC_SECRET));
      assert.equal(await vault.getSecretInternal('RESEND_API_KEY'), MOCK_DOM_SECRET);
      assert.equal(await vault.getSecretInternal('STRIPE_KEY'), MOCK_CLIP_ASYNC_SECRET);
      assert.equal(await vault.getSecretInternal('GH_TOKEN'), MOCK_CLIP_EXEC_SECRET);

      // 5. Blind Consumption: kuroko run --with injects secret AND redacts raw, base64, base64+LF, base64url & hex!
      const testScript = path.join(workDir, 'verify-secret.mjs');
      fs.writeFileSync(
        testScript,
        `
const k = process.env.RESEND_API_KEY || '';
console.log('LEN=' + k.length);
console.log('ACCIDENTAL_RAW=' + k);
console.log('ACCIDENTAL_B64=' + Buffer.from(k).toString('base64'));
console.log('ACCIDENTAL_B64_LF=' + Buffer.from(k + '\\n').toString('base64'));
console.log('ACCIDENTAL_B64URL=' + Buffer.from(k).toString('base64url'));
console.log('ACCIDENTAL_HEX=' + Buffer.from(k).toString('hex'));
`,
        'utf8',
      );
      const runRes = await runKuroko(
        ['run', '--with', 'RESEND_API_KEY', '--', process.execPath, testScript],
        env,
        workDir,
      );
      assert.equal(runRes.code, 0, runRes.stderr);
      assert.ok(runRes.stdout.includes(`LEN=${MOCK_DOM_SECRET.length}`));
      assert.ok(!runRes.stdout.includes(MOCK_DOM_SECRET), 'Raw secret leaked from kuroko run!');
      assert.ok(!runRes.stdout.includes(Buffer.from(MOCK_DOM_SECRET).toString('base64')));
      assert.ok(!runRes.stdout.includes(Buffer.from(`${MOCK_DOM_SECRET}\n`).toString('base64')));
      assert.ok(!runRes.stdout.includes(Buffer.from(MOCK_DOM_SECRET).toString('base64url')));
      assert.ok(!runRes.stdout.includes(Buffer.from(MOCK_DOM_SECRET).toString('hex')));
      assert.ok(runRes.stdout.includes('[REDACTED]'));

      // Denylisted exfil commands blocked by kuroko run
      const deniedRun = await runKuroko(['run', '--with', 'RESEND_API_KEY', '--', 'base64'], env, workDir);
      assert.notEqual(deniedRun.code, 0);
      assert.ok(deniedRun.stderr.includes('BLOCKED_BY_POLICY'), deniedRun.stderr);

      // 6. env-write blocked without .gitignore, allowed with .gitignore
      const envBlocked = await runKuroko(['act', 'env-write', '--key', 'RESEND_API_KEY', '--file', '.env'], env, workDir);
      assert.notEqual(envBlocked.code, 0);
      fs.writeFileSync(path.join(workDir, '.gitignore'), '.env\n', 'utf8');
      const envOk = await runKuroko(['act', 'env-write', '--key', 'RESEND_API_KEY', '--file', '.env'], env, workDir);
      assert.equal(envOk.code, 0, envOk.stderr);
      assert.ok(!envOk.stdout.includes(MOCK_DOM_SECRET));
      assert.ok(fs.readFileSync(path.join(workDir, '.env'), 'utf8').includes(`RESEND_API_KEY=${MOCK_DOM_SECRET}`));

      // 7. Blind Fill on /signup via `exec`: Domain Binding blocks cross-domain & unbound fills, allows matching host!
      const openSignup = await runKuroko(
        ['exec', leaseId, '--return', 'full', '--json', '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/signup` }])],
        env,
        workDir,
      );
      assert.equal(openSignup.code, 0, openSignup.stderr);
      const signupJson = JSON.parse(openSignup.stdout) as {
        meta: { snap_id: string };
        data: { untrusted_content: string };
      };
      const emailRef = /(@e\d+)\s+\[textbox[^\]]*\]\s+"Email"/.exec(signupJson.data.untrusted_content)?.[1];
      const pwRef = /(@e\d+)\s+\[textbox[^\]]*\]\s+"Password"/.exec(signupJson.data.untrusted_content)?.[1];
      const regRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Register"/.exec(signupJson.data.untrusted_content)?.[1];
      assert.ok(emailRef && pwRef && regRef);

      // Cross-domain --site example.com on 127.0.0.1:<port> MUST be blocked!
      const crossDomainFill = await runKuroko(
        [
          'exec',
          leaseId,
          '--snap',
          signupJson.meta.snap_id,
          '--plan',
          JSON.stringify([{ op: 'fill_secret', ref: pwRef, site: 'example.com', field: 'password', createIfMissing: true }]),
        ],
        env,
        workDir,
      );
      assert.notEqual(crossDomainFill.code, 0);
      assert.ok(crossDomainFill.stderr.includes('BLOCKED_BY_POLICY'), crossDomainFill.stderr);

      // Unbound vault secret MUST be blocked!
      await vault.setSecret('UNBOUND_GLOBAL_SECRET', ['unbound', 'secret', 'value', '998877'].join('_'));
      const unboundFill = await runKuroko(
        [
          'exec',
          leaseId,
          '--plan',
          JSON.stringify([{ op: 'fill_secret', ref: pwRef, key: 'UNBOUND_GLOBAL_SECRET' }]),
        ],
        env,
        workDir,
      );
      assert.notEqual(unboundFill.code, 0);
      assert.ok(unboundFill.stderr.includes('BLOCKED_BY_POLICY'), unboundFill.stderr);

      // Matching site binding via atomic `fill_form` (plain email + blind-filled password + submit!)
      const localHostSite = `127.0.0.1:${port}`;
      const fillFormRes = await runKuroko(
        [
          'exec',
          leaseId,
          '--return',
          'full',
          '--plan',
          JSON.stringify([
            {
              op: 'fill_form',
              fields: {
                [emailRef]: 'sandbox@kuroko.dev',
                [pwRef]: { site: localHostSite, field: 'password', createIfMissing: true },
              },
              submitRef: regRef,
              submitExpect: 'Register',
            },
          ]),
        ],
        env,
        workDir,
      );
      assert.equal(fillFormRes.code, 0, fillFormRes.stderr);
      const storedPw = await vault.getSecretInternal(`site:127.0.0.1_${port}:password`);
      assert.ok(storedPw && storedPw.length === 24);
      assert.ok(!fillFormRes.stdout.includes(storedPw), 'Generated password leaked to stdout!');
      assert.ok(fillFormRes.stdout.includes('REGISTERED_PW_LEN=24'), fillFormRes.stdout);

      // 8. Policy blocks HTTP 302 redirect to blocked domain (github.com/settings/tokens)
      const redirRes = await runKuroko(
        ['exec', leaseId, '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/redirect-blocked` }])],
        env,
        workDir,
      );
      assert.notEqual(redirRes.code, 0);
      assert.ok(redirRes.stderr.includes('BLOCKED_BY_POLICY'), redirRes.stderr);

      // 9. CAPTCHA detection -> HUMAN_ACTION_REQUIRED (short-circuits plan immediately!)
      const capExec = await runKuroko(
        ['exec', leaseId, '--json', '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/captcha` }])],
        env,
        workDir,
      );
      assert.equal(capExec.code, 0, capExec.stderr);
      assert.equal((JSON.parse(capExec.stdout) as { status: string }).status, 'HUMAN_ACTION_REQUIRED');

      // 10. OAuth consent detection -> OAUTH_CONSENT + scopes
      const oauthExec = await runKuroko(
        ['exec', leaseId, '--return', 'full', '--json', '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/oauth/authorize` }])],
        env,
        workDir,
      );
      assert.equal(oauthExec.code, 0, oauthExec.stderr);
      const oauthJson = JSON.parse(oauthExec.stdout) as { status: string; data: { untrusted_content: string } };
      assert.equal(oauthJson.status, 'OAUTH_CONSENT');
      assert.ok(oauthJson.data.untrusted_content.includes('[OAUTH_CONSENT_PAGE]'));
      assert.ok(oauthJson.data.untrusted_content.includes('Read your email address'));

      // 11. Blind magic-link activation: opens activation URL directly without exposing token!
      const magicRes = await runKuroko(
        ['act', 'mail-open-link', '--from', 'mockmail.test', '--since', '10m'],
        env,
        workDir,
      );
      assert.equal(magicRes.code, 0, magicRes.stderr);
      assert.ok(!magicRes.stdout.includes('secret_magic_token_999'), 'Magic link bearer token leaked!');

      // 12. On-demand per-Tab `kuroko watch <sess>` Screencast: auth guard, live JPEG SSE frame, & interactive click forwarding!
      assert.equal(
        (await runKuroko(['exec', leaseId, '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/watch-demo` }])], env, workDir)).code,
        0,
      );
      const watchRes = await runKuroko(['watch', leaseId, '--json'], env, workDir);
      assert.equal(watchRes.code, 0, watchRes.stderr);
      const watchJson = JSON.parse(watchRes.stdout) as {
        ok: boolean;
        data: { url: string; port: number; profile: string };
      };
      assert.equal(watchJson.ok, true);
      const watchUrl = new URL(watchJson.data.url);
      const watchToken = watchUrl.searchParams.get('token') ?? '';
      assert.equal(watchToken.length, 64);

      assert.equal((await fetch(`http://127.0.0.1:${watchJson.data.port}/`)).status, 401);
      const htmlRes = await fetch(watchJson.data.url);
      assert.equal(htmlRes.status, 200);
      assert.ok((await htmlRes.text()).includes('kuroko watch'));

      const ac = new AbortController();
      const streamRes = await fetch(
        `http://127.0.0.1:${watchJson.data.port}/stream?token=${encodeURIComponent(watchToken)}`,
        { signal: ac.signal },
      );
      assert.equal(streamRes.status, 200);
      const reader = streamRes.body!.getReader();
      let sseText = '';
      let frameB64 = '';
      while (!frameB64) {
        const { value, done } = await reader.read();
        if (done) break;
        sseText += Buffer.from(value).toString('utf8');
        const m = /event: frame\ndata: (\{[^\n]+\})/.exec(sseText);
        if (m?.[1]) {
          frameB64 = (JSON.parse(m[1]) as { data: string }).data;
        }
      }
      ac.abort();
      const jpegBuf = Buffer.from(frameB64, 'base64');
      assert.equal(jpegBuf[0], 0xff);
      assert.equal(jpegBuf[1], 0xd8);

      const inputEndpoint = `http://127.0.0.1:${watchJson.data.port}/input?token=${encodeURIComponent(watchToken)}`;
      assert.equal(
        (
          await fetch(inputEndpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ type: 'mousePressed', x: 120, y: 75, button: 'left', clickCount: 1 }),
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await fetch(inputEndpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ type: 'mouseReleased', x: 120, y: 75, button: 'left', clickCount: 1 }),
          })
        ).status,
        200,
      );

      const afterWatchClick = await runKuroko(['session', 'snap', leaseId, '--full'], env, workDir);
      assert.ok(afterWatchClick.stdout.includes('WATCH_CLICK_COUNT=1'), afterWatchClick.stdout);

      // 13. Single-domain Session Handoff: rejects blocked banking domain, fences cross-domain cookies, imports cookie + localStorage!
      const handoffStart = await runKuroko(['browser', 'handoff', '--json'], env, workDir);
      assert.equal(handoffStart.code, 0, handoffStart.stderr);
      const handoffInfo = JSON.parse(handoffStart.stdout) as {
        ok: boolean;
        data: { pairingCode: string; endpointUrl: string };
      };
      const pairingMatch = /^kuroko-handoff:127\.0\.0\.1:(\d+):([a-f0-9]{64})$/.exec(
        handoffInfo.data.pairingCode,
      );
      assert.ok(pairingMatch);
      const handoffToken = pairingMatch[2]!;

      const blockedHandoff = await fetch(handoffInfo.data.endpointUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Kuroko-Token': handoffToken },
        body: JSON.stringify({
          url: 'https://www.chase.com/dashboard',
          cookies: [{ name: 'bank_sid', value: 'nope', domain: 'www.chase.com' }],
        }),
      });
      assert.equal(blockedHandoff.status, 403);

      const okHandoff = await fetch(handoffInfo.data.endpointUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Kuroko-Token': handoffToken },
        body: JSON.stringify({
          url: `${baseUrl}/handoff-verify`,
          cookies: [
            { name: 'session_id', value: 'handoff_cookie_ok_777', domain: '127.0.0.1', path: '/' },
            { name: 'evil_other', value: 'should_drop', domain: 'google.com', path: '/' },
          ],
          localStorage: { auth_state: 'handoff_ls_ok_888' },
        }),
      });
      assert.equal(okHandoff.status, 200);
      const handoffResBody = (await okHandoff.json()) as {
        ok: boolean;
        result: { cookiesImported: number; cookiesRejectedDomain: number; localStorageImported: number };
      };
      assert.equal(handoffResBody.result.cookiesImported, 1);
      assert.equal(handoffResBody.result.cookiesRejectedDomain, 1);
      assert.equal(handoffResBody.result.localStorageImported, 1);

      const verifyHandoff = await runKuroko(
        ['exec', leaseId, '--return', 'full', '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/handoff-verify` }])],
        env,
        workDir,
      );
      assert.ok(verifyHandoff.stdout.includes('COOKIE_AUTH=VERIFIED'), verifyHandoff.stdout);
      assert.ok(verifyHandoff.stdout.includes('LS_STATE=handoff_ls_ok_888'), verifyHandoff.stdout);

      // 14. `kuroko wait-human <sess>` automatically detects CAPTCHA clearance
      assert.equal(
        (await runKuroko(['exec', leaseId, '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/captcha-autoclear` }])], env, workDir)).code,
        0,
      );
      const waitHumanRes = await runKuroko(
        ['wait-human', leaseId, '--timeout', '8s', '--poll-ms', '250', '--json'],
        env,
        workDir,
      );
      assert.equal(waitHumanRes.code, 0, waitHumanRes.stderr);
      assert.equal((JSON.parse(waitHumanRes.stdout) as { data: { cleared: boolean } }).data.cleared, true);

      // 15. Hot-loaded declarative YAML API proxy via CLI (get api enforces risk=read, act api runs risk=act)
      fs.writeFileSync(
        path.join(paths.pluginsDir, 'local-demo.yaml'),
        `name: local-demo
base_url: ${baseUrl}
auth:
  type: bearer
  vault_key: RESEND_API_KEY
actions:
  - name: ping
    risk: read
    method: GET
    path: /proxy-api/ping
    summary: Read-only ping
  - name: do-write
    risk: act
    method: POST
    path: /proxy-api/action
    summary: Mutating action
`,
        'utf8',
      );
      const getApiRead = await runKuroko(['get', 'api', 'local-demo', 'ping'], env, workDir);
      assert.equal(getApiRead.code, 0, getApiRead.stderr);
      assert.ok(getApiRead.stdout.includes('"ok":true'));
      assert.ok(!getApiRead.stdout.includes(MOCK_DOM_SECRET));

      const getApiWriteBlocked = await runKuroko(['get', 'api', 'local-demo', 'do-write'], env, workDir);
      assert.notEqual(getApiWriteBlocked.code, 0);
      assert.ok(getApiWriteBlocked.stderr.includes('BLOCKED_BY_POLICY'));

      const actApiWrite = await runKuroko(['act', 'api', 'local-demo', 'do-write'], env, workDir);
      assert.equal(actApiWrite.code, 0, actApiWrite.stderr);
      assert.ok(actApiWrite.stdout.includes('"acted":true'));

      // 16. Ephemeral Local Glass-Box Web Dashboard & AI Control Tower (`kuroko ui`)
      const unauthUiStart = await runKuroko(['ui', '--no-open', '--json'], env, workDir);
      assert.notEqual(unauthUiStart.code, 0);
      assert.ok(unauthUiStart.stdout.includes('ADMIN_AUTH_REQUIRED') || unauthUiStart.stderr.includes('ADMIN_AUTH_REQUIRED'));

      const uiStart = await runKuroko(['ui', '--no-open', '--json'], adminEnv, workDir);
      assert.equal(uiStart.code, 0, uiStart.stderr);
      const uiJson = JSON.parse(uiStart.stdout) as { ok: boolean; data: { url: string; port: number } };
      const uiToken = new URL(uiJson.data.url).searchParams.get('token') ?? '';
      const uiBase = `http://127.0.0.1:${uiJson.data.port}`;
      const uiHeaders = { 'X-Kuroko-Token': uiToken, 'Content-Type': 'application/json' };

      assert.equal((await fetch(`${uiBase}/`)).status, 401);
      assert.equal((await fetch(`${uiBase}/api/overview?token=${uiToken}`)).status, 401);

      const uiHtmlText = await (await fetch(uiJson.data.url)).text();
      assert.ok(uiHtmlText.includes('Glass-Box Local Console'));
      assert.ok(uiHtmlText.includes('drawer-tower'), 'Expected AI Control Tower drawer in v1.0 UI HTML');

      const ovJson = (await (await fetch(`${uiBase}/api/overview`, { headers: uiHeaders })).json()) as {
        ok: boolean;
        counts: { vaultSecrets: number; activeLeases: number };
      };
      assert.equal(ovJson.ok, true);
      assert.ok(ovJson.counts.vaultSecrets >= 3);
      assert.ok(ovJson.counts.activeLeases >= 1);

      // SSE + Vault UI set + TOTP enroll (zero plaintext!)
      const sseAc = new AbortController();
      const uiSseRes = await fetch(`${uiBase}/api/events?token=${encodeURIComponent(uiToken)}`, { signal: sseAc.signal });
      const uiSseReader = uiSseRes.body!.getReader();
      let uiSseBuf = '';
      const readUntilSse = async (needle: string): Promise<string> => {
        const deadline = Date.now() + 5000;
        while (Date.now() < deadline) {
          if (uiSseBuf.includes(needle)) return uiSseBuf;
          const { value, done } = await uiSseReader.read();
          if (done) break;
          uiSseBuf += Buffer.from(value).toString('utf8');
        }
        return uiSseBuf;
      };
      await readUntilSse('event: connected');

      const uiSecretVal = ['ui', 'pw', 'box', 'secret', 'ABCDEF123456'].join('_');
      assert.equal(
        (
          await fetch(`${uiBase}/api/vault/set`, {
            method: 'POST',
            headers: uiHeaders,
            body: JSON.stringify({ key: 'UI_ADDED_KEY', value: uiSecretVal, site: 'ui.test', field: 'api_key' }),
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await fetch(`${uiBase}/api/vault/totp`, {
            method: 'POST',
            headers: uiHeaders,
            body: JSON.stringify({ site: 'totp.test', secretOrUri: 'JBSWY3DPEHPK3PXP' }),
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await fetch(`${uiBase}/api/vault/totp`, {
            method: 'POST',
            headers: uiHeaders,
            body: JSON.stringify({ site: `127.0.0.1:${port}`, secretOrUri: 'JBSWY3DPEHPK3PXP' }),
          })
        ).status,
        200,
      );
      const sseCaptured = await readUntilSse('ui.vaultTotpSet');
      sseAc.abort();
      assert.ok(!sseCaptured.includes(uiSecretVal));
      assert.ok(!sseCaptured.includes('JBSWY3DPEHPK3PXP'));
      assert.equal((await runKuroko(['ui-stop'], adminEnv, workDir)).code, 0);

      // 17. Shadow DOM + same-origin iframe penetration via `kuroko exec`
      const isOpen = await runKuroko(
        ['exec', leaseId, '--return', 'full', '--json', '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/iframe-shadow` }])],
        env,
        workDir,
      );
      assert.equal(isOpen.code, 0, isOpen.stderr);
      const isSnap = JSON.parse(isOpen.stdout) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const shadowBtnRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Shadow Action"/.exec(isSnap.data.untrusted_content)?.[1];
      const iframeInpRef = /(@f1:e\d+)\s+\[textbox[^\]]*\]\s+"Iframe Input"/.exec(isSnap.data.untrusted_content)?.[1];
      const iframeBtnRef = /(@f1:e\d+)\s+\[button[^\]]*\]\s+"Iframe Submit"/.exec(isSnap.data.untrusted_content)?.[1];
      assert.ok(shadowBtnRef && iframeInpRef && iframeBtnRef, isSnap.data.untrusted_content);

      const isExec = await runKuroko(
        [
          'exec',
          leaseId,
          '--snap',
          isSnap.meta.snap_id,
          '--return',
          'full',
          '--plan',
          JSON.stringify([
            { op: 'type', ref: iframeInpRef, text: 'hello-iframe' },
            { op: 'click', ref: iframeBtnRef, expect: 'Iframe Submit' },
            { op: 'click', ref: shadowBtnRef, expect: 'Shadow Action' },
          ]),
        ],
        env,
        workDir,
      );
      assert.equal(isExec.code, 0, isExec.stderr);
      assert.ok(isExec.stdout.includes('IFRAME_VAL=hello-iframe'), isExec.stdout);
      assert.ok(isExec.stdout.includes('SHADOW_CLICKED=YES'), isExec.stdout);

      // 18. TOTP 2FA Blind-Fill via `kuroko exec` (cross-domain blocked, matching host succeeds!)
      const totpOpen = await runKuroko(
        ['exec', leaseId, '--return', 'full', '--json', '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/totp-check` }])],
        env,
        workDir,
      );
      const totpSnap = JSON.parse(totpOpen.stdout) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const otpRef = /(@e\d+)\s+\[textbox[^\]]*\]\s+"TOTP Code"/.exec(totpSnap.data.untrusted_content)?.[1];
      const otpBtnRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Verify TOTP"/.exec(totpSnap.data.untrusted_content)?.[1];
      assert.ok(otpRef && otpBtnRef);

      const badTotp = await runKuroko(
        ['exec', leaseId, '--plan', JSON.stringify([{ op: 'fill_totp', ref: otpRef, site: 'totp.test' }])],
        env,
        workDir,
      );
      assert.notEqual(badTotp.code, 0);
      assert.ok(badTotp.stderr.includes('BLOCKED_BY_POLICY'), badTotp.stderr);

      const okTotp = await runKuroko(
        [
          'exec',
          leaseId,
          '--return',
          'full',
          '--plan',
          JSON.stringify([
            { op: 'fill_totp', ref: otpRef, site: `127.0.0.1:${port}` },
            { op: 'click', ref: otpBtnRef, expect: 'Verify TOTP' },
            { op: 'wait', text: 'TOTP_VERIFIED=YES', timeoutMs: 3000 },
          ]),
        ],
        env,
        workDir,
      );
      assert.equal(okTotp.code, 0, okTotp.stderr);
      assert.ok(!okTotp.stdout.includes('JBSWY3DPEHPK3PXP'));
      assert.ok(okTotp.stdout.includes('TOTP_VERIFIED=YES'), okTotp.stdout);

      // 19. Safe file upload (rejects .env, accepts normal file) + Download blind-capture & shred!
      const fnOpen = await runKuroko(
        ['exec', leaseId, '--return', 'full', '--json', '--plan', JSON.stringify([{ op: 'open', url: `${baseUrl}/files-and-net` }, { op: 'wait', ms: 300 }])],
        env,
        workDir,
      );
      const fnSnap = JSON.parse(fnOpen.stdout) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const fileRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Attachment Upload"/.exec(fnSnap.data.untrusted_content)?.[1];
      const dlRef = /(@e\d+)\s+\[link[^\]]*\]\s+"Download Service Account"/.exec(fnSnap.data.untrusted_content)?.[1];
      assert.ok(dlRef);

      if (fileRef) {
        const badUpload = await runKuroko(
          ['exec', leaseId, '--plan', JSON.stringify([{ op: 'upload', ref: fileRef, filePath: '.env' }])],
          env,
          workDir,
        );
        assert.notEqual(badUpload.code, 0);

        fs.writeFileSync(path.join(workDir, 'upload-ok.txt'), 'hello upload', 'utf8');
        const goodUpload = await runKuroko(
          [
            'exec',
            leaseId,
            '--return',
            'full',
            '--plan',
            JSON.stringify([
              { op: 'upload', ref: fileRef, filePath: 'upload-ok.txt' },
              { op: 'click', ref: dlRef, expect: 'Download Service Account' },
            ]),
          ],
          env,
          workDir,
        );
        assert.equal(goodUpload.code, 0, goodUpload.stderr);
        assert.ok(goodUpload.stdout.includes('UPLOADED_FILE=upload-ok.txt'), goodUpload.stdout);
      } else {
        assert.equal(
          (await runKuroko(['exec', leaseId, '--plan', JSON.stringify([{ op: 'click', ref: dlRef, expect: 'Download Service Account' }])], env, workDir)).code,
          0,
        );
      }

      // Wait briefly for download flush, then blind-capture & shred into Vault
      const dlDir = path.join(paths.profilesDir, 'sandbox', 'downloads');
      for (let i = 0; i < 15; i++) {
        if (fs.existsSync(path.join(dlDir, 'gcp-sa-key.json'))) break;
        await new Promise((r) => setTimeout(r, 200));
      }
      const capDlRes = await runKuroko(
        ['act', 'vault-capture-download', '--as', 'GCP_SA_KEY', '--file', 'gcp-sa-key.json'],
        env,
        workDir,
      );
      assert.equal(capDlRes.code, 0, capDlRes.stderr);
      assert.ok(capDlRes.stdout.includes('shredded=true'));
      assert.ok(!capDlRes.stdout.includes('DOWNLOAD_CRED_SECRET_XYZ99887766'));
      assert.ok((await vault.getSecretInternal('GCP_SA_KEY'))?.includes('DOWNLOAD_CRED_SECRET_XYZ99887766'));

      // 20. Policy Lock anti-tamper + Global Kill-Switch (`pause`/`resume`) + Control-Plane auth
      assert.equal((await runKuroko(['policy', 'lock'], env, workDir)).code, 0);
      const origPolBytes = fs.readFileSync(paths.policyFile, 'utf8');
      fs.appendFileSync(paths.policyFile, '\n# rogue edit\n', 'utf8');
      const blockedTamper = await runKuroko(['session', 'snap', leaseId], env, workDir);
      assert.notEqual(blockedTamper.code, 0);
      assert.ok(blockedTamper.stderr.includes('POLICY_TAMPERED'), blockedTamper.stderr);
      fs.writeFileSync(paths.policyFile, origPolBytes, 'utf8');
      assert.equal((await runKuroko(['policy', 'unlock'], adminEnv, workDir)).code, 0);

      assert.equal((await runKuroko(['pause'], env, workDir)).code, 0);
      assert.ok((await runKuroko(['session', 'snap', leaseId], env, workDir)).stderr.includes('BLOCKED_BY_POLICY'));
      assert.ok((await runKuroko(['run', '--with', 'RESEND_API_KEY', '--', process.execPath, testScript], env, workDir)).stderr.includes('BLOCKED_BY_POLICY'));
      assert.ok((await runKuroko(['resume'], env, workDir)).stderr.includes('ADMIN_AUTH_REQUIRED'));
      assert.equal((await runKuroko(['resume'], adminEnv, workDir)).code, 0);

      // Close session lease cleanly
      const closeLease = await runKuroko(['session', 'close', leaseId], env, workDir);
      assert.equal(closeLease.code, 0, closeLease.stderr);
      assert.ok(closeLease.stdout.includes('Closed session lease'));

      // 21. Audit log contains v1.0 actions + agentId/sessionId and ZERO plaintext secrets!
      const auditRaw = fs.readFileSync(paths.auditFile, 'utf8');
      assert.ok(auditRaw.includes('session.open'));
      assert.ok(auditRaw.includes('exec.plan'));
      assert.ok(auditRaw.includes('read.url'));
      assert.ok(auditRaw.includes('session.watch'));
      assert.ok(auditRaw.includes('session.close'));
      assert.ok(!auditRaw.includes(MOCK_DOM_SECRET));
      assert.ok(!auditRaw.includes(MOCK_CLIP_ASYNC_SECRET));
      assert.ok(!auditRaw.includes(MOCK_CLIP_EXEC_SECRET));
      assert.ok(!auditRaw.includes(uiSecretVal));
      assert.ok(!auditRaw.includes('JBSWY3DPEHPK3PXP'));
      assert.ok(!auditRaw.includes('DOWNLOAD_CRED_SECRET_XYZ99887766'));
      assert.ok(!auditRaw.includes('secret_magic_token_999'));
      assert.ok(!auditRaw.includes('handoff_cookie_ok_777'));
      assert.ok(!auditRaw.includes('handoff_ls_ok_888'));
      assert.ok(!auditRaw.includes(storedPw));
    } finally {
      await daemon.stop();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await new Promise((r) => setTimeout(r, 300));
      try {
        fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
      } catch {
        // Best-effort temp cleanup on Windows
      }
    }
  });
});
