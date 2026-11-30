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
      // 1. Open mock console & snapshot
      const openRes = await runKuroko(['browser', 'open', `${baseUrl}/api-keys`], env, workDir);
      assert.equal(openRes.code, 0, openRes.stderr);

      // P0-4: Verify Chrome runs over private --remote-debugging-pipe (zero TCP port & no DevToolsActivePort file!)
      const devToolsPortFile = path.join(paths.profilesDir, 'sandbox', 'DevToolsActivePort');
      assert.equal(
        fs.existsSync(devToolsPortFile),
        false,
        `Unexpected DevToolsActivePort file found at ${devToolsPortFile} — CDP TCP port should not be exposed!`,
      );
      const daemonStatus = await runKuroko(['daemon', 'status'], env, workDir);
      assert.equal(daemonStatus.code, 0, daemonStatus.stderr);
      assert.ok(daemonStatus.stdout.includes('cdp=pipe(private)'), daemonStatus.stdout);

      const snap1 = await runKuroko(['browser', 'snapshot', '--json'], env, workDir);
      assert.equal(snap1.code, 0, snap1.stderr);
      const snap1Json = JSON.parse(snap1.stdout) as {
        status: string;
        meta: { snap_id: string };
        data: { untrusted_content: string };
      };
      assert.equal(snap1Json.status, 'READY');
      const snapId1 = snap1Json.meta.snap_id;
      const content1 = snap1Json.data.untrusted_content;
      assert.ok(content1.includes('BEGIN UNTRUSTED EXTERNAL CONTENT'));

      const nameRef = /(@e\d+)\s+\[textbox[^\]]*\]\s+"Key Name"/.exec(content1)?.[1];
      const permRef = /(@e\d+)\s+\[combobox[^\]]*\]\s+"Permission"/.exec(content1)?.[1];
      const createRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Create API Key"/.exec(content1)?.[1];
      assert.ok(nameRef && permRef && createRef, `Missing expected refs in snapshot:\n${content1}`);

      // 2. Anti-blind-approval check: mismatched --expect MUST be rejected!
      const badClick = await runKuroko(
        ['act', 'browser-click', createRef, '--snap', snapId1, '--expect', 'Delete Everything'],
        env,
        workDir,
      );
      assert.notEqual(badClick.code, 0);
      assert.ok(badClick.stderr.includes('Element assertion failed'));

      // 3. Type key name, select permission, and click Create API Key with matching --snap & --expect
      assert.equal(
        (await runKuroko(['act', 'browser-type', nameRef, 'my-test-key', '--snap', snapId1], env, workDir)).code,
        0,
      );
      assert.equal(
        (await runKuroko(['act', 'browser-select', permRef, 'Sending access', '--snap', snapId1], env, workDir)).code,
        0,
      );
      const clickRes = await runKuroko(
        ['act', 'browser-click', createRef, '--snap', snapId1, '--expect', 'Create API Key'],
        env,
        workDir,
      );
      assert.equal(clickRes.code, 0, clickRes.stderr);

      // 4. Snapshot after key generation: Snapshot Shield MUST redact MOCK_DOM_SECRET!
      const snap2 = await runKuroko(['browser', 'snapshot', '--json'], env, workDir);
      assert.equal(snap2.code, 0, snap2.stderr);
      assert.ok(!snap2.stdout.includes(MOCK_DOM_SECRET), 'Plaintext API key leaked into snapshot!');
      const snap2Json = JSON.parse(snap2.stdout) as {
        meta: { snap_id: string; redacted_count: number };
        data: { untrusted_content: string };
      };
      assert.ok(snap2Json.meta.redacted_count >= 1);
      const content2 = snap2Json.data.untrusted_content;
      assert.ok(content2.includes('[REDACTED_SECRET'));

      // Stale snapId1 MUST now be rejected
      const staleClick = await runKuroko(
        ['act', 'browser-click', createRef, '--snap', snapId1],
        env,
        workDir,
      );
      assert.notEqual(staleClick.code, 0);
      assert.ok(staleClick.stderr.includes('Snapshot drifted'));

      const keyBoxRef = /(@e\d+)\s+\[textbox readonly[^\]]*\]\s+"Generated API Key"/.exec(content2)?.[1];
      const asyncCopyRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Copy Async Secret"/.exec(content2)?.[1];
      const execCopyRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Copy Legacy Secret"/.exec(content2)?.[1];
      assert.ok(keyBoxRef && asyncCopyRef && execCopyRef, `Missing secret refs:\n${content2}`);

      // 4b. Secret-masked screenshot paints opaque blackout over redacted secret node and restores DOM cleanly
      const shotRes = await runKuroko(['browser', 'screenshot', '--json'], env, workDir);
      assert.equal(shotRes.code, 0, shotRes.stderr);
      const shotJson = JSON.parse(shotRes.stdout) as {
        ok: boolean;
        data: { filePath: string; redactedMasksApplied: number; bytes: number };
      };
      assert.equal(shotJson.ok, true);
      assert.ok(shotJson.data.redactedMasksApplied >= 1, 'Expected blackout mask over redacted API key');
      assert.ok(fs.existsSync(shotJson.data.filePath));
      const pngHeader = fs.readFileSync(shotJson.data.filePath).subarray(0, 4);
      assert.deepEqual(Array.from(pngHeader), [0x89, 0x50, 0x4e, 0x47]);

      // Refresh snapshot after screenshot so snap_id is current
      const snap2AfterShot = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--json'], env, workDir)).stdout,
      ) as { meta: { snap_id: string } };
      snap2Json.meta.snap_id = snap2AfterShot.meta.snap_id;

      // 5. Blind Capture Mode A: DOM direct read (--from)
      const capDom = await runKuroko(
        ['act', 'vault-capture', '--from', keyBoxRef, '--as', 'RESEND_API_KEY', '--snap', snap2Json.meta.snap_id],
        env,
        workDir,
      );
      assert.equal(capDom.code, 0, capDom.stderr);
      assert.ok(!capDom.stdout.includes(MOCK_DOM_SECRET));
      assert.equal(await vault.getSecretInternal('RESEND_API_KEY'), MOCK_DOM_SECRET);

      // 6. Blind Capture Mode B1: Async navigator.clipboard.writeText (--click-copy)
      const capAsync = await runKuroko(
        ['act', 'vault-capture', '--click-copy', asyncCopyRef, '--as', 'STRIPE_KEY', '--snap', snap2Json.meta.snap_id],
        env,
        workDir,
      );
      assert.equal(capAsync.code, 0, capAsync.stderr);
      assert.ok(!capAsync.stdout.includes(MOCK_CLIP_ASYNC_SECRET));
      assert.equal(await vault.getSecretInternal('STRIPE_KEY'), MOCK_CLIP_ASYNC_SECRET);

      // 7. Blind Capture Mode B2: Legacy execCommand('copy') + copy event clipboardData.setData
      const capExec = await runKuroko(
        ['act', 'vault-capture', '--click-copy', execCopyRef, '--as', 'GH_TOKEN', '--snap', snap2Json.meta.snap_id],
        env,
        workDir,
      );
      assert.equal(capExec.code, 0, capExec.stderr);
      assert.ok(!capExec.stdout.includes(MOCK_CLIP_EXEC_SECRET));
      assert.equal(await vault.getSecretInternal('GH_TOKEN'), MOCK_CLIP_EXEC_SECRET);

      // 8. Blind Consumption: kuroko run --with injects secret AND redacts raw, base64, base64+LF, base64url & hex!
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
      assert.ok(
        !runRes.stdout.includes(Buffer.from(MOCK_DOM_SECRET).toString('base64')),
        'Base64 secret leaked from kuroko run!',
      );
      assert.ok(
        !runRes.stdout.includes(Buffer.from(`${MOCK_DOM_SECRET}\n`).toString('base64')),
        'Base64+LF secret leaked from kuroko run!',
      );
      assert.ok(
        !runRes.stdout.includes(Buffer.from(MOCK_DOM_SECRET).toString('base64url')),
        'Base64url secret leaked from kuroko run!',
      );
      assert.ok(
        !runRes.stdout.includes(Buffer.from(MOCK_DOM_SECRET).toString('hex')),
        'Hex secret leaked from kuroko run!',
      );
      assert.ok(runRes.stdout.includes('[REDACTED]'));

      // P0-3: Denylisted exfil commands (e.g. base64 / env / printenv) MUST be blocked by kuroko run
      const deniedRun = await runKuroko(
        ['run', '--with', 'RESEND_API_KEY', '--', 'base64'],
        env,
        workDir,
      );
      assert.notEqual(deniedRun.code, 0);
      assert.ok(deniedRun.stderr.includes('BLOCKED_BY_POLICY'), deniedRun.stderr);

      // 9. env-write blocked without .gitignore, allowed with .gitignore
      const envBlocked = await runKuroko(
        ['act', 'env-write', '--key', 'RESEND_API_KEY', '--file', '.env'],
        env,
        workDir,
      );
      assert.notEqual(envBlocked.code, 0);
      fs.writeFileSync(path.join(workDir, '.gitignore'), '.env\n', 'utf8');
      const envOk = await runKuroko(
        ['act', 'env-write', '--key', 'RESEND_API_KEY', '--file', '.env'],
        env,
        workDir,
      );
      assert.equal(envOk.code, 0, envOk.stderr);
      assert.ok(!envOk.stdout.includes(MOCK_DOM_SECRET));
      assert.ok(fs.readFileSync(path.join(workDir, '.env'), 'utf8').includes(`RESEND_API_KEY=${MOCK_DOM_SECRET}`));

      // 10. Blind Fill on /signup: P0-1 Domain Binding blocks cross-domain & unbound fills, allows matching host
      assert.equal((await runKuroko(['browser', 'open', `${baseUrl}/signup`], env, workDir)).code, 0);
      const signupSnap = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--json'], env, workDir)).stdout,
      ) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const pwRef = /(@e\d+)\s+\[textbox[^\]]*\]\s+"Password"/.exec(signupSnap.data.untrusted_content)?.[1];
      const regRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Register"/.exec(signupSnap.data.untrusted_content)?.[1];
      assert.ok(pwRef && regRef);

      // P0-1a: Cross-domain --site example.com on 127.0.0.1:<port> MUST be rejected!
      const crossDomainFill = await runKuroko(
        [
          'act',
          'browser-fill-secret',
          pwRef,
          '--site',
          'example.com',
          '--field',
          'password',
          '--create-if-missing',
          '--snap',
          signupSnap.meta.snap_id,
        ],
        env,
        workDir,
      );
      assert.notEqual(crossDomainFill.code, 0);
      assert.ok(crossDomainFill.stderr.includes('BLOCKED_BY_POLICY'), crossDomainFill.stderr);

      // P0-1b: Filling an unbound secret (no site metadata) into a webpage MUST be rejected!
      await vault.setSecret('UNBOUND_GLOBAL_SECRET', ['unbound', 'secret', 'value', '998877'].join('_'));
      const unboundFill = await runKuroko(
        [
          'act',
          'browser-fill-secret',
          pwRef,
          '--key',
          'UNBOUND_GLOBAL_SECRET',
          '--snap',
          signupSnap.meta.snap_id,
        ],
        env,
        workDir,
      );
      assert.notEqual(unboundFill.code, 0);
      assert.ok(unboundFill.stderr.includes('BLOCKED_BY_POLICY'), unboundFill.stderr);

      // P0-1c: Matching site binding (127.0.0.1:<port>) generates & fills cleanly!
      const localHostSite = `127.0.0.1:${port}`;
      const fillRes = await runKuroko(
        [
          'act',
          'browser-fill-secret',
          pwRef,
          '--site',
          localHostSite,
          '--field',
          'password',
          '--create-if-missing',
          '--snap',
          signupSnap.meta.snap_id,
        ],
        env,
        workDir,
      );
      assert.equal(fillRes.code, 0, fillRes.stderr);
      const storedPw = await vault.getSecretInternal(`site:127.0.0.1_${port}:password`);
      assert.ok(storedPw && storedPw.length === 24);
      assert.ok(!fillRes.stdout.includes(storedPw), 'Generated password leaked to stdout!');

      assert.equal(
        (await runKuroko(['act', 'browser-click', regRef, '--snap', signupSnap.meta.snap_id, '--expect', 'Register'], env, workDir)).code,
        0,
      );
      const afterReg = await runKuroko(['browser', 'snapshot'], env, workDir);
      assert.ok(afterReg.stdout.includes('REGISTERED_PW_LEN=24'), afterReg.stdout);

      // 11. Policy blocks HTTP 302 redirect to blocked domain (github.com/settings/tokens)
      const redirRes = await runKuroko(['browser', 'open', `${baseUrl}/redirect-blocked`], env, workDir);
      assert.notEqual(redirRes.code, 0);
      assert.ok(redirRes.stderr.includes('BLOCKED_BY_POLICY'));

      // 12. CAPTCHA detection -> HUMAN_ACTION_REQUIRED
      assert.equal((await runKuroko(['browser', 'open', `${baseUrl}/captcha`], env, workDir)).code, 0);
      const capSnap = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--json'], env, workDir)).stdout,
      ) as { status: string };
      assert.equal(capSnap.status, 'HUMAN_ACTION_REQUIRED');

      // 13. OAuth consent page detection -> OAUTH_CONSENT + scopes
      assert.equal((await runKuroko(['browser', 'open', `${baseUrl}/oauth/authorize`], env, workDir)).code, 0);
      const oauthSnap = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--json'], env, workDir)).stdout,
      ) as { status: string; data: { untrusted_content: string } };
      assert.equal(oauthSnap.status, 'OAUTH_CONSENT');
      assert.ok(oauthSnap.data.untrusted_content.includes('[OAUTH_CONSENT_PAGE]'));
      assert.ok(oauthSnap.data.untrusted_content.includes('Read your email address'));

      // 14. Blind magic-link activation: opens activation URL directly in isolated Chrome without exposing token!
      const magicRes = await runKuroko(
        ['act', 'mail-open-link', '--from', 'mockmail.test', '--since', '10m'],
        env,
        workDir,
      );
      assert.equal(magicRes.code, 0, magicRes.stderr);
      assert.ok(!magicRes.stdout.includes('secret_magic_token_999'), 'Magic link bearer token leaked!');
      const afterMagic = await runKuroko(['browser', 'snapshot'], env, workDir);
      assert.ok(afterMagic.stdout.includes('ACCOUNT_ACTIVATED=YES'), afterMagic.stdout);

      // 15. Headless CDP Screencast Watch server: auth guard, live JPEG SSE frame, & interactive click forwarding!
      assert.equal((await runKuroko(['browser', 'open', `${baseUrl}/watch-demo`], env, workDir)).code, 0);
      const watchRes = await runKuroko(['browser', 'watch', '--json'], env, workDir);
      assert.equal(watchRes.code, 0, watchRes.stderr);
      const watchJson = JSON.parse(watchRes.stdout) as {
        ok: boolean;
        data: { url: string; port: number; profile: string };
      };
      assert.equal(watchJson.ok, true);
      const watchUrl = new URL(watchJson.data.url);
      const watchToken = watchUrl.searchParams.get('token') ?? '';
      assert.equal(watchToken.length, 64);

      // Unauthorized access (missing token) must return 401
      const unauth = await fetch(`http://127.0.0.1:${watchJson.data.port}/`);
      assert.equal(unauth.status, 401);

      // Authenticated HTML watch viewer returns 200
      const htmlRes = await fetch(watchJson.data.url);
      assert.equal(htmlRes.status, 200);
      const htmlBody = await htmlRes.text();
      assert.ok(htmlBody.includes('kuroko watch'));

      // SSE /stream yields a valid JPEG base64 frame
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
          const parsedFrame = JSON.parse(m[1]) as { data: string };
          frameB64 = parsedFrame.data;
        }
      }
      ac.abort();
      const jpegBuf = Buffer.from(frameB64, 'base64');
      assert.equal(jpegBuf[0], 0xff, 'Expected valid JPEG frame magic byte 0xFF');
      assert.equal(jpegBuf[1], 0xd8, 'Expected valid JPEG frame magic byte 0xD8');

      // Forward mouse click at (120, 75) hitting #watch-btn inside headless Chrome!
      const inputEndpoint = `http://127.0.0.1:${watchJson.data.port}/input?token=${encodeURIComponent(watchToken)}`;
      const pressRes = await fetch(inputEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'mousePressed', x: 120, y: 75, button: 'left', clickCount: 1 }),
      });
      assert.equal(pressRes.status, 200);
      const relRes = await fetch(inputEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'mouseReleased', x: 120, y: 75, button: 'left', clickCount: 1 }),
      });
      assert.equal(relRes.status, 200);

      const afterWatchClick = await runKuroko(['browser', 'snapshot'], env, workDir);
      assert.ok(afterWatchClick.stdout.includes('WATCH_CLICK_COUNT=1'), afterWatchClick.stdout);

      // Stop watch server cleanly
      const stopWatchRes = await runKuroko(['browser', 'watch-stop'], env, workDir);
      assert.equal(stopWatchRes.code, 0, stopWatchRes.stderr);

      // 16. Single-domain Session Handoff: rejects blocked banking domain, fences cross-domain cookies, imports host cookie + pre-boot localStorage!
      const handoffStart = await runKuroko(['browser', 'handoff', '--json'], env, workDir);
      assert.equal(handoffStart.code, 0, handoffStart.stderr);
      const handoffInfo = JSON.parse(handoffStart.stdout) as {
        ok: boolean;
        data: { pairingCode: string; endpointUrl: string };
      };
      const pairingMatch = /^kuroko-handoff:127\.0\.0\.1:(\d+):([a-f0-9]{64})$/.exec(
        handoffInfo.data.pairingCode,
      );
      assert.ok(pairingMatch, `Unexpected pairingCode: ${handoffInfo.data.pairingCode}`);
      const handoffToken = pairingMatch[2]!;

      // Policy-blocked domain (Chase Bank) must be rejected with 403
      const blockedHandoff = await fetch(handoffInfo.data.endpointUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Kuroko-Token': handoffToken },
        body: JSON.stringify({
          url: 'https://www.chase.com/dashboard',
          cookies: [{ name: 'bank_sid', value: 'nope', domain: 'www.chase.com' }],
        }),
      });
      assert.equal(blockedHandoff.status, 403);

      // Valid single-site handoff with one valid cookie, one cross-domain cookie (must be dropped), and one localStorage entry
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

      const afterHandoff = await runKuroko(['browser', 'snapshot'], env, workDir);
      assert.ok(afterHandoff.stdout.includes('COOKIE_AUTH=VERIFIED'), afterHandoff.stdout);
      assert.ok(afterHandoff.stdout.includes('LS_STATE=handoff_ls_ok_888'), afterHandoff.stdout);

      // 17. wait-human automatically detects CAPTCHA clearance
      assert.equal((await runKuroko(['browser', 'open', `${baseUrl}/captcha-autoclear`], env, workDir)).code, 0);
      const waitHumanRes = await runKuroko(
        ['browser', 'wait-human', '--timeout', '8s', '--poll-ms', '250', '--json'],
        env,
        workDir,
      );
      assert.equal(waitHumanRes.code, 0, waitHumanRes.stderr);
      const waitHumanJson = JSON.parse(waitHumanRes.stdout) as { data: { cleared: boolean } };
      assert.equal(waitHumanJson.data.cleared, true);

      // 18. Hot-loaded declarative YAML API proxy via CLI (get api enforces risk=read, act api runs risk=act)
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
      assert.ok(!getApiRead.stdout.includes(MOCK_DOM_SECRET), 'Proxy leaked secret in echoed header!');

      // Attempting a write action via `kuroko get api` MUST be blocked by policy!
      const getApiWriteBlocked = await runKuroko(['get', 'api', 'local-demo', 'do-write'], env, workDir);
      assert.notEqual(getApiWriteBlocked.code, 0);
      assert.ok(getApiWriteBlocked.stderr.includes('BLOCKED_BY_POLICY'));

      // Running the write action via `kuroko act api` succeeds!
      const actApiWrite = await runKuroko(['act', 'api', 'local-demo', 'do-write'], env, workDir);
      assert.equal(actApiWrite.code, 0, actApiWrite.stderr);
      assert.ok(actApiWrite.stdout.includes('"acted":true'));

      // 19. Ephemeral Local Glass-Box Web Dashboard (`kuroko ui`): control-plane auth, analytics, zero-plaintext vault API, config/context mutations, & clean ui-stop!
      // Unprivileged Agent subprocess MUST NOT obtain UI token or mount sensitive contexts!
      const unauthUiStart = await runKuroko(['ui', '--no-open', '--json'], env, workDir);
      assert.notEqual(unauthUiStart.code, 0);
      assert.ok(unauthUiStart.stdout.includes('ADMIN_AUTH_REQUIRED') || unauthUiStart.stderr.includes('ADMIN_AUTH_REQUIRED'));

      const unauthCtxMount = await runKuroko(['ctx', 'mount', 'chrome-history'], env, workDir);
      assert.notEqual(unauthCtxMount.code, 0);
      assert.ok(unauthCtxMount.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthCtxMount.stderr);

      const uiStart = await runKuroko(['ui', '--no-open', '--json'], adminEnv, workDir);
      assert.equal(uiStart.code, 0, uiStart.stderr);
      const uiJson = JSON.parse(uiStart.stdout) as { ok: boolean; data: { url: string; port: number } };
      assert.equal(uiJson.ok, true);
      const uiUrlObj = new URL(uiJson.data.url);
      const uiToken = uiUrlObj.searchParams.get('token') ?? '';
      assert.equal(uiToken.length, 64);
      const uiBase = `http://127.0.0.1:${uiJson.data.port}`;

      // Unauthenticated HTML & API must be rejected with 401
      assert.equal((await fetch(`${uiBase}/`)).status, 401);
      assert.equal((await fetch(`${uiBase}/api/overview`)).status, 401);
      // Query token alone is NOT enough for /api/* (requires X-Kuroko-Token header to defeat CSRF)
      assert.equal((await fetch(`${uiBase}/api/overview?token=${uiToken}`)).status, 401);

      // Authenticated HTML returns 200
      const uiHtmlRes = await fetch(uiJson.data.url);
      assert.equal(uiHtmlRes.status, 200);
      assert.ok((await uiHtmlRes.text()).includes('Glass-Box Local Console'));

      const uiHeaders = { 'X-Kuroko-Token': uiToken, 'Content-Type': 'application/json' };
      const ovRes = await fetch(`${uiBase}/api/overview`, { headers: uiHeaders });
      assert.equal(ovRes.status, 200);
      const ovJson = (await ovRes.json()) as {
        ok: boolean;
        counts: { vaultSecrets: number };
        analytics: { totals: { actions: number; blocked: number; redactedSecrets: number } };
      };
      assert.equal(ovJson.ok, true);
      assert.ok(ovJson.analytics.totals.actions >= 10);
      assert.ok(ovJson.analytics.totals.blocked >= 1);
      assert.ok(ovJson.analytics.totals.redactedSecrets >= 1);
      assert.ok(ovJson.counts.vaultSecrets >= 3);

      // /api/vault MUST NEVER leak any plaintext secret!
      const vaultApiText = await (await fetch(`${uiBase}/api/vault`, { headers: uiHeaders })).text();
      assert.ok(vaultApiText.includes('RESEND_API_KEY'));
      assert.ok(!vaultApiText.includes(MOCK_DOM_SECRET), 'Dashboard /api/vault leaked plaintext secret!');
      assert.ok(!vaultApiText.includes(MOCK_CLIP_ASYNC_SECRET), 'Dashboard /api/vault leaked clipboard secret!');

      // /api/contexts mount/unmount + inline Markdown save works
      const mRes = await fetch(`${uiBase}/api/contexts/mount`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ name: 'chrome-bookmarks', ttl: '5m' }),
      });
      assert.equal(mRes.status, 200);
      const uRes = await fetch(`${uiBase}/api/contexts/unmount`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ name: 'chrome-bookmarks' }),
      });
      assert.equal(uRes.status, 200);
      const saveCtxRes = await fetch(`${uiBase}/api/contexts/save`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ name: 'sites/ui-saved', content: '# Saved from UI\n', mount: true }),
      });
      assert.equal(saveCtxRes.status, 200);
      assert.ok(fs.existsSync(path.join(paths.contextsDir, 'sites', 'ui-saved.md')));

      // Bundled site recipe catalog + 1-click recipe install
      const ctxListJson = (await (await fetch(`${uiBase}/api/contexts`, { headers: uiHeaders })).json()) as {
        ok: boolean;
        bundledRecipes: Array<{ name: string; installed: boolean }>;
      };
      assert.equal(ctxListJson.ok, true);
      assert.ok(ctxListJson.bundledRecipes.length >= 6, 'Expected at least 6 bundled site recipes');
      const installRecRes = await fetch(`${uiBase}/api/contexts/install-recipe`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ name: 'cloudflare', mount: true }),
      });
      assert.equal(installRecRes.status, 200);
      assert.ok(fs.existsSync(path.join(paths.contextsDir, 'sites', 'cloudflare.md')));

      // Native Plugin Store catalog + 1-click install + URL import (with SSRF protection) + delete
      const connJson = (await (await fetch(`${uiBase}/api/connectors`, { headers: uiHeaders })).json()) as {
        ok: boolean;
        nativeCatalog: Array<{ id: string; name: string; vaultKey: string; installed: boolean; vaultReady: boolean }>;
      };
      assert.equal(connJson.ok, true);
      assert.ok(connJson.nativeCatalog.length >= 8, 'Expected at least 8 bundled native plugins');
      const installNativeRes = await fetch(`${uiBase}/api/plugins/install`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ id: 'github-api' }),
      });
      assert.equal(installNativeRes.status, 200);
      assert.ok(fs.existsSync(path.join(paths.pluginsDir, 'github-api.yaml')));
      const readNativeRes = await fetch(`${uiBase}/api/plugins/read?file=github-api.yaml`, { headers: uiHeaders });
      assert.equal(readNativeRes.status, 200);
      assert.ok((await readNativeRes.text()).includes('api.github.com'));

      // SSRF guard rejects cloud metadata IP on URL import
      const ssrfImportRes = await fetch(`${uiBase}/api/plugins/import-url`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/plugin.yaml' }),
      });
      assert.equal(ssrfImportRes.status, 403);

      // Valid URL import from allowed mock host succeeds and can be deleted cleanly
      const urlImportRes = await fetch(`${uiBase}/api/plugins/import-url`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ url: `${baseUrl}/plugin-remote.yaml` }),
      });
      assert.equal(urlImportRes.status, 200);
      assert.ok(fs.existsSync(path.join(paths.pluginsDir, 'plugin-remote.yaml')));
      const delImportRes = await fetch(`${uiBase}/api/plugins/delete`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ filename: 'plugin-remote.yaml' }),
      });
      assert.equal(delImportRes.status, 200);
      assert.ok(!fs.existsSync(path.join(paths.pluginsDir, 'plugin-remote.yaml')));

      // Real-time SSE /api/events receives live audit events on Vault password-box POST & TOTP enroll POST!
      const sseAc = new AbortController();
      const uiSseRes = await fetch(`${uiBase}/api/events?token=${encodeURIComponent(uiToken)}`, {
        signal: sseAc.signal,
      });
      assert.equal(uiSseRes.status, 200);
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

      const uiSecretVal = 'ui_pw_box_secret_ABCDEF1234567890';
      const setVaultUi = await fetch(`${uiBase}/api/vault/set`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ key: 'UI_ADDED_KEY', value: uiSecretVal, site: 'ui.test', field: 'api_key' }),
      });
      assert.equal(setVaultUi.status, 200);
      const setVaultUiText = await setVaultUi.text();
      assert.ok(!setVaultUiText.includes(uiSecretVal), 'POST /api/vault/set echoed plaintext!');

      const totpUiRes = await fetch(`${uiBase}/api/vault/totp`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ site: 'totp.test', secretOrUri: 'JBSWY3DPEHPK3PXP' }),
      });
      assert.equal(totpUiRes.status, 200);

      // Also enroll a TOTP seed bound specifically to the allowlisted local test origin
      const totpLocalUiRes = await fetch(`${uiBase}/api/vault/totp`, {
        method: 'POST',
        headers: uiHeaders,
        body: JSON.stringify({ site: `127.0.0.1:${port}`, secretOrUri: 'JBSWY3DPEHPK3PXP' }),
      });
      assert.equal(totpLocalUiRes.status, 200);

      const sseCaptured = await readUntilSse('ui.vaultTotpSet');
      sseAc.abort();
      assert.ok(sseCaptured.includes('ui.vaultSet'), sseCaptured);
      assert.ok(sseCaptured.includes('ui.vaultTotpSet'), sseCaptured);
      assert.ok(!sseCaptured.includes(uiSecretVal), 'SSE leaked plaintext secret!');
      assert.ok(!sseCaptured.includes('JBSWY3DPEHPK3PXP'), 'SSE leaked TOTP seed!');

      // Clean stop (control-plane protected)
      const unauthUiStop = await runKuroko(['ui-stop'], env, workDir);
      assert.notEqual(unauthUiStop.code, 0);
      assert.ok(unauthUiStop.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthUiStop.stderr);
      const uiStop = await runKuroko(['ui-stop'], adminEnv, workDir);
      assert.equal(uiStop.code, 0, uiStop.stderr);

      // 21. Shadow DOM + same-origin iframe penetration (snapshot + type + click inside @f1:e*)
      assert.equal((await runKuroko(['browser', 'open', `${baseUrl}/iframe-shadow`], env, workDir)).code, 0);
      const isSnap = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--json'], env, workDir)).stdout,
      ) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const shadowBtnRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Shadow Action"/.exec(
        isSnap.data.untrusted_content,
      )?.[1];
      const iframeInpRef = /(@f1:e\d+)\s+\[textbox[^\]]*\]\s+"Iframe Input"/.exec(
        isSnap.data.untrusted_content,
      )?.[1];
      const iframeBtnRef = /(@f1:e\d+)\s+\[button[^\]]*\]\s+"Iframe Submit"/.exec(
        isSnap.data.untrusted_content,
      )?.[1];
      assert.ok(shadowBtnRef, `Missing Shadow DOM button in snapshot:\n${isSnap.data.untrusted_content}`);
      assert.ok(iframeInpRef && iframeBtnRef, `Missing iframe refs in snapshot:\n${isSnap.data.untrusted_content}`);

      assert.equal(
        (await runKuroko(['act', 'browser-type', iframeInpRef, 'hello-iframe', '--snap', isSnap.meta.snap_id], env, workDir)).code,
        0,
      );
      assert.equal(
        (await runKuroko(['act', 'browser-click', iframeBtnRef, '--snap', isSnap.meta.snap_id, '--expect', 'Iframe Submit'], env, workDir)).code,
        0,
      );
      const afterIframeSnap = await runKuroko(['browser', 'snapshot'], env, workDir);
      assert.ok(afterIframeSnap.stdout.includes('IFRAME_VAL=hello-iframe'), afterIframeSnap.stdout);

      // Click Shadow DOM button as well
      const shadowSnap2 = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--json'], env, workDir)).stdout,
      ) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const shadowBtnRef2 = /(@e\d+)\s+\[button[^\]]*\]\s+"Shadow Action"/.exec(
        shadowSnap2.data.untrusted_content,
      )?.[1];
      assert.ok(shadowBtnRef2);
      assert.equal(
        (await runKuroko(['act', 'browser-click', shadowBtnRef2, '--snap', shadowSnap2.meta.snap_id, '--expect', 'Shadow Action button'], env, workDir)).code,
        0,
      );
      const afterShadow = await runKuroko(['browser', 'snapshot'], env, workDir);
      assert.ok(afterShadow.stdout.includes('SHADOW_CLICKED=YES'), afterShadow.stdout);

      // 22. TOTP 2FA Blind-Fill from Vault seed: P0-1 blocks cross-domain TOTP & API key, allows matching origin
      assert.equal((await runKuroko(['browser', 'open', `${baseUrl}/totp-check`], env, workDir)).code, 0);
      const totpSnap = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--json'], env, workDir)).stdout,
      ) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const otpRef = /(@e\d+)\s+\[textbox[^\]]*\]\s+"TOTP Code"/.exec(totpSnap.data.untrusted_content)?.[1];
      const otpBtnRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Verify TOTP"/.exec(totpSnap.data.untrusted_content)?.[1];
      assert.ok(otpRef && otpBtnRef);

      // P0-1: Filling TOTP bound to "totp.test" or secret bound to "ui.test" onto 127.0.0.1:<port> MUST fail!
      const badTotpRes = await runKuroko(
        ['act', 'browser-fill-totp', otpRef, '--site', 'totp.test', '--snap', totpSnap.meta.snap_id],
        env,
        workDir,
      );
      assert.notEqual(badTotpRes.code, 0);
      assert.ok(badTotpRes.stderr.includes('BLOCKED_BY_POLICY'), badTotpRes.stderr);

      const badKeyFill = await runKuroko(
        ['act', 'browser-fill-secret', otpRef, '--key', 'UI_ADDED_KEY', '--snap', totpSnap.meta.snap_id],
        env,
        workDir,
      );
      assert.notEqual(badKeyFill.code, 0);
      assert.ok(badKeyFill.stderr.includes('BLOCKED_BY_POLICY'), badKeyFill.stderr);

      // Matching origin-bound TOTP seed succeeds!
      const fillTotpRes = await runKuroko(
        ['act', 'browser-fill-totp', otpRef, '--site', `127.0.0.1:${port}`, '--snap', totpSnap.meta.snap_id],
        env,
        workDir,
      );
      assert.equal(fillTotpRes.code, 0, fillTotpRes.stderr);
      assert.ok(!fillTotpRes.stdout.includes('JBSWY3DPEHPK3PXP'));
      assert.equal(
        (await runKuroko(['act', 'browser-click', otpBtnRef, '--snap', totpSnap.meta.snap_id, '--expect', 'Verify TOTP'], env, workDir)).code,
        0,
      );
      await runKuroko(['act', 'browser-wait', '--text', 'TOTP_VERIFIED=YES', '--timeout', '3000'], env, workDir);
      const afterTotp = await runKuroko(['browser', 'snapshot'], env, workDir);
      assert.ok(afterTotp.stdout.includes('TOTP_VERIFIED=YES'), afterTotp.stdout);

      // 23. Safe file upload (rejects .env, accepts normal file) + Download blind-capture & shred + Redacted browser network
      assert.equal((await runKuroko(['browser', 'open', `${baseUrl}/files-and-net`], env, workDir)).code, 0);
      await runKuroko(['act', 'browser-wait', '--ms', '350'], env, workDir);
      const fnSnap = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--json'], env, workDir)).stdout,
      ) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const fileRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Attachment Upload"/.exec(fnSnap.data.untrusted_content)?.[1];
      const dlRef = /(@e\d+)\s+\[link[^\]]*\]\s+"Download Service Account"/.exec(fnSnap.data.untrusted_content)?.[1];
      assert.ok(dlRef, fnSnap.data.untrusted_content);

      // Upload rejection on .env & success on normal file
      if (fileRef) {
        const badUpload = await runKuroko(
          ['act', 'browser-upload', fileRef, '--file', '.env', '--snap', fnSnap.meta.snap_id],
          env,
          workDir,
        );
        assert.notEqual(badUpload.code, 0);
        const normalFile = path.join(workDir, 'upload-ok.txt');
        fs.writeFileSync(normalFile, 'hello upload', 'utf8');
        const goodUpload = await runKuroko(
          ['act', 'browser-upload', fileRef, '--file', 'upload-ok.txt', '--snap', fnSnap.meta.snap_id],
          env,
          workDir,
        );
        assert.equal(goodUpload.code, 0, goodUpload.stderr);
        const afterUp = await runKuroko(['browser', 'snapshot'], env, workDir);
        assert.ok(afterUp.stdout.includes('UPLOADED_FILE=upload-ok.txt'), afterUp.stdout);
      }

      // Click download link, wait for file in isolated downloads dir, blind-capture & shred into Vault!
      const dlSnap2 = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--json'], env, workDir)).stdout,
      ) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const dlRef2 = /(@e\d+)\s+\[link[^\]]*\]\s+"Download Service Account"/.exec(dlSnap2.data.untrusted_content)?.[1]!;
      assert.equal(
        (await runKuroko(['act', 'browser-click', dlRef2, '--snap', dlSnap2.meta.snap_id, '--expect', 'Download Service Account'], env, workDir)).code,
        0,
      );
      // Poll briefly for Chrome download flush
      let dlListOut = '';
      for (let i = 0; i < 15; i++) {
        const r = await runKuroko(['browser', 'downloads'], env, workDir);
        dlListOut = r.stdout;
        if (dlListOut.includes('gcp-sa-key.json')) break;
        await new Promise((res) => setTimeout(res, 200));
      }
      assert.ok(dlListOut.includes('gcp-sa-key.json'), dlListOut);

      const capDlRes = await runKuroko(
        ['act', 'vault-capture-download', '--as', 'GCP_SA_KEY', '--file', 'gcp-sa-key.json'],
        env,
        workDir,
      );
      assert.equal(capDlRes.code, 0, capDlRes.stderr);
      assert.ok(capDlRes.stdout.includes('shredded=true'));
      assert.ok(!capDlRes.stdout.includes('DOWNLOAD_CRED_SECRET_XYZ99887766'));
      assert.ok((await vault.getSecretInternal('GCP_SA_KEY'))?.includes('DOWNLOAD_CRED_SECRET_XYZ99887766'));
      assert.ok(!(await runKuroko(['browser', 'downloads'], env, workDir)).stdout.includes('gcp-sa-key.json'));

      // Redacted browser network log
      const netAll = await runKuroko(['browser', 'network'], env, workDir);
      assert.equal(netAll.code, 0, netAll.stderr);
      assert.ok(netAll.stdout.includes('/api/net-ping'), netAll.stdout);
      assert.ok(!netAll.stdout.includes('net_secret_888'), 'Network log leaked query token!');
      const netErrs = await runKuroko(['browser', 'network', '--errors-only'], env, workDir);
      assert.equal(netErrs.code, 0, netErrs.stderr);
      assert.ok(netErrs.stdout.includes('/api/net-missing'), netErrs.stdout);
      assert.ok(!netErrs.stdout.includes('/api/net-ping'), netErrs.stdout);

      // 24. Policy Lock anti-tamper guard + P0-2 Control-Plane IPC auth + Ephemeral Allow + YOLO Mode switch
      assert.equal((await runKuroko(['policy', 'lock'], env, workDir)).code, 0);
      const origPolBytes = fs.readFileSync(paths.policyFile, 'utf8');
      fs.appendFileSync(paths.policyFile, '\n# rogue edit\n', 'utf8');
      const blockedTamper = await runKuroko(['browser', 'tabs'], env, workDir);
      assert.notEqual(blockedTamper.code, 0);
      assert.ok(blockedTamper.stderr.includes('POLICY_TAMPERED'), blockedTamper.stderr);
      // P0-3: Tampered policy.yaml also blocks local `kuroko run` & `act env-write`!
      const runTampered = await runKuroko(['run', '--with', 'RESEND_API_KEY', '--', process.execPath, '-e', 'console.log(1)'], env, workDir);
      assert.notEqual(runTampered.code, 0);
      assert.ok(runTampered.stderr.includes('POLICY_TAMPERED'), runTampered.stderr);
      fs.writeFileSync(paths.policyFile, origPolBytes, 'utf8');
      assert.equal((await runKuroko(['browser', 'tabs'], env, workDir)).code, 0);

      // P0-2: Unprivileged non-TTY Agent cannot unlock policy, add allowlist, switch to YOLO, or mutate accounts/vault!
      const unauthUnlock = await runKuroko(['policy', 'unlock'], env, workDir);
      assert.notEqual(unauthUnlock.code, 0);
      assert.ok(unauthUnlock.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthUnlock.stderr);
      assert.equal((await runKuroko(['policy', 'unlock'], adminEnv, workDir)).code, 0);

      const unauthAllow = await runKuroko(['allow', 'dev-ephemeral.local:4000', '--ttl', '5m'], env, workDir);
      assert.notEqual(unauthAllow.code, 0);
      assert.ok(unauthAllow.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthAllow.stderr);
      assert.equal((await runKuroko(['allow', 'dev-ephemeral.local:4000', '--ttl', '5m'], adminEnv, workDir)).code, 0);
      const allowList = await runKuroko(['allow', 'list'], env, workDir);
      assert.ok(allowList.stdout.includes('dev-ephemeral.local:4000'));
      assert.equal((await runKuroko(['allow', 'remove', 'dev-ephemeral.local:4000'], env, workDir)).code, 0);

      const unauthYolo = await runKuroko(['mode', 'yolo'], env, workDir);
      assert.notEqual(unauthYolo.code, 0);
      assert.ok(unauthYolo.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthYolo.stderr);
      assert.equal((await runKuroko(['mode', 'yolo'], adminEnv, workDir)).code, 0);
      assert.ok((await runKuroko(['mode', 'status'], env, workDir)).stdout.includes('permission mode: yolo'));
      assert.equal((await runKuroko(['mode', 'standard'], env, workDir)).code, 0);

      // 24b. Unified Account Center + Per-Account Permission Enforcement + Capabilities + Global Kill-Switch
      const unauthAddAcct = await runKuroko(
        ['account', 'add', 'local-demo-acct', '--domain', `127.0.0.1:${port}`, '--plugin', 'local-demo', '--username', 'tester@local.dev', '--permission', 'read-only'],
        env,
        workDir,
      );
      assert.notEqual(unauthAddAcct.code, 0);
      assert.ok(unauthAddAcct.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthAddAcct.stderr);

      const addAcct = await runKuroko(
        ['account', 'add', 'local-demo-acct', '--domain', `127.0.0.1:${port}`, '--plugin', 'local-demo', '--username', 'tester@local.dev', '--permission', 'read-only'],
        adminEnv,
        workDir,
      );
      assert.equal(addAcct.code, 0, addAcct.stderr);
      const capsOut = await runKuroko(['capabilities', '--json'], env, workDir);
      assert.equal(capsOut.code, 0, capsOut.stderr);
      assert.ok(capsOut.stdout.includes('local-demo-acct'));

      // Because local-demo-acct is read-only, `kuroko get api local-demo ping` succeeds, while `kuroko act api local-demo do-write` MUST be blocked!
      assert.equal((await runKuroko(['get', 'api', 'local-demo', 'ping'], env, workDir)).code, 0);
      const blockedWriteByAcct = await runKuroko(['act', 'api', 'local-demo', 'do-write'], env, workDir);
      assert.notEqual(blockedWriteByAcct.code, 0);
      assert.ok(blockedWriteByAcct.stderr.includes('BLOCKED_BY_POLICY'));

      // P0-2: Agent cannot self-elevate account permission; authorized human can!
      const unauthPerm = await runKuroko(['account', 'set-perm', 'local-demo-acct', 'autonomous'], env, workDir);
      assert.notEqual(unauthPerm.code, 0);
      assert.ok(unauthPerm.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthPerm.stderr);
      assert.equal((await runKuroko(['account', 'set-perm', 'local-demo-acct', 'autonomous'], adminEnv, workDir)).code, 0);
      assert.equal((await runKuroko(['act', 'api', 'local-demo', 'do-write'], env, workDir)).code, 0);

      // Watch Done on an account profile automatically marks that account's session as verified!
      const acctWatchRes = await runKuroko(['browser', 'watch', '--profile', 'acct-local-demo-acct', '--json'], env, workDir);
      assert.equal(acctWatchRes.code, 0, acctWatchRes.stderr);
      const acctWatchJson = JSON.parse(acctWatchRes.stdout) as { ok: boolean; data: { url: string; port: number } };
      const acctWatchUrl = new URL(acctWatchJson.data.url);
      const acctWatchToken = acctWatchUrl.searchParams.get('token') ?? '';
      const acctWatchHtml = await (await fetch(acctWatchJson.data.url)).text();
      assert.ok(acctWatchHtml.includes('local-demo-acct'));
      const doneRes = await fetch(
        `http://127.0.0.1:${acctWatchJson.data.port}/done?token=${encodeURIComponent(acctWatchToken)}`,
        { method: 'POST', headers: { 'X-Kuroko-Token': acctWatchToken } },
      );
      assert.equal(doneRes.status, 200);
      const doneJson = (await doneRes.json()) as { ok: boolean; sessionVerified: boolean };
      assert.equal(doneJson.ok, true);
      assert.equal(doneJson.sessionVerified, true);
      const capsAfterDone = JSON.parse((await runKuroko(['capabilities', '--json'], env, workDir)).stdout) as {
        accounts: Array<{ id: string; sessionVerifiedAt?: string }>;
      };
      const verifiedAcct = capsAfterDone.accounts.find((a) => a.id === 'local-demo-acct');
      assert.ok(Boolean(verifiedAcct?.sessionVerifiedAt), 'expected Watch Done to auto-verify account session');
      await runKuroko(['browser', 'close', '--profile', 'acct-local-demo-acct'], env, workDir);

      // Global Kill-Switch (`kuroko pause`) blocks browser, `kuroko run`, and `act env-write`; Agent cannot self-resume!
      assert.equal((await runKuroko(['pause'], env, workDir)).code, 0);
      const pausedTabs = await runKuroko(['browser', 'tabs'], env, workDir);
      assert.notEqual(pausedTabs.code, 0);
      assert.ok(pausedTabs.stderr.includes('BLOCKED_BY_POLICY'));
      // P0-3: `kuroko run` & `act env-write` MUST obey Global Kill-Switch!
      const pausedRun = await runKuroko(['run', '--with', 'RESEND_API_KEY', '--', process.execPath, testScript], env, workDir);
      assert.notEqual(pausedRun.code, 0);
      assert.ok(pausedRun.stderr.includes('BLOCKED_BY_POLICY'), pausedRun.stderr);
      const pausedEnvWrite = await runKuroko(['act', 'env-write', '--key', 'RESEND_API_KEY', '--file', '.env'], env, workDir);
      assert.notEqual(pausedEnvWrite.code, 0);
      assert.ok(pausedEnvWrite.stderr.includes('BLOCKED_BY_POLICY'), pausedEnvWrite.stderr);

      // P0-2: Agent cannot call `kuroko resume` without admin auth!
      const unauthResume = await runKuroko(['resume'], env, workDir);
      assert.notEqual(unauthResume.code, 0);
      assert.ok(unauthResume.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthResume.stderr);
      assert.equal((await runKuroko(['resume'], adminEnv, workDir)).code, 0);
      assert.equal((await runKuroko(['browser', 'tabs'], env, workDir)).code, 0);

      // P0-2: Agent cannot remove account or delete vault key without admin auth!
      const unauthRmAcct = await runKuroko(['account', 'remove', 'local-demo-acct'], env, workDir);
      assert.notEqual(unauthRmAcct.code, 0);
      assert.ok(unauthRmAcct.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthRmAcct.stderr);
      assert.equal((await runKuroko(['account', 'remove', 'local-demo-acct'], adminEnv, workDir)).code, 0);

      const unauthDelVault = await runKuroko(['vault', 'delete', 'UI_ADDED_KEY'], env, workDir);
      assert.notEqual(unauthDelVault.code, 0);
      assert.ok(unauthDelVault.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthDelVault.stderr);
      assert.equal((await runKuroko(['vault', 'delete', 'UI_ADDED_KEY'], adminEnv, workDir)).code, 0);

      // 25. Audit log contains entries and ZERO plaintext secrets (including magic link, handoff, UI vault, TOTP & downloads!)
      const auditRaw = fs.readFileSync(paths.auditFile, 'utf8');
      assert.ok(auditRaw.includes('act.vaultCapture'));
      assert.ok(auditRaw.includes('act.browserFillSecret'));
      assert.ok(auditRaw.includes('act.browserFillTotp'));
      assert.ok(auditRaw.includes('act.vaultCaptureDownload'));
      assert.ok(auditRaw.includes('act.mailOpenLink'));
      assert.ok(auditRaw.includes('browser.watch'));
      assert.ok(auditRaw.includes('account.sessionVerified'));
      assert.ok(auditRaw.includes('browser.network'));
      assert.ok(auditRaw.includes('browser.handoff.import'));
      assert.ok(auditRaw.includes('browser.waitHuman'));
      assert.ok(auditRaw.includes('ui.start'));
      assert.ok(auditRaw.includes('ui.ctxMount'));
      assert.ok(auditRaw.includes('ui.vaultSet'));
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
