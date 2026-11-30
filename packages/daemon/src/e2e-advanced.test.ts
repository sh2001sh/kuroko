import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_CONFIG,
  DEFAULT_POLICY,
  ensureKurokoDirs,
  getKurokoPaths,
  saveConfig,
  savePolicy,
} from '@kuroko/core';
import { EnvelopeVault, generateTotpCode } from '@kuroko/vault';
import { detectBrowserExecutable } from './browser-launcher.js';
import { KurokoDaemonServer } from './daemon-server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliEntry = path.resolve(__dirname, '..', '..', 'cli', 'dist', 'bin.js');

function runKuroko(
  args: string[],
  env: NodeJS.ProcessEnv,
  cwd: string,
  stdinText?: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliEntry, ...args], {
      cwd,
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += String(d)));
    child.stderr.on('data', (d) => (stderr += String(d)));
    child.once('error', reject);
    child.once('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
    if (stdinText !== undefined) {
      child.stdin.write(stdinText);
    }
    child.stdin.end();
  });
}

describe('kuroko real-Chrome advanced E2E (auto-login, phishing block, multi-profile isolation, multi-tab & concurrency)', () => {
  it('completes account auto-login, blocks phishing-origin auto-login, isolates multi-profile cookies, manages tabs & serializes concurrent calls', async (t) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-e2e-adv-'));
    const homeDir = path.join(tmp, 'home');
    const workDir = path.join(tmp, 'work');
    fs.mkdirSync(workDir, { recursive: true });

    const paths = getKurokoPaths(homeDir);
    ensureKurokoDirs(paths);

    let hasBrowser = true;
    try {
      detectBrowserExecutable(paths, DEFAULT_CONFIG);
    } catch {
      hasBrowser = false;
    }
    if (!hasBrowser) {
      fs.rmSync(tmp, { recursive: true, force: true });
      t.skip('No local Chromium browser installed');
      return;
    }

    const expectedPw = ['AutoLogin', 'StrongPw', '2026!'].join('_');
    const totpSeed = 'JBSWY3DPEHPK3PXP';

    // Primary mock site
    const appServer = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (url.pathname === '/login-full') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><head><title>Real App Login</title></head><body>
          <h1>Sign In</h1>
          <label for="u">Email Address</label><input id="u" type="text" />
          <label for="p">Password</label><input id="p" type="password" />
          <label for="o">TOTP Authenticator Code</label><input id="o" type="text" />
          <button id="submit" onclick="verify()">Sign In</button>
          <div id="status">PENDING</div>
          <script>
            async function verify() {
              const r = await fetch('/api/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  user: document.getElementById('u').value,
                  pw: document.getElementById('p').value,
                  otp: document.getElementById('o').value
                })
              });
              const j = await r.json();
              document.getElementById('status').textContent = j.ok ? 'LOGIN_SUCCESS=YES' : 'LOGIN_FAIL=' + j.reason;
            }
          </script>
        </body></html>`);
        return;
      }

      if (url.pathname === '/api/login' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { user: string; pw: string; otp: string };
          const nowOtp = generateTotpCode(totpSeed).code;
          const prevOtp = generateTotpCode(totpSeed, Date.now() - 30_000).code;
          const otpOk = body.otp === nowOtp || body.otp === prevOtp;
          const ok = body.user === 'alice@example.dev' && body.pw === expectedPw && otpOk;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok, reason: ok ? '' : `u=${body.user},pwLen=${body.pw.length},otpOk=${otpOk}` }));
        });
        return;
      }

      if (url.pathname === '/set-cookie') {
        const val = url.searchParams.get('val') ?? 'none';
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': `kuroko_sess=${val}; Path=/`,
        });
        res.end(`<!doctype html><html><head><title>Set Cookie</title></head><body><p>COOKIE_SET=${val}</p></body></html>`);
        return;
      }

      if (url.pathname === '/show-cookie') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(
          `<!doctype html><html><head><title>Show Cookie</title></head><body><p>SEEN_COOKIE=${req.headers.cookie ?? 'NONE'}</p></body></html>`,
        );
        return;
      }

      if (url.pathname === '/tabs-home') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><head><title>Tab One</title></head><body>
          <h1>Tab One Home</h1>
          <a href="/tabs-second" target="_blank" rel="noopener">Open Second Tab</a>
          <div style="height: 2400px;">Long content</div>
        </body></html>`);
        return;
      }

      if (url.pathname === '/tabs-second') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><head><title>Tab Two</title></head><body><h1>Tab Two Loaded</h1></body></html>`);
        return;
      }

      res.writeHead(404);
      res.end('not found');
    });

    // Second server on a DIFFERENT port simulating a phishing origin
    const phishServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><head><title>Lookalike Phish Login</title></head><body>
        <label for="u">Email Address</label><input id="u" type="text" />
        <label for="p">Password</label><input id="p" type="password" />
        <label for="o">TOTP Authenticator Code</label><input id="o" type="text" />
      </body></html>`);
    });

    await new Promise<void>((resolve) => appServer.listen(0, '127.0.0.1', resolve));
    await new Promise<void>((resolve) => phishServer.listen(0, '127.0.0.1', resolve));
    const appPort = (appServer.address() as { port: number }).port;
    const phishPort = (phishServer.address() as { port: number }).port;
    const appBase = `http://127.0.0.1:${appPort}`;
    const phishBase = `http://127.0.0.1:${phishPort}`;

    const cfg = structuredClone(DEFAULT_CONFIG);
    cfg.browser.mode = 'headless';
    cfg.vault.provider = 'file-key';
    saveConfig(paths, cfg);

    const pol = structuredClone(DEFAULT_POLICY);
    pol.browser.allow_hosts = [`127.0.0.1:${appPort}`, `127.0.0.1:${phishPort}`];
    savePolicy(paths, pol);

    const daemon = new KurokoDaemonServer(paths);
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
      // 1. CLI `vault set` & `vault totp-set` reject non-TTY unprivileged Agent, accept authorized admin!
      const unauthVaultSet = await runKuroko(
        ['vault', 'set', 'ROGUE_KEY', '--site', `127.0.0.1:${appPort}`],
        env,
        workDir,
        'rogue-val\n',
      );
      assert.notEqual(unauthVaultSet.code, 0);
      assert.ok(unauthVaultSet.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthVaultSet.stderr);

      // Enroll real account with username, password, and TOTP bound strictly to 127.0.0.1:<appPort>
      const addAlpha = await runKuroko(
        [
          'account',
          'add',
          'alpha',
          '--domain',
          `127.0.0.1:${appPort}`,
          '--username',
          'alice@example.dev',
          '--permission',
          'autonomous',
          '--password-stdin',
        ],
        adminEnv,
        workDir,
        `${expectedPw}\n`,
      );
      assert.equal(addAlpha.code, 0, addAlpha.stderr);

      const addTotp = await runKuroko(
        ['account', 'add', 'alpha', '--domain', `127.0.0.1:${appPort}`, '--totp-stdin'],
        adminEnv,
        workDir,
        `${totpSeed}\n`,
      );
      assert.equal(addTotp.code, 0, addTotp.stderr);

      // 2. Real Chrome `account open` + `account auto-login` fills username + password + live RFC 6238 TOTP cleanly!
      const openAlpha = await runKuroko(['account', 'open', 'alpha', `${appBase}/login-full`], env, workDir);
      assert.equal(openAlpha.code, 0, openAlpha.stderr);

      const autoRes = await runKuroko(['account', 'auto-login', 'alpha'], env, workDir);
      assert.equal(autoRes.code, 0, autoRes.stderr);
      assert.ok(autoRes.stdout.includes('username->'), autoRes.stdout);
      assert.ok(autoRes.stdout.includes('password->'), autoRes.stdout);
      assert.ok(autoRes.stdout.includes('totp->'), autoRes.stdout);
      assert.ok(!autoRes.stdout.includes(expectedPw), 'auto-login leaked plaintext password!');
      assert.ok(!autoRes.stdout.includes(totpSeed), 'auto-login leaked plaintext TOTP seed!');

      const loginSnap = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--profile', 'acct-alpha', '--json'], env, workDir)).stdout,
      ) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const signInRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Sign In"/.exec(loginSnap.data.untrusted_content)?.[1];
      assert.ok(signInRef, loginSnap.data.untrusted_content);

      const clickSignIn = await runKuroko(
        ['act', 'browser-click', signInRef, '--profile', 'acct-alpha', '--snap', loginSnap.meta.snap_id, '--expect', 'Sign In'],
        env,
        workDir,
      );
      assert.equal(clickSignIn.code, 0, clickSignIn.stderr);
      await runKuroko(['act', 'browser-wait', '--profile', 'acct-alpha', '--text', 'LOGIN_SUCCESS=YES', '--timeout', '3000'], env, workDir);
      const afterLogin = await runKuroko(['browser', 'snapshot', '--profile', 'acct-alpha'], env, workDir);
      assert.ok(afterLogin.stdout.includes('LOGIN_SUCCESS=YES'), afterLogin.stdout);

      // 3. Phishing-origin protection during `account auto-login`: navigating to phishPort MUST block password & TOTP injection!
      assert.equal((await runKuroko(['browser', 'open', `${phishBase}/login-full`, '--profile', 'acct-alpha'], env, workDir)).code, 0);
      const phishAuto = await runKuroko(['account', 'auto-login', 'alpha'], env, workDir);
      assert.notEqual(phishAuto.code, 0);
      assert.ok(phishAuto.stderr.includes('BLOCKED_BY_POLICY'), phishAuto.stderr);

      // 4. Per-account real-browser enforcement: read-only blocks click, paused blocks snapshot & open!
      assert.equal((await runKuroko(['account', 'set-perm', 'alpha', 'read-only'], adminEnv, workDir)).code, 0);
      const roSnap = await runKuroko(['browser', 'snapshot', '--profile', 'acct-alpha', '--json'], env, workDir);
      assert.equal(roSnap.code, 0, roSnap.stderr);
      const roClick = await runKuroko(['act', 'browser-click', '@e1', '--profile', 'acct-alpha'], env, workDir);
      assert.notEqual(roClick.code, 0);
      assert.ok(roClick.stderr.includes('BLOCKED_BY_POLICY'), roClick.stderr);

      assert.equal((await runKuroko(['account', 'set-perm', 'alpha', 'paused'], adminEnv, workDir)).code, 0);
      const pausedSnap = await runKuroko(['browser', 'snapshot', '--profile', 'acct-alpha'], env, workDir);
      assert.notEqual(pausedSnap.code, 0);
      assert.ok(pausedSnap.stderr.includes('BLOCKED_BY_POLICY'), pausedSnap.stderr);
      const pausedOpen = await runKuroko(['browser', 'open', `${appBase}/tabs-home`, '--profile', 'acct-alpha'], env, workDir);
      assert.notEqual(pausedOpen.code, 0);
      assert.ok(pausedOpen.stderr.includes('BLOCKED_BY_POLICY'), pausedOpen.stderr);

      assert.equal((await runKuroko(['account', 'set-perm', 'alpha', 'autonomous'], adminEnv, workDir)).code, 0);

      // 5. Multi-profile Cookie Isolation (`acct-alpha` vs `acct-beta`)
      assert.equal((await runKuroko(['browser', 'open', `${appBase}/set-cookie?val=ALPHA_ONLY`, '--profile', 'acct-alpha'], env, workDir)).code, 0);
      assert.equal((await runKuroko(['browser', 'open', `${appBase}/set-cookie?val=BETA_ONLY`, '--profile', 'acct-beta'], env, workDir)).code, 0);

      assert.equal((await runKuroko(['browser', 'open', `${appBase}/show-cookie`, '--profile', 'acct-alpha'], env, workDir)).code, 0);
      const alphaCookieSnap = await runKuroko(['browser', 'snapshot', '--profile', 'acct-alpha'], env, workDir);
      assert.ok(alphaCookieSnap.stdout.includes('ALPHA_ONLY'), alphaCookieSnap.stdout);
      assert.ok(!alphaCookieSnap.stdout.includes('BETA_ONLY'), 'Cookie leaked from acct-beta into acct-alpha!');

      assert.equal((await runKuroko(['browser', 'open', `${appBase}/show-cookie`, '--profile', 'acct-beta'], env, workDir)).code, 0);
      const betaCookieSnap = await runKuroko(['browser', 'snapshot', '--profile', 'acct-beta'], env, workDir);
      assert.ok(betaCookieSnap.stdout.includes('BETA_ONLY'), betaCookieSnap.stdout);
      assert.ok(!betaCookieSnap.stdout.includes('ALPHA_ONLY'), 'Cookie leaked from acct-alpha into acct-beta!');

      // 6. Multi-tab switching + browser-scroll + browser-press + concurrent same-profile serialization
      assert.equal((await runKuroko(['browser', 'open', `${appBase}/tabs-home`, '--profile', 'acct-alpha'], env, workDir)).code, 0);
      const tabHomeSnap = JSON.parse(
        (await runKuroko(['browser', 'snapshot', '--profile', 'acct-alpha', '--json'], env, workDir)).stdout,
      ) as { meta: { snap_id: string }; data: { untrusted_content: string } };
      const linkRef = /(@e\d+)\s+\[link[^\]]*\]\s+"Open Second Tab"/.exec(tabHomeSnap.data.untrusted_content)?.[1];
      assert.ok(linkRef, tabHomeSnap.data.untrusted_content);

      assert.equal(
        (await runKuroko(['act', 'browser-click', linkRef, '--profile', 'acct-alpha', '--snap', tabHomeSnap.meta.snap_id, '--expect', 'Open Second Tab'], env, workDir)).code,
        0,
      );
      await runKuroko(['act', 'browser-wait', '--profile', 'acct-alpha', '--ms', '500'], env, workDir);

      const tabsJson = JSON.parse(
        (await runKuroko(['browser', 'tabs', '--profile', 'acct-alpha', '--json'], env, workDir)).stdout,
      ) as { data: { tabs: Array<{ targetId: string; url: string; active: boolean }> } };
      assert.ok(tabsJson.data.tabs.length >= 2, `Expected >=2 tabs, got ${JSON.stringify(tabsJson.data.tabs)}`);
      const tabTwo = tabsJson.data.tabs.find((tab) => tab.url.includes('/tabs-second'));
      assert.ok(tabTwo, `Second tab not found in ${JSON.stringify(tabsJson.data.tabs)}`);

      assert.equal(
        (await runKuroko(['browser', 'switch-tab', tabTwo.targetId, '--profile', 'acct-alpha'], env, workDir)).code,
        0,
      );
      const tabTwoSnap = await runKuroko(['browser', 'snapshot', '--profile', 'acct-alpha'], env, workDir);
      assert.ok(tabTwoSnap.stdout.includes('Tab Two Loaded'), tabTwoSnap.stdout);

      assert.equal((await runKuroko(['act', 'browser-scroll', 'down', '--amount', '300', '--profile', 'acct-alpha'], env, workDir)).code, 0);
      assert.equal((await runKuroko(['act', 'browser-press', 'Escape', '--profile', 'acct-alpha'], env, workDir)).code, 0);

      // Concurrent commands targeting the SAME profile serialize cleanly without CDP race errors
      const concurrentResults = await Promise.all([
        runKuroko(['browser', 'snapshot', '--profile', 'acct-alpha'], env, workDir),
        runKuroko(['browser', 'tabs', '--profile', 'acct-alpha'], env, workDir),
        runKuroko(['browser', 'snapshot', '--profile', 'acct-alpha'], env, workDir),
      ]);
      for (const r of concurrentResults) {
        assert.equal(r.code, 0, `Concurrent same-profile command failed: ${r.stderr}`);
      }

      // Audit log never contains plaintext password or TOTP seed
      const auditRaw = fs.readFileSync(paths.auditFile, 'utf8');
      assert.ok(auditRaw.includes('account.autoLogin'));
      assert.ok(!auditRaw.includes(expectedPw));
      assert.ok(!auditRaw.includes(totpSeed));

      // Verify Vault stored password intact
      const vault = new EnvelopeVault(paths, 'file-key');
      assert.equal(await vault.getSecretInternal(`site:127.0.0.1_${appPort}:password`), expectedPw);
    } finally {
      await daemon.stop();
      appServer.close();
      phishServer.close();
      await new Promise((r) => setTimeout(r, 300));
      try {
        fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
      } catch {
        // best-effort temp cleanup on Windows file locks
      }
    }
  });
});
