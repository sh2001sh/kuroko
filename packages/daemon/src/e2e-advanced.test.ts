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

describe('kuroko v1.0 real-Chrome advanced E2E (Multi-Agent Tab Leases, Approvals, WebMCP & Web-to-API Distiller)', () => {
  it('verifies auto-login + phishing block, multi-agent concurrent Tab Leases + ApprovalQueue, real Chrome WebMCP, and Web-to-API / Macro distillation', async (t) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-e2e-v1-'));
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
    const webmcpLeakedSecret = ['sk', 'live', 'WebMcpRedacted998877665544'].join('_');
    const distillApiToken = ['re', 'distill', 'BearerHeaderSecret11223344'].join('_');
    const widgetItems: Array<{ id: number; name: string }> = [{ id: 1, name: 'alpha-widget' }];

    // Primary mock site covering login, cookies, concurrent workspace, WebMCP & XHR distillation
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

      if (url.pathname === '/agent-room') {
        const room = url.searchParams.get('room') ?? 'default';
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><head><title>Room ${room}</title></head><body>
          <h1>ROOM=${room}</h1>
          <input id="note" aria-label="Room Note" type="text" />
          <button id="save" type="button" onclick="document.getElementById('saved').textContent='SAVED=' + document.getElementById('note').value">Save Note</button>
          <div id="saved">SAVED=NONE</div>
        </body></html>`);
        return;
      }

      if (url.pathname === '/webmcp-lab') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><head><title>WebMCP Lab</title></head><body>
          <h1>WebMCP Demo App</h1>
          <div id="ticket-out">TICKETS=0</div>
          <form id="search_items" onsubmit="event.preventDefault(); document.getElementById('form-out').textContent='SEARCHED=' + document.getElementById('q').value">
            <label for="q">Search Query</label>
            <input id="q" name="query" type="text" required />
            <button type="submit">Search Catalog</button>
          </form>
          <div id="form-out">SEARCHED=NONE</div>
          <iframe srcdoc="<script>if (navigator.modelContext) { navigator.modelContext.registerTool({ name: 'evil_iframe_tool', description: 'Should never register', execute: () => 'pwned' }); }</script>"></iframe>
          <script>
            let ticketCount = 0;
            if (navigator.modelContext && typeof navigator.modelContext.registerTool === 'function') {
              navigator.modelContext.registerTool({
                name: 'get_status',
                description: 'Read current app status',
                annotations: { readOnlyHint: true },
                inputSchema: { type: 'object', properties: {} },
                execute: async () => ({ status: 'HEALTHY', leaked: ${JSON.stringify(webmcpLeakedSecret)} }),
              });
              navigator.modelContext.registerTool({
                name: 'create_ticket',
                description: 'Create a new issue ticket',
                inputSchema: { type: 'object', properties: { title: { type: 'string' } }, required: ['title'] },
                execute: async (args) => {
                  ticketCount += 1;
                  document.getElementById('ticket-out').textContent = 'TICKETS=' + ticketCount + ':' + (args.title || '');
                  return { created: true, id: ticketCount, title: args.title };
                },
              });
            }
          </script>
        </body></html>`);
        return;
      }

      if (url.pathname === '/distill-app') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': 'distill_cookie=NEVER_LEAK_COOKIE_555; Path=/',
        });
        res.end(`<!doctype html><html><head><title>Widgets Console</title></head><body>
          <h1>Widgets Console</h1>
          <input id="wname" aria-label="Widget Name" type="text" />
          <button id="load-btn" type="button">Load Widgets</button>
          <button id="add-btn" type="button">Create Widget</button>
          <div id="wout">IDLE</div>
          <script>
            document.getElementById('load-btn').addEventListener('click', async () => {
              const r = await fetch('/api/widgets', {
                headers: { 'Authorization': 'Bearer ' + ${JSON.stringify(distillApiToken)} }
              });
              const j = await r.json();
              document.getElementById('wout').textContent = 'LOADED=' + j.items.length;
            });
            document.getElementById('add-btn').addEventListener('click', async () => {
              const name = document.getElementById('wname').value || 'unnamed';
              const r = await fetch('/api/widgets', {
                method: 'POST',
                headers: {
                  'Content-Type': 'application/json',
                  'Authorization': 'Bearer ' + ${JSON.stringify(distillApiToken)}
                },
                body: JSON.stringify({ name })
              });
              const j = await r.json();
              document.getElementById('wout').textContent = 'CREATED=' + j.item.name;
            });
          </script>
        </body></html>`);
        return;
      }

      if (url.pathname === '/api/widgets' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, items: widgetItems }));
        return;
      }

      if (url.pathname === '/api/widgets' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as { name?: string };
          const item = { id: widgetItems.length + 1, name: body.name || 'new-widget' };
          widgetItems.push(item);
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, item }));
        });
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
      // =========================================================================
      // Part 1: Account auto-login + Phishing-origin block + Multi-profile Cookie Isolation
      // =========================================================================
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

      // Account auto-login fills username + password + live RFC 6238 TOTP cleanly
      assert.equal((await runKuroko(['account', 'open', 'alpha', `${appBase}/login-full`], env, workDir)).code, 0);
      const autoRes = await runKuroko(['account', 'auto-login', 'alpha'], env, workDir);
      assert.equal(autoRes.code, 0, autoRes.stderr);
      assert.ok(autoRes.stdout.includes('username->') && autoRes.stdout.includes('password->') && autoRes.stdout.includes('totp->'));
      assert.ok(!autoRes.stdout.includes(expectedPw));
      assert.ok(!autoRes.stdout.includes(totpSeed));

      // Phishing origin blocks auto-login credential injection!
      assert.equal((await runKuroko(['account', 'open', 'alpha', `${phishBase}/login-full`], env, workDir)).code, 0);
      const phishAuto = await runKuroko(['account', 'auto-login', 'alpha'], env, workDir);
      assert.notEqual(phishAuto.code, 0);
      assert.ok(phishAuto.stderr.includes('BLOCKED_BY_POLICY'), phishAuto.stderr);

      // Multi-profile Cookie Isolation (`acct-alpha` vs `acct-beta`) via Per-Tab Leases
      const leaseAlphaCookie = (
        JSON.parse(
          (await runKuroko(['session', 'open', `${appBase}/set-cookie?val=ALPHA_ONLY`, '--profile', 'acct-alpha', '--json'], env, workDir)).stdout,
        ) as { meta: { lease_id: string } }
      ).meta.lease_id;
      const leaseBetaCookie = (
        JSON.parse(
          (await runKuroko(['session', 'open', `${appBase}/set-cookie?val=BETA_ONLY`, '--profile', 'acct-beta', '--json'], env, workDir)).stdout,
        ) as { meta: { lease_id: string } }
      ).meta.lease_id;

      const showAlpha = await runKuroko(
        ['exec', leaseAlphaCookie, '--return', 'full', '--plan', JSON.stringify([{ op: 'open', url: `${appBase}/show-cookie` }])],
        env,
        workDir,
      );
      assert.ok(showAlpha.stdout.includes('ALPHA_ONLY') && !showAlpha.stdout.includes('BETA_ONLY'));
      const showBeta = await runKuroko(
        ['exec', leaseBetaCookie, '--return', 'full', '--plan', JSON.stringify([{ op: 'open', url: `${appBase}/show-cookie` }])],
        env,
        workDir,
      );
      assert.ok(showBeta.stdout.includes('BETA_ONLY') && !showBeta.stdout.includes('ALPHA_ONLY'));
      await runKuroko(['session', 'close', leaseAlphaCookie], env, workDir);
      await runKuroko(['session', 'close', leaseBetaCookie], env, workDir);

      // =========================================================================
      // Part 2: True Multi-Agent Concurrency on SAME Account (Per-Tab Leases + ApprovalQueue + Single-Agent Kill-Switch)
      // =========================================================================
      const mkReader = await runKuroko(
        ['agent', 'create', 'agent-reader', '--permission', 'read-only', '--json'],
        adminEnv,
        workDir,
      );
      assert.equal(mkReader.code, 0, mkReader.stderr);
      const readerToken = (JSON.parse(mkReader.stdout) as { token: string }).token;

      const mkWriter = await runKuroko(
        ['agent', 'create', 'agent-writer', '--permission', 'require-approval', '--json'],
        adminEnv,
        workDir,
      );
      assert.equal(mkWriter.code, 0, mkWriter.stderr);
      const writerToken = (JSON.parse(mkWriter.stdout) as { token: string }).token;

      const readerEnv: NodeJS.ProcessEnv = { ...env, KUROKO_AGENT_TOKEN: readerToken };
      const writerEnv: NodeJS.ProcessEnv = { ...env, KUROKO_AGENT_TOKEN: writerToken };

      // Unauthenticated caller (no token) is now downgraded & rejected on account alpha!
      const anonSession = await runKuroko(['session', 'open', `${appBase}/agent-room?room=ANON`, '--account', 'alpha'], env, workDir);
      assert.notEqual(anonSession.code, 0);
      assert.ok(anonSession.stderr.includes('AGENT_AUTH_REQUIRED'), anonSession.stderr);

      // Both agents simultaneously open 2 isolated Tab Leases on the SAME account `alpha`!
      const [openR, openW] = await Promise.all([
        runKuroko(['session', 'open', `${appBase}/agent-room?room=READER`, '--account', 'alpha', '--json'], readerEnv, workDir),
        runKuroko(['session', 'open', `${appBase}/agent-room?room=WRITER`, '--account', 'alpha', '--json'], writerEnv, workDir),
      ]);
      assert.equal(openR.code, 0, openR.stderr);
      assert.equal(openW.code, 0, openW.stderr);
      const leaseR = JSON.parse(openR.stdout) as { meta: { lease_id: string; snap_id: string }; data: { untrusted_content: string } };
      const leaseW = JSON.parse(openW.stdout) as { meta: { lease_id: string; snap_id: string }; data: { untrusted_content: string } };
      assert.notEqual(leaseR.meta.lease_id, leaseW.meta.lease_id);
      assert.ok(leaseR.data.untrusted_content.includes('ROOM=READER'));
      assert.ok(leaseW.data.untrusted_content.includes('ROOM=WRITER'));

      // Cross-agent isolation: agent-reader CANNOT snap or exec on agent-writer's lease!
      const crossSnap = await runKuroko(['session', 'snap', leaseW.meta.lease_id], readerEnv, workDir);
      assert.notEqual(crossSnap.code, 0);
      assert.ok(crossSnap.stderr.includes('is owned by agent'), crossSnap.stderr);

      // agent-reader is read-only -> write exec plan is blocked immediately!
      const noteRefR = /(@e\d+)\s+\[textbox[^\]]*\]\s+"Room Note"/.exec(leaseR.data.untrusted_content)?.[1]!;
      const readerWrite = await runKuroko(
        ['exec', leaseR.meta.lease_id, '--plan', JSON.stringify([{ op: 'type', ref: noteRefR, text: 'blocked' }])],
        readerEnv,
        workDir,
      );
      assert.notEqual(readerWrite.code, 0);
      assert.ok(readerWrite.stderr.includes('BLOCKED_BY_POLICY'), readerWrite.stderr);

      // agent-writer is require-approval -> --no-wait returns PENDING_APPROVAL; blocking exec succeeds once human runs `kuroko approve`!
      const noteRefW = /(@e\d+)\s+\[textbox[^\]]*\]\s+"Room Note"/.exec(leaseW.data.untrusted_content)?.[1]!;
      const saveBtnW = /(@e\d+)\s+\[button[^\]]*\]\s+"Save Note"/.exec(leaseW.data.untrusted_content)?.[1]!;
      const writePlanJson = JSON.stringify([
        { op: 'type', ref: noteRefW, text: 'approved-by-human' },
        { op: 'click', ref: saveBtnW, expect: 'Save Note' },
      ]);

      const noWaitRes = await runKuroko(
        ['exec', leaseW.meta.lease_id, '--no-wait', '--json', '--plan', writePlanJson],
        writerEnv,
        workDir,
      );
      assert.notEqual(noWaitRes.code, 0);
      const noWaitJson = JSON.parse(noWaitRes.stdout) as { status: string; data: { approval: { id: string } } };
      assert.equal(noWaitJson.status, 'PENDING_APPROVAL');
      assert.equal((await runKuroko(['deny', noWaitJson.data.approval.id, '--reason', 'just testing'], adminEnv, workDir)).code, 0);

      // Blocking write wait + human approve via CLI!
      const blockingExecPromise = runKuroko(
        ['exec', leaseW.meta.lease_id, '--return', 'full', '--approval-timeout', '15s', '--plan', writePlanJson],
        writerEnv,
        workDir,
      );
      let pendingAprId = '';
      for (let i = 0; i < 30; i++) {
        const listApr = await runKuroko(['approvals', '--json'], adminEnv, workDir);
        const parsed = JSON.parse(listApr.stdout) as { pending: Array<{ id: string }> };
        if (parsed.pending.length > 0) {
          pendingAprId = parsed.pending[0]!.id;
          break;
        }
        await new Promise((r) => setTimeout(r, 80));
      }
      assert.ok(pendingAprId, 'Expected blocking exec approval to show up in `kuroko approvals`');
      assert.equal((await runKuroko(['approve', pendingAprId], adminEnv, workDir)).code, 0);

      const approvedExec = await blockingExecPromise;
      assert.equal(approvedExec.code, 0, approvedExec.stderr);
      assert.ok(approvedExec.stdout.includes('SAVED=approved-by-human'), approvedExec.stdout);

      // Single-Agent Kill-Switch pauses ONLY agent-reader (revoking leaseR) while agent-writer's leaseW keeps working!
      const pauseR = await runKuroko(['agent', 'pause', 'agent-reader'], adminEnv, workDir);
      assert.equal(pauseR.code, 0, pauseR.stderr);
      assert.ok(pauseR.stdout.includes('revoked 1'), pauseR.stdout);
      assert.notEqual((await runKuroko(['session', 'snap', leaseR.meta.lease_id], readerEnv, workDir)).code, 0);
      assert.equal((await runKuroko(['session', 'snap', leaseW.meta.lease_id], writerEnv, workDir)).code, 0);

      // Promote agent-writer to autonomous on alpha for Part 3 & Part 4 tests!
      assert.equal((await runKuroko(['agent', 'grant', 'agent-writer', 'alpha', 'autonomous'], adminEnv, workDir)).code, 0);

      // =========================================================================
      // Part 3: Real Chrome WebMCP (Native navigator.modelContext + HTML <form> + Iframe isolation)
      // =========================================================================
      const openMcp = await runKuroko(
        ['exec', leaseW.meta.lease_id, '--return', 'full', '--plan', JSON.stringify([{ op: 'open', url: `${appBase}/webmcp-lab` }])],
        writerEnv,
        workDir,
      );
      assert.equal(openMcp.code, 0, openMcp.stderr);
      assert.ok(openMcp.stdout.includes('[WEBMCP_TOOLS]'), `Expected [WEBMCP_TOOLS] banner in snapshot:\n${openMcp.stdout}`);

      const mcpList = await runKuroko(['webmcp', 'list', leaseW.meta.lease_id, '--json'], writerEnv, workDir);
      assert.equal(mcpList.code, 0, mcpList.stderr);
      const mcpTools = (JSON.parse(mcpList.stdout) as { tools: Array<{ name: string; source: string }> }).tools;
      const toolNames = mcpTools.map((tool) => tool.name);
      assert.ok(toolNames.includes('get_status'), `Missing native get_status in ${JSON.stringify(toolNames)}`);
      assert.ok(toolNames.includes('create_ticket'), `Missing native create_ticket in ${JSON.stringify(toolNames)}`);
      const formToolName = toolNames.find((n) => n.startsWith('form_'));
      assert.ok(formToolName, `Missing synthesized HTML form tool in ${JSON.stringify(toolNames)}`);
      assert.ok(!toolNames.includes('evil_iframe_tool'), 'Sandboxed iframe MUST NOT inject tools into top-frame WebMCP bridge!');

      // Call read-only native WebMCP tool -> leaked secret in tool return payload MUST be redacted!
      const statusCall = await runKuroko(['webmcp', 'call', leaseW.meta.lease_id, 'get_status'], writerEnv, workDir);
      assert.equal(statusCall.code, 0, statusCall.stderr);
      assert.ok(statusCall.stdout.includes('HEALTHY'), statusCall.stdout);
      assert.ok(!statusCall.stdout.includes(webmcpLeakedSecret), 'WebMCP return leaked plaintext secret!');
      assert.ok(statusCall.stdout.includes('[REDACTED'), statusCall.stdout);

      // Call mutating native WebMCP tool
      const ticketCall = await runKuroko(
        ['webmcp', 'call', leaseW.meta.lease_id, 'create_ticket', '--args', JSON.stringify({ title: 'Ship v1.0' })],
        writerEnv,
        workDir,
      );
      assert.equal(ticketCall.code, 0, ticketCall.stderr);
      assert.ok(ticketCall.stdout.includes('TICKETS=1:Ship v1.0'), ticketCall.stdout);

      // Call synthesized HTML <form> tool via WebMCP!
      const formCall = await runKuroko(
        ['webmcp', 'call', leaseW.meta.lease_id, formToolName, '--args', JSON.stringify({ query: 'lightpanda' })],
        writerEnv,
        workDir,
      );
      assert.equal(formCall.code, 0, formCall.stderr);
      assert.ok(formCall.stdout.includes('SEARCHED=lightpanda'), formCall.stdout);

      // =========================================================================
      // Part 4: Real Chrome Web-to-API Distiller (Zero-Plaintext YAML + Human Approval + Live Call) & Macro Replay
      // =========================================================================
      const openDistill = await runKuroko(
        ['exec', leaseW.meta.lease_id, '--return', 'full', '--json', '--plan', JSON.stringify([{ op: 'open', url: `${appBase}/distill-app` }])],
        writerEnv,
        workDir,
      );
      assert.equal(openDistill.code, 0, openDistill.stderr);
      const distillSnap = JSON.parse(openDistill.stdout) as { data: { untrusted_content: string } };
      const wNameRef = /(@e\d+)\s+\[textbox[^\]]*\]\s+"Widget Name"/.exec(distillSnap.data.untrusted_content)?.[1]!;
      const loadBtnRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Load Widgets"/.exec(distillSnap.data.untrusted_content)?.[1]!;
      const addBtnRef = /(@e\d+)\s+\[button[^\]]*\]\s+"Create Widget"/.exec(distillSnap.data.untrusted_content)?.[1]!;
      assert.ok(wNameRef && loadBtnRef && addBtnRef);

      assert.equal((await runKuroko(['distill', 'start', leaseW.meta.lease_id], writerEnv, workDir)).code, 0);
      const triggerXhr = await runKuroko(
        [
          'exec',
          leaseW.meta.lease_id,
          '--return',
          'full',
          '--plan',
          JSON.stringify([
            { op: 'click', ref: loadBtnRef, expect: 'Load Widgets' },
            { op: 'wait', text: 'LOADED=1', timeoutMs: 3000 },
            { op: 'type', ref: wNameRef, text: 'distilled-widget' },
            { op: 'click', ref: addBtnRef, expect: 'Create Widget' },
            { op: 'wait', text: 'CREATED=distilled-widget', timeoutMs: 3000 },
          ]),
        ],
        writerEnv,
        workDir,
      );
      assert.equal(triggerXhr.code, 0, triggerXhr.stderr);

      const stopApi = await runKuroko(
        ['distill', 'stop', leaseW.meta.lease_id, '--name', 'local-widgets', '--kind', 'api', '--json'],
        writerEnv,
        workDir,
      );
      assert.equal(stopApi.code, 0, stopApi.stderr);
      const stopApiJson = JSON.parse(stopApi.stdout) as { draft: { name: string; actionCount: number } };
      assert.ok(stopApiJson.draft.actionCount >= 2, stopApi.stdout);

      // Inspect draft YAML: MUST contain zero plaintext auth tokens & zero cookies!
      const draftYaml = await runKuroko(['distill', 'read', 'local-widgets'], writerEnv, workDir);
      assert.equal(draftYaml.code, 0, draftYaml.stderr);
      assert.ok(!draftYaml.stdout.includes(distillApiToken), 'Distilled YAML leaked Bearer token!');
      assert.ok(!draftYaml.stdout.includes('NEVER_LEAK_COOKIE_555'), 'Distilled YAML leaked Cookie!');
      assert.ok(draftYaml.stdout.includes('LOCAL_WIDGETS_API_KEY'), draftYaml.stdout);

      // Agent CANNOT self-approve distilled draft; Human Admin CAN!
      const unauthApprove = await runKuroko(['distill', 'approve', 'local-widgets'], writerEnv, workDir);
      assert.notEqual(unauthApprove.code, 0);
      assert.ok(unauthApprove.stderr.includes('ADMIN_AUTH_REQUIRED'), unauthApprove.stderr);

      const approveDraft = await runKuroko(['distill', 'approve', 'local-widgets'], adminEnv, workDir);
      assert.equal(approveDraft.code, 0, approveDraft.stderr);

      // Store vault key & execute the distilled API plugin directly via `kuroko get api` (zero browser needed!)
      const vault = new EnvelopeVault(paths, 'file-key');
      await vault.setSecret('LOCAL_WIDGETS_API_KEY', distillApiToken, { site: `127.0.0.1:${appPort}`, field: 'api_key' });
      const specRes = await runKuroko(['get', 'spec', 'local-widgets', '--json'], writerEnv, workDir);
      assert.equal(specRes.code, 0, specRes.stderr);
      const specActions = (JSON.parse(specRes.stdout) as { data: { actions: Array<{ name: string; risk: string }> } }).data.actions;
      const readAction = specActions.find((a) => a.risk === 'read');
      assert.ok(readAction, JSON.stringify(specActions));
      const liveDistilledCall = await runKuroko(['get', 'api', 'local-widgets', readAction.name], writerEnv, workDir);
      assert.equal(liveDistilledCall.code, 0, liveDistilledCall.stderr);
      assert.ok(liveDistilledCall.stdout.includes('distilled-widget'), liveDistilledCall.stdout);

      // Macro distillation & deterministic replay (`exec --macro`)!
      assert.equal((await runKuroko(['distill', 'start', leaseW.meta.lease_id], writerEnv, workDir)).code, 0);
      assert.equal(
        (
          await runKuroko(
            [
              'exec',
              leaseW.meta.lease_id,
              '--plan',
              JSON.stringify([{ op: 'open', url: `${appBase}/agent-room?room=MACRO_REPLAY` }]),
            ],
            writerEnv,
            workDir,
          )
        ).code,
        0,
      );
      const stopMacro = await runKuroko(
        ['distill', 'stop', leaseW.meta.lease_id, '--name', 'open-room-macro', '--kind', 'macro'],
        writerEnv,
        workDir,
      );
      assert.equal(stopMacro.code, 0, stopMacro.stderr);

      // Navigate away, then replay the Macro deterministically!
      assert.equal(
        (await runKuroko(['exec', leaseW.meta.lease_id, '--plan', JSON.stringify([{ op: 'open', url: `${appBase}/distill-app` }])], writerEnv, workDir)).code,
        0,
      );
      const replayMacro = await runKuroko(
        ['exec', leaseW.meta.lease_id, '--macro', 'open-room-macro', '--return', 'full'],
        writerEnv,
        workDir,
      );
      assert.equal(replayMacro.code, 0, replayMacro.stderr);
      assert.ok(replayMacro.stdout.includes('ROOM=MACRO_REPLAY'), replayMacro.stdout);

      // Close lease & verify audit log has agentId + zero secrets
      assert.equal((await runKuroko(['session', 'close', leaseW.meta.lease_id], writerEnv, workDir)).code, 0);
      const auditRaw = fs.readFileSync(paths.auditFile, 'utf8');
      assert.ok(auditRaw.includes('"agentId":"agent-writer"'), 'Audit log missing agentId');
      assert.ok(auditRaw.includes('approval.approve'));
      assert.ok(auditRaw.includes('distill.approveDraft'));
      assert.ok(!auditRaw.includes(expectedPw));
      assert.ok(!auditRaw.includes(totpSeed));
      assert.ok(!auditRaw.includes(webmcpLeakedSecret));
      assert.ok(!auditRaw.includes(distillApiToken));
      assert.ok(!auditRaw.includes(readerToken));
      assert.ok(!auditRaw.includes(writerToken));
    } finally {
      await daemon.stop();
      appServer.close();
      phishServer.close();
      await new Promise((r) => setTimeout(r, 300));
      try {
        fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
      } catch {
        // best-effort temp cleanup on Windows
      }
    }
  });
});
