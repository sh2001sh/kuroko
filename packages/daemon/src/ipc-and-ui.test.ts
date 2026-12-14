import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  createIpcRequest,
  encodeNdjson,
  ensureDefaultConfig,
  ensureDefaultPolicy,
  ensureKurokoDirs,
  getKurokoPaths,
  loadConfig,
  saveConfig,
  type IpcResponse,
} from '@kuroko/core';
import { KurokoDaemonServer } from './daemon-server.js';

function sendRawIpc(socketPath: string, rawLine: string): Promise<IpcResponse> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    let buf = '';
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('IPC test timeout'));
    }, 5_000);
    socket.on('connect', () => {
      socket.write(rawLine.endsWith('\n') ? rawLine : `${rawLine}\n`);
    });
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const idx = buf.indexOf('\n');
      if (idx !== -1) {
        clearTimeout(timer);
        const line = buf.slice(0, idx);
        socket.end();
        resolve(JSON.parse(line) as IpcResponse);
      }
    });
    socket.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function callRpc(
  socketPath: string,
  method: string,
  params: Record<string, unknown> = {},
  adminToken?: string,
  agentToken?: string,
): Promise<IpcResponse> {
  const req = createIpcRequest(method, params, adminToken, agentToken);
  return sendRawIpc(socketPath, encodeNdjson(req));
}

function rawHttp(opts: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: opts.port,
        method: opts.method,
        path: opts.path,
        headers: opts.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          }),
        );
      },
    );
    req.on('error', reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

describe('@kuroko/daemon IPC control-plane matrix & DashboardUiServer HTTP security', () => {
  it('enforces control-plane auth across ALL privileged RPCs, paused/read-only account guards, and malformed IPC resilience', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-ipc-matrix-'));
    const prevProv = process.env.KUROKO_VAULT_PROVIDER;
    const prevAdmin = process.env.KUROKO_ADMIN_TOKEN;
    delete process.env.KUROKO_ADMIN_TOKEN;
    process.env.KUROKO_VAULT_PROVIDER = 'file-key';

    const paths = getKurokoPaths(tmp);
    ensureKurokoDirs(paths);
    ensureDefaultConfig(paths);
    ensureDefaultPolicy(paths);
    const cfg = loadConfig(paths);
    cfg.vault.provider = 'file-key';
    saveConfig(paths, cfg);

    const daemon = new KurokoDaemonServer(paths);
    await daemon.start();
    const adminToken = daemon.getControlToken();

    try {
      // 1. Malformed JSON & unknown method handled without crashing daemon
      const malformed = await sendRawIpc(paths.socketPath, '{not-json}\n');
      assert.equal(malformed.ok, false);
      const unknown = await callRpc(paths.socketPath, 'does.not.exist');
      assert.equal(unknown.ok, false);
      const ping = await callRpc(paths.socketPath, 'daemon.ping');
      assert.equal(ping.ok, true);

      // 2. EVERY control-plane RPC MUST reject missing token AND wrong token with ADMIN_AUTH_REQUIRED
      const privilegedCalls: Array<[string, Record<string, unknown>]> = [
        ['mode.set', { mode: 'yolo' }],
        ['mode.resume', {}],
        ['policy.unlock', {}],
        ['allow.add', { pattern: 'dev.local:3000', ttl: '5m' }],
        ['account.save', { id: 'gh', domain: 'github.com' }],
        ['account.setPermission', { id: 'gh', permission: 'autonomous' }],
        ['account.remove', { id: 'gh' }],
        ['account.markLoggedIn', { id: 'gh' }],
        ['vault.set', { key: 'K1', value: 'v1' }],
        ['vault.totpSet', { site: 'github.com', secretOrUri: 'JBSWY3DPEHPK3PXP' }],
        ['vault.delete', { key: 'K1' }],
        ['ctx.mount', { name: 'chrome-history' }],
        ['ui.start', { ttl: '5m' }],
        ['ui.stop', {}],
        ['daemon.stop', {}],
        ['agent.create', { id: 'rogue-agent' }],
        ['agent.rotateToken', { id: 'rogue-agent' }],
        ['agent.pause', { id: 'rogue-agent' }],
        ['agent.resume', { id: 'rogue-agent' }],
        ['agent.grant', { agentId: 'rogue-agent', accountId: 'gh', permission: 'autonomous' }],
        ['agent.setDefaultPermission', { id: 'rogue-agent', permission: 'autonomous' }],
        ['agent.revoke', { id: 'rogue-agent' }],
        ['approval.approve', { id: 'apr_fake' }],
        ['approval.deny', { id: 'apr_fake' }],
        ['distill.approveDraft', { name: 'fake-draft' }],
        ['distill.discardDraft', { name: 'fake-draft' }],
        ['distill.deleteMacro', { name: 'fake-macro' }],
      ];

      for (const [method, params] of privilegedCalls) {
        const noTok = await callRpc(paths.socketPath, method, params);
        assert.equal(noTok.ok, false, `Expected ${method} without token to fail`);
        assert.equal(noTok.status, 'ADMIN_AUTH_REQUIRED', `Expected ADMIN_AUTH_REQUIRED for ${method}`);

        const wrongTok = await callRpc(paths.socketPath, method, params, '0'.repeat(64));
        assert.equal(wrongTok.ok, false, `Expected ${method} with wrong token to fail`);
        assert.equal(wrongTok.status, 'ADMIN_AUTH_REQUIRED', `Expected ADMIN_AUTH_REQUIRED for ${method} with wrong token`);
      }

      // 3. Emergency fail-safe tightening (mode.pause, mode.set standard, policy.lock) succeeds without adminToken
      assert.equal((await callRpc(paths.socketPath, 'mode.set', { mode: 'standard' })).ok, true);
      assert.equal((await callRpc(paths.socketPath, 'mode.pause')).ok, true);
      const whilePaused = await callRpc(paths.socketPath, 'browser.tabs');
      assert.equal(whilePaused.status, 'BLOCKED_BY_POLICY');
      // Resume requires adminToken
      assert.equal((await callRpc(paths.socketPath, 'mode.resume', {}, adminToken)).ok, true);

      // 4. Per-account permission matrix: paused blocks ALL browser reads & writes; read-only blocks writes!
      const savePaused = await callRpc(
        paths.socketPath,
        'account.save',
        { id: 'paused-acct', domain: 'example.org', permission: 'paused' },
        adminToken,
      );
      assert.equal(savePaused.ok, true);

      // capabilities hides paused accounts unless includePaused=true
      const capsDefault = await callRpc(paths.socketPath, 'capabilities.get', {});
      assert.equal((capsDefault.data as { accounts: unknown[] }).accounts.length, 0);
      const capsAll = await callRpc(paths.socketPath, 'capabilities.get', { includePaused: true });
      assert.equal((capsAll.data as { accounts: unknown[] }).accounts.length, 1);

      // Paused account blocks BOTH browser reads (open/snapshot/tabs/network/downloads) AND writes
      for (const m of [
        'browser.open',
        'browser.snapshot',
        'browser.tabs',
        'browser.network',
        'browser.downloads',
        'act.browserClick',
        'act.mailOpenLink',
      ]) {
        const res = await callRpc(paths.socketPath, m, {
          profile: 'acct-paused-acct',
          url: 'https://example.org',
        });
        assert.equal(res.ok, false, `Expected ${m} on paused account to be blocked`);
        assert.equal(res.status, 'BLOCKED_BY_POLICY', `Expected BLOCKED_BY_POLICY for ${m} on paused account`);
      }

      // Switch to read-only: mutating browser actions & account.autoLogin MUST stay blocked
      assert.equal(
        (await callRpc(paths.socketPath, 'account.setPermission', { id: 'paused-acct', permission: 'read-only' }, adminToken))
          .ok,
        true,
      );
      for (const m of ['act.browserClick', 'act.browserType', 'act.browserFillSecret', 'act.vaultCapture', 'act.mailOpenLink']) {
        const res = await callRpc(paths.socketPath, m, { profile: 'acct-paused-acct' });
        assert.equal(res.status, 'BLOCKED_BY_POLICY', `Expected read-only account to block ${m}`);
      }
      const roAutoLogin = await callRpc(paths.socketPath, 'account.autoLogin', { id: 'paused-acct' });
      assert.equal(roAutoLogin.status, 'BLOCKED_BY_POLICY');

      // 5. Authorized UI start -> full HTTP security & API suite on DashboardUiServer
      const uiStart = await callRpc(paths.socketPath, 'ui.start', { ttl: '5m' }, adminToken);
      assert.equal(uiStart.ok, true, uiStart.error);
      const uiInfo = uiStart.data as { url: string; port: number };
      const uiToken = new URL(uiInfo.url).searchParams.get('token')!;
      const hostHdr = `127.0.0.1:${uiInfo.port}`;
      const authHeaders = { Host: hostHdr, 'X-Kuroko-Token': uiToken, 'Content-Type': 'application/json' };

      // 5a. Host DNS-rebinding rejected
      const rebind = await rawHttp({
        port: uiInfo.port,
        method: 'GET',
        path: '/api/overview',
        headers: { Host: 'attacker.evil:80', 'X-Kuroko-Token': uiToken },
      });
      assert.equal(rebind.status, 403);

      // 5b. Query-only token on /api/* rejected (CSRF header enforcement!)
      const queryOnlyApi = await rawHttp({
        port: uiInfo.port,
        method: 'GET',
        path: `/api/overview?token=${uiToken}`,
        headers: { Host: hostHdr },
      });
      assert.equal(queryOnlyApi.status, 401);

      // 5c. Authenticated /api/overview returns security headers & counts
      const overview = await rawHttp({
        port: uiInfo.port,
        method: 'GET',
        path: '/api/overview',
        headers: authHeaders,
      });
      assert.equal(overview.status, 200);
      assert.equal(overview.headers['x-frame-options'], 'DENY');
      assert.equal(overview.headers['x-content-type-options'], 'nosniff');
      assert.ok(overview.headers['content-security-policy']?.includes("frame-ancestors 'none'"));

      // 5d. Save account with password + TOTP + API key via UI -> ZERO plaintext returned anywhere!
      const pwFixture = ['UiPw', 'Secret', '99887766'].join('!');
      const apiFixture = ['ui', 'api', 'secret', '1122334455'].join('_');
      const acctSaveUi = await rawHttp({
        port: uiInfo.port,
        method: 'POST',
        path: '/api/accounts/save',
        headers: authHeaders,
        body: JSON.stringify({
          id: 'ui-gh',
          provider: 'github',
          domain: 'github.com',
          username: 'octo',
          password: pwFixture,
          totp: 'JBSWY3DPEHPK3PXP',
          apiKey: apiFixture,
          permission: 'autonomous',
        }),
      });
      assert.equal(acctSaveUi.status, 200, acctSaveUi.body);
      assert.ok(!acctSaveUi.body.includes(pwFixture));
      assert.ok(!acctSaveUi.body.includes(apiFixture));
      assert.ok(!acctSaveUi.body.includes('JBSWY3DPEHPK3PXP'));

      // Vault endpoint returns metadata only (zero plaintext)
      const vaultListUi = await rawHttp({
        port: uiInfo.port,
        method: 'GET',
        path: '/api/vault',
        headers: authHeaders,
      });
      assert.equal(vaultListUi.status, 200);
      assert.ok(!vaultListUi.body.includes(pwFixture));
      assert.ok(!vaultListUi.body.includes(apiFixture));

      // 5e. /api/plugins/import-url blocks SSRF to loopback!
      const ssrfImport = await rawHttp({
        port: uiInfo.port,
        method: 'POST',
        path: '/api/plugins/import-url',
        headers: authHeaders,
        body: JSON.stringify({ url: 'http://127.0.0.1:80/evil.yaml' }),
      });
      assert.equal(ssrfImport.status, 403);

      // 5f. /api/plugins/install installs bundled github-api plugin & /api/policy/lock + unlock work
      const instPlug = await rawHttp({
        port: uiInfo.port,
        method: 'POST',
        path: '/api/plugins/install',
        headers: authHeaders,
        body: JSON.stringify({ id: 'github-api' }),
      });
      assert.equal(instPlug.status, 200, instPlug.body);
      assert.equal(
        (await rawHttp({ port: uiInfo.port, method: 'POST', path: '/api/policy/lock', headers: authHeaders })).status,
        200,
      );
      assert.equal(
        (await rawHttp({ port: uiInfo.port, method: 'POST', path: '/api/policy/unlock', headers: authHeaders })).status,
        200,
      );

      // 5g. /api/audit filters by status=blocked cleanly
      const auditBlocked = await rawHttp({
        port: uiInfo.port,
        method: 'GET',
        path: '/api/audit?status=blocked&limit=50',
        headers: authHeaders,
      });
      assert.equal(auditBlocked.status, 200);
      const auditJson = JSON.parse(auditBlocked.body) as { entries: Array<{ status: string }> };
      assert.ok(auditJson.entries.length >= 1);
      assert.ok(auditJson.entries.every((e) => e.status === 'blocked'));

      // 6. v1.0 Multi-Agent Token Auth, 4-tier Agent×Account Matrix, Single-Agent Kill-Switch,
      //    Async ApprovalQueue, and AI Control Tower HTTP APIs (/api/agents, /api/approvals, /api/sessions, /api/distill)
      // 6a. Create two agents via UI Control Tower API
      const createReaderRes = await rawHttp({
        port: uiInfo.port,
        method: 'POST',
        path: '/api/agents/create',
        headers: authHeaders,
        body: JSON.stringify({ id: 'agent-reader', label: 'Reader Bot', defaultPermission: 'read-only' }),
      });
      assert.equal(createReaderRes.status, 200, createReaderRes.body);
      const readerToken = (JSON.parse(createReaderRes.body) as { token: string }).token;
      assert.ok(readerToken.startsWith('krk_ag_'));

      const createApproverRes = await rawHttp({
        port: uiInfo.port,
        method: 'POST',
        path: '/api/agents/create',
        headers: authHeaders,
        body: JSON.stringify({ id: 'agent-approver', label: 'Approver Bot', defaultPermission: 'require-approval' }),
      });
      assert.equal(createApproverRes.status, 200, createApproverRes.body);
      const approverToken = (JSON.parse(createApproverRes.body) as { token: string }).token;

      // 6b. Invalid token rejected with AGENT_AUTH_REQUIRED; anonymous caller downgraded on registered account!
      const badAgentTok = await callRpc(paths.socketPath, 'capabilities.get', {}, undefined, 'krk_ag_invalid_token');
      assert.equal(badAgentTok.ok, false);
      assert.equal(badAgentTok.status, 'AGENT_AUTH_REQUIRED');

      const anonOpen = await callRpc(paths.socketPath, 'account.open', { id: 'ui-gh' });
      assert.equal(anonOpen.ok, false);
      assert.equal(anonOpen.status, 'AGENT_AUTH_REQUIRED');

      // 6c. agent-reader sees effective permission=read-only on autonomous ui-gh; writes are blocked!
      const readerCaps = await callRpc(paths.socketPath, 'capabilities.get', {}, undefined, readerToken);
      assert.equal(readerCaps.ok, true);
      const readerGh = (readerCaps.data as { accounts: Array<{ id: string; permission: string }> }).accounts.find(
        (a) => a.id === 'ui-gh',
      );
      assert.equal(readerGh?.permission, 'read-only');
      const readerWrite = await callRpc(
        paths.socketPath,
        'act.browserClick',
        { profile: 'acct-ui-gh' },
        undefined,
        readerToken,
      );
      assert.equal(readerWrite.status, 'BLOCKED_BY_POLICY');

      // 6d. agent-approver has require-approval on ui-gh -> --no-wait returns PENDING_APPROVAL and appears in /api/approvals!
      const pendingWrite = await callRpc(
        paths.socketPath,
        'act.browserClick',
        { profile: 'acct-ui-gh', noWait: true },
        undefined,
        approverToken,
      );
      assert.equal(pendingWrite.ok, false);
      assert.equal(pendingWrite.status, 'PENDING_APPROVAL');
      const pendingId = (pendingWrite.data as { approval: { id: string } }).approval.id;
      assert.ok(pendingId.startsWith('apr_'));

      const uiApprovalsRes = await rawHttp({
        port: uiInfo.port,
        method: 'GET',
        path: '/api/approvals',
        headers: authHeaders,
      });
      assert.equal(uiApprovalsRes.status, 200);
      assert.ok(uiApprovalsRes.body.includes(pendingId));

      // Deny via UI Control Tower endpoint
      const denyRes = await rawHttp({
        port: uiInfo.port,
        method: 'POST',
        path: '/api/approvals/deny',
        headers: authHeaders,
        body: JSON.stringify({ id: pendingId, reason: 'Denied from test' }),
      });
      assert.equal(denyRes.status, 200, denyRes.body);

      // 6e. Blocking approval flow: agent calls act.connectorExec, waits while human approves via /api/approvals/approve!
      // Set a dummy key so connector execution is attempted after approval (or fails on missing param rather than BLOCKED)
      const blockingPromise = callRpc(
        paths.socketPath,
        'act.connectorExec',
        { connector: 'github-api', action: 'create-issue', args: {}, approvalTimeout: '5s' },
        undefined,
        approverToken,
      );
      // Poll /api/approvals until the new pending request shows up
      let blockingId = '';
      for (let i = 0; i < 20; i++) {
        const lr = await rawHttp({ port: uiInfo.port, method: 'GET', path: '/api/approvals', headers: authHeaders });
        const parsed = JSON.parse(lr.body) as { pending: Array<{ id: string }> };
        if (parsed.pending.length > 0) {
          blockingId = parsed.pending[0]!.id;
          break;
        }
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.ok(blockingId, 'Expected blocking approval request to appear in /api/approvals');
      const approveUiRes = await rawHttp({
        port: uiInfo.port,
        method: 'POST',
        path: '/api/approvals/approve',
        headers: authHeaders,
        body: JSON.stringify({ id: blockingId }),
      });
      assert.equal(approveUiRes.status, 200);
      const blockingDone = await blockingPromise;
      // Past approval gate! (It will either run or return ERROR on missing owner/repo, NEVER BLOCKED_BY_POLICY!)
      assert.notEqual(blockingDone.status, 'BLOCKED_BY_POLICY');

      // 6f. Single-Agent Kill-Switch pauses ONLY agent-reader while agent-approver remains active!
      const pauseReader = await rawHttp({
        port: uiInfo.port,
        method: 'POST',
        path: '/api/agents/pause',
        headers: authHeaders,
        body: JSON.stringify({ id: 'agent-reader', paused: true }),
      });
      assert.equal(pauseReader.status, 200);
      const pausedReaderCall = await callRpc(paths.socketPath, 'browser.tabs', {}, undefined, readerToken);
      assert.equal(pausedReaderCall.status, 'BLOCKED_BY_POLICY');
      const stillActiveApprover = await callRpc(paths.socketPath, 'capabilities.get', {}, undefined, approverToken);
      assert.equal(stillActiveApprover.ok, true);

      // 6g. /api/agents/grant, /api/sessions, /api/distill all return 200 cleanly
      assert.equal(
        (
          await rawHttp({
            port: uiInfo.port,
            method: 'POST',
            path: '/api/agents/grant',
            headers: authHeaders,
            body: JSON.stringify({ agentId: 'agent-reader', accountId: 'ui-gh', permission: 'paused' }),
          })
        ).status,
        200,
      );
      assert.equal(
        (await rawHttp({ port: uiInfo.port, method: 'GET', path: '/api/agents', headers: authHeaders })).status,
        200,
      );
      assert.equal(
        (await rawHttp({ port: uiInfo.port, method: 'GET', path: '/api/sessions', headers: authHeaders })).status,
        200,
      );
      assert.equal(
        (await rawHttp({ port: uiInfo.port, method: 'GET', path: '/api/distill', headers: authHeaders })).status,
        200,
      );

      // Revoke test agents cleanly
      assert.equal(
        (
          await rawHttp({
            port: uiInfo.port,
            method: 'POST',
            path: '/api/agents/delete',
            headers: authHeaders,
            body: JSON.stringify({ id: 'agent-reader' }),
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await rawHttp({
            port: uiInfo.port,
            method: 'POST',
            path: '/api/agents/delete',
            headers: authHeaders,
            body: JSON.stringify({ id: 'agent-approver' }),
          })
        ).status,
        200,
      );

      // Stop UI cleanly
      assert.equal((await callRpc(paths.socketPath, 'ui.stop', {}, adminToken)).ok, true);
    } finally {
      await daemon.stop();
      if (prevProv === undefined) delete process.env.KUROKO_VAULT_PROVIDER;
      else process.env.KUROKO_VAULT_PROVIDER = prevProv;
      if (prevAdmin === undefined) delete process.env.KUROKO_ADMIN_TOKEN;
      else process.env.KUROKO_ADMIN_TOKEN = prevAdmin;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
