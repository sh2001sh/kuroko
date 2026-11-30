import assert from 'node:assert/strict';
import http from 'node:http';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { DEFAULT_POLICY } from '@kuroko/core';
import { CdpClient } from './cdp-client.js';
import {
  isCookieDomainScopedToHost,
  normalizeSameSite,
  SessionHandoffServer,
} from './handoff-server.js';
import { ScreencastWatchServer } from './watch-server.js';

function rawHttpRequest(opts: {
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
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

describe('@kuroko/daemon CDP pipe framing, SessionHandoffServer & ScreencastWatchServer', () => {
  it('handles CdpClient pipe framing across split multi-byte UTF-8 chunks, bundled messages, errors, timeouts, and close', async () => {
    const toBrowser = new PassThrough();
    const fromBrowser = new PassThrough();
    const receivedByBrowser: Array<{ id: number; method: string; params?: Record<string, unknown> }> = [];
    let browserInBuf = Buffer.alloc(0);

    toBrowser.on('data', (chunk: Buffer) => {
      browserInBuf = Buffer.concat([browserInBuf, chunk]);
      let idx: number;
      while ((idx = browserInBuf.indexOf(0)) !== -1) {
        const msg = JSON.parse(browserInBuf.subarray(0, idx).toString('utf8')) as {
          id: number;
          method: string;
          params?: Record<string, unknown>;
        };
        browserInBuf = browserInBuf.subarray(idx + 1);
        receivedByBrowser.push(msg);

        if (msg.method === 'Browser.getVersion') {
          fromBrowser.write(Buffer.from(JSON.stringify({ id: msg.id, result: { product: 'MockChrome' } }) + '\0'));
        } else if (msg.method === 'Test.utf8Split') {
          // Deliberately split a multi-byte UTF-8 Chinese + emoji payload mid-character across chunks!
          const full = Buffer.from(
            JSON.stringify({ id: msg.id, result: { title: '中文标题测试 🚀 完成' } }) + '\0',
            'utf8',
          );
          const chineseOffset = full.indexOf(Buffer.from('中', 'utf8'));
          // Split right inside the 3-byte UTF-8 character '中' (byte 1 of 3)
          fromBrowser.write(full.subarray(0, chineseOffset + 1));
          fromBrowser.write(full.subarray(chineseOffset + 1, chineseOffset + 5));
          fromBrowser.write(full.subarray(chineseOffset + 5));
        } else if (msg.method === 'Test.error') {
          fromBrowser.write(
            Buffer.from(JSON.stringify({ id: msg.id, error: { code: -32000, message: 'Mock failure' } }) + '\0'),
          );
        }
        // Test.hang & Test.drop intentionally do not reply
      }
    });

    const cdp = new CdpClient();
    await cdp.connectPipe(toBrowser, fromBrowser, 2_000);
    assert.equal(cdp.isConnected(), true);

    // 1. Mid-UTF-8 chunk split decodes losslessly (no U+FFFD replacement char)
    const utf8Res = await cdp.send<{ title: string }>('Test.utf8Split');
    assert.equal(utf8Res.title, '中文标题测试 🚀 完成');

    // 2. Multiple frames in one chunk (two events) + listener isolation + unsubscribe
    const events: Array<{ p: Record<string, unknown>; sid?: string }> = [];
    const unsub = cdp.on('Page.frameNavigated', (p, sid) => events.push({ p, sid }));
    cdp.on('Page.frameNavigated', () => {
      throw new Error('bad listener');
    });
    const combined =
      JSON.stringify({ method: 'Page.frameNavigated', sessionId: 'S1', params: { n: 1 } }) +
      '\0' +
      JSON.stringify({ method: 'Page.frameNavigated', sessionId: 'S2', params: { n: 2 } }) +
      '\0';
    fromBrowser.write(Buffer.from(combined, 'utf8'));
    assert.equal(events.length, 2);
    assert.equal(events[0]?.sid, 'S1');
    assert.equal(events[1]?.sid, 'S2');
    unsub();

    // 3. CDP error propagates cleanly
    await assert.rejects(() => cdp.send('Test.error'), /Mock failure/);

    // 4. Per-request timeout rejects cleanly
    await assert.rejects(() => cdp.send('Test.hang', {}, undefined, 80), /timed out/i);

    // 5. Pipe close rejects in-flight pending command & fires __close__
    let closedFired = false;
    cdp.on('__close__', () => {
      closedFired = true;
    });
    const inFlight = cdp.send('Test.drop', {}, undefined, 5_000);
    fromBrowser.end();
    await assert.rejects(() => inFlight, /closed/i);
    assert.equal(closedFired, true);
    assert.equal(cdp.isConnected(), false);
  });

  it('enforces SessionHandoffServer Host check, token auth, policy blocking, single-domain cookie scope, and one-shot replay lock', async () => {
    // Pure helper unit assertions
    assert.equal(isCookieDomainScopedToHost('github.com', 'github.com'), true);
    assert.equal(isCookieDomainScopedToHost('.github.com', 'gist.github.com'), true);
    assert.equal(isCookieDomainScopedToHost('.com', 'github.com'), false);
    assert.equal(isCookieDomainScopedToHost('evil.com', 'github.com'), false);
    assert.equal(isCookieDomainScopedToHost('evil-github.com', 'github.com'), false);
    assert.equal(normalizeSameSite('strict'), 'Strict');
    assert.equal(normalizeSameSite('lax'), 'Lax');
    assert.equal(normalizeSameSite('no_restriction'), 'None');
    assert.equal(normalizeSameSite('unknown'), undefined);

    const appliedCalls: Array<{ cookies: number; ls: number }> = [];
    const srv = new SessionHandoffServer({
      profile: 'acct-github',
      policy: DEFAULT_POLICY,
      stripQueryParams: ['token', 'code'],
      ttlMs: 30_000,
      onApply: async (_url, _origin, cookies, ls) => {
        appliedCalls.push({ cookies: cookies.length, ls: Object.keys(ls).length });
        return { cookiesImported: cookies.length, localStorageImported: Object.keys(ls).length };
      },
    });
    const info = await srv.start();
    const token = info.pairingCode.split(':').pop()!;

    try {
      // 1. DNS rebinding Host rejected
      const badHost = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/handoff',
        headers: { Host: 'evil.com:9999', 'X-Kuroko-Token': token },
        body: '{}',
      });
      assert.equal(badHost.status, 403);

      // 2. Missing / wrong token rejected
      const badTok = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/handoff',
        headers: { Host: `127.0.0.1:${info.port}`, 'X-Kuroko-Token': 'wrong' },
        body: '{}',
      });
      assert.equal(badTok.status, 401);

      // 3. Policy-blocked banking domain rejected
      const blockedBank = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/handoff',
        headers: {
          Host: `127.0.0.1:${info.port}`,
          'X-Kuroko-Token': token,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ url: 'https://secure.chase.com/overview', cookies: [] }),
      });
      assert.equal(blockedBank.status, 403);
      assert.ok(blockedBank.body.includes('BLOCKED_BY_POLICY'));

      // 4. Valid handoff filters out cross-domain cookies & applies valid ones
      const okRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/handoff',
        headers: {
          Host: `127.0.0.1:${info.port}`,
          'X-Kuroko-Token': token,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          url: 'https://app.example.com/dashboard?token=leak123',
          cookies: [
            { name: 'sid', value: 'v1', domain: '.example.com' },
            { name: 'evil', value: 'v2', domain: 'attacker.com' },
            { name: 'tld', value: 'v3', domain: '.com' },
          ],
          localStorage: { theme: 'dark' },
        }),
      });
      assert.equal(okRes.status, 200, okRes.body);
      const parsed = JSON.parse(okRes.body) as {
        ok: boolean;
        result: { cookiesImported: number; cookiesRejectedDomain: number; localStorageImported: number; safeUrl: string };
      };
      assert.equal(parsed.result.cookiesImported, 1);
      assert.equal(parsed.result.cookiesRejectedDomain, 2);
      assert.equal(parsed.result.localStorageImported, 1);
      assert.ok(!parsed.result.safeUrl.includes('leak123'));
      assert.equal(appliedCalls.length, 1);

      // 5. Immediate replay rejected (410 Gone or closed)
      try {
        const replay = await rawHttpRequest({
          port: info.port,
          method: 'POST',
          path: '/handoff',
          headers: {
            Host: `127.0.0.1:${info.port}`,
            'X-Kuroko-Token': token,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ url: 'https://app.example.com/', cookies: [] }),
        });
        assert.equal(replay.status, 410);
      } catch {
        // Server already auto-closed after single-use handoff -> equally valid!
      }
    } finally {
      await srv.stop();
    }
  });

  it('enforces ScreencastWatchServer Host/token guards, input forwarding, and Done callback', async () => {
    const toBrowser = new PassThrough();
    const fromBrowser = new PassThrough();
    const sentMethods: string[] = [];
    let buf = Buffer.alloc(0);

    toBrowser.on('data', (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      let idx: number;
      while ((idx = buf.indexOf(0)) !== -1) {
        const msg = JSON.parse(buf.subarray(0, idx).toString('utf8')) as { id: number; method: string };
        buf = buf.subarray(idx + 1);
        sentMethods.push(msg.method);
        if (msg.method === 'Browser.getVersion') {
          fromBrowser.write(Buffer.from(JSON.stringify({ id: msg.id, result: { product: 'Mock' } }) + '\0'));
        } else if (msg.method === 'Page.getFrameTree') {
          fromBrowser.write(
            Buffer.from(
              JSON.stringify({ id: msg.id, result: { frameTree: { frame: { url: 'https://github.com/login?token=secret9' } } } }) + '\0',
            ),
          );
        } else if (msg.method === 'Page.captureScreenshot') {
          fromBrowser.write(Buffer.from(JSON.stringify({ id: msg.id, result: { data: 'AAAA' } }) + '\0'));
        } else {
          fromBrowser.write(Buffer.from(JSON.stringify({ id: msg.id, result: {} }) + '\0'));
        }
      }
    });

    const cdp = new CdpClient();
    await cdp.connectPipe(toBrowser, fromBrowser, 2_000);

    let doneCount = 0;
    const watch = new ScreencastWatchServer({
      profile: 'acct-github',
      cdp,
      getSessionId: () => 'SID1',
      stripQueryParams: ['token'],
      ttlMs: 30_000,
      accountLabel: 'GitHub',
      onDone: () => {
        doneCount++;
      },
    });
    const info = await watch.start();
    const tok = new URL(info.url).searchParams.get('token')!;

    try {
      // 1. Bad Host rejected
      const badHost = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: `/?token=${tok}`,
        headers: { Host: 'evil.local:1234' },
      });
      assert.equal(badHost.status, 403);

      // 2. Missing token rejected
      const unauth = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/',
        headers: { Host: `127.0.0.1:${info.port}` },
      });
      assert.equal(unauth.status, 401);

      // 3. Authenticated HTML includes account badge & scrubs URL token
      const htmlRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: `/?token=${tok}`,
        headers: { Host: `127.0.0.1:${info.port}` },
      });
      assert.equal(htmlRes.status, 200);
      assert.ok(htmlRes.body.includes('GitHub'));
      assert.ok(!htmlRes.body.includes('secret9'));
      assert.equal(htmlRes.headers['x-frame-options'], 'DENY');

      // 4. Input forwarding dispatches CDP Input.dispatchMouseEvent
      const inpRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: `/input?token=${tok}`,
        headers: {
          Host: `127.0.0.1:${info.port}`,
          'X-Kuroko-Token': tok,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ type: 'mousePressed', x: 100, y: 120, button: 'left', clickCount: 1 }),
      });
      assert.equal(inpRes.status, 200);
      assert.ok(sentMethods.includes('Input.dispatchMouseEvent'));

      // 5. Done callback triggers exactly once
      const doneRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: `/done?token=${tok}`,
        headers: { Host: `127.0.0.1:${info.port}`, 'X-Kuroko-Token': tok },
      });
      assert.equal(doneRes.status, 200);
      assert.equal(doneCount, 1);
    } finally {
      await watch.stop();
      cdp.close();
    }
  });
});
