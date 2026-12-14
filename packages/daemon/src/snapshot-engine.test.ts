import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { DEFAULT_POLICY } from '@kuroko/core';
import { CdpClient } from './cdp-client.js';
import {
  captureProtectedSnapshot,
  computeSnapshotDiff,
  formatCompactSnapshot,
  type SnapshotData,
} from './snapshot-engine.js';

async function createMockCdp(
  handler: (method: string, params: Record<string, unknown>, sessionId?: string) => Record<string, unknown>,
): Promise<CdpClient> {
  const toBrowser = new PassThrough();
  const fromBrowser = new PassThrough();
  let buf = Buffer.alloc(0);
  toBrowser.on('data', (chunk: Buffer) => {
    buf = Buffer.concat([buf, chunk]);
    let idx: number;
    while ((idx = buf.indexOf(0)) !== -1) {
      const msg = JSON.parse(buf.subarray(0, idx).toString('utf8')) as {
        id: number;
        method: string;
        params?: Record<string, unknown>;
        sessionId?: string;
      };
      buf = buf.subarray(idx + 1);
      const result =
        msg.method === 'Browser.getVersion'
          ? { product: 'MockChrome' }
          : handler(msg.method, msg.params ?? {}, msg.sessionId);
      fromBrowser.write(Buffer.from(JSON.stringify({ id: msg.id, result }) + '\0'));
    }
  });
  const cdp = new CdpClient();
  await cdp.connectPipe(toBrowser, fromBrowser, 2_000);
  return cdp;
}

describe('@kuroko/daemon Snapshot Shield engine', () => {
  it('redacts sensitive secrets, scrubs URL tokens, and tracks frameId on same-origin and OOPIF child iframes', async () => {
    const mockSecret = ['re', 'SnapshotUnitSecret', '1234567890AbCdEf'].join('_');
    const cdp = await createMockCdp((method, params, sessionId) => {
      if (method === 'Page.getFrameTree') {
        return {
          frameTree: {
            frame: { id: 'MAIN', url: 'https://console.example.com/keys?token=url_leak_999&tab=all' },
            childFrames: [{ frame: { id: 'CHILD1', url: 'https://console.example.com/embed?code=sub_leak' } }],
          },
        };
      }
      if (method === 'Accessibility.getFullAXTree') {
        if (sessionId === 'OOPIF_SID') {
          return {
            nodes: [
              { nodeId: 'o1', role: { value: 'button' }, name: { value: 'Cross Origin Pay' }, backendDOMNodeId: 901 },
            ],
          };
        }
        if (params.frameId === 'CHILD1') {
          return {
            nodes: [
              { nodeId: 'c1', role: { value: 'textbox' }, name: { value: 'Child Input' }, backendDOMNodeId: 501 },
            ],
          };
        }
        return {
          nodes: [
            { nodeId: 'r1', role: { value: 'RootWebArea' }, name: { value: `Keys — ${mockSecret}` } },
            {
              nodeId: 'n1',
              role: { value: 'textbox' },
              name: { value: 'Generated API Key' },
              value: { value: mockSecret },
              properties: [{ name: 'readonly', value: { value: true } }],
              backendDOMNodeId: 101,
            },
            { nodeId: 'n2', role: { value: 'button' }, name: { value: 'Save Settings' }, backendDOMNodeId: 102 },
          ],
        };
      }
      return {};
    });

    try {
      const snap = await captureProtectedSnapshot({
        cdp,
        sessionId: 'MAIN_SID',
        snapId: 'snap_1',
        policy: DEFAULT_POLICY,
        stripQueryParams: ['token', 'code'],
        extraFrameSessions: [{ sessionId: 'OOPIF_SID', url: 'https://pay.partner.example/widget' }],
      });

      assert.equal(snap.status, 'READY');
      assert.equal(snap.frameCount, 3);
      assert.ok(snap.redactedCount >= 1);
      assert.ok(!snap.content.includes(mockSecret), 'API secret leaked into snapshot content!');
      assert.ok(!snap.title.includes(mockSecret), 'API secret leaked into snapshot title!');
      assert.ok(!snap.url.includes('url_leak_999'), 'URL token leaked into snap.url!');
      assert.ok(!snap.content.includes('sub_leak'), 'Iframe URL code leaked into snapshot!');

      const childRef = Array.from(snap.refs.values()).find((r) => r.name === 'Child Input');
      assert.ok(childRef);
      assert.equal(childRef.frameId, 'CHILD1');
      assert.ok(childRef.ref.startsWith('@f1:'));

      const oopifRef = Array.from(snap.refs.values()).find((r) => r.name === 'Cross Origin Pay');
      assert.ok(oopifRef);
      assert.equal(oopifRef.sessionId, 'OOPIF_SID');
      assert.ok(oopifRef.ref.startsWith('@f2:'));
    } finally {
      cdp.close();
    }
  });

  it('detects Cloudflare Turnstile iframe, 2FA/Passkey prompt, and OAuth consent scopes accurately', async () => {
    // 1. CAPTCHA iframe
    const cdpCaptcha = await createMockCdp((method) => {
      if (method === 'Page.getFrameTree') {
        return {
          frameTree: {
            frame: { id: 'M', url: 'https://app.example.com/login' },
            childFrames: [{ frame: { id: 'CF', url: 'https://challenges.cloudflare.com/cdn-cgi/challenge' } }],
          },
        };
      }
      return { nodes: [{ nodeId: '1', role: { value: 'RootWebArea' }, name: { value: 'Login' } }] };
    });
    try {
      const snap = await captureProtectedSnapshot({
        cdp: cdpCaptcha,
        sessionId: 'S',
        snapId: 's1',
        policy: DEFAULT_POLICY,
        stripQueryParams: [],
      });
      assert.equal(snap.status, 'HUMAN_ACTION_REQUIRED');
      assert.equal(snap.blocker?.kind, 'captcha_iframe');
    } finally {
      cdpCaptcha.close();
    }

    // 2. 2FA / Passkey prompt
    const cdp2fa = await createMockCdp((method) => {
      if (method === 'Page.getFrameTree') {
        return { frameTree: { frame: { id: 'M', url: 'https://github.com/sessions/two-factor' } } };
      }
      return {
        nodes: [
          { nodeId: '1', role: { value: 'RootWebArea' }, name: { value: 'Two-factor authentication' } },
          { nodeId: '2', role: { value: 'heading' }, name: { value: 'Enter the 6-digit verification code from your authenticator app' } },
        ],
      };
    });
    try {
      const snap = await captureProtectedSnapshot({
        cdp: cdp2fa,
        sessionId: 'S',
        snapId: 's2',
        policy: DEFAULT_POLICY,
        stripQueryParams: [],
      });
      assert.equal(snap.status, 'HUMAN_ACTION_REQUIRED');
      assert.equal(snap.blocker?.kind, 'two_factor_auth');
    } finally {
      cdp2fa.close();
    }

    // 3. OAuth consent page with scopes
    const cdpOAuth = await createMockCdp((method) => {
      if (method === 'Page.getFrameTree') {
        return { frameTree: { frame: { id: 'M', url: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=abc' } } };
      }
      return {
        nodes: [
          { nodeId: '1', role: { value: 'RootWebArea' }, name: { value: 'Sign in with Google' } },
          { nodeId: '2', role: { value: 'listitem' }, name: { value: 'View your email address' } },
          { nodeId: '3', role: { value: 'listitem' }, name: { value: 'Read your basic profile info' } },
          { nodeId: '4', role: { value: 'button' }, name: { value: 'Continue' }, backendDOMNodeId: 10 },
        ],
      };
    });
    try {
      const snap = await captureProtectedSnapshot({
        cdp: cdpOAuth,
        sessionId: 'S',
        snapId: 's3',
        policy: DEFAULT_POLICY,
        stripQueryParams: [],
      });
      assert.equal(snap.status, 'OAUTH_CONSENT');
      assert.equal(snap.oauthSummary?.host, 'accounts.google.com');
      assert.ok(snap.oauthSummary?.scopes.includes('View your email address'));
      assert.ok(snap.content.includes('[OAUTH_CONSENT_PAGE]'));
    } finally {
      cdpOAuth.close();
    }
  });

  it('computes incremental Snapshot Diff, falls back to full on navigation, formats compact snapshots & renders WebMCP banner', async () => {
    const baseRefMap = new Map<string, SnapshotData['refs'] extends Map<string, infer V> ? V : never>();
    baseRefMap.set('@e1', {
      ref: '@e1',
      backendDOMNodeId: 10,
      role: 'textbox',
      name: 'Search',
      redactedName: 'Search',
      redactedValue: '',
      isReadonly: false,
      isRedacted: false,
      isSensitiveContext: false,
      frameId: 'MAIN',
      sessionId: 'S',
    });
    baseRefMap.set('@e2', {
      ref: '@e2',
      backendDOMNodeId: 11,
      role: 'button',
      name: 'Submit',
      redactedName: 'Submit',
      isReadonly: false,
      isRedacted: false,
      isSensitiveContext: false,
      frameId: 'MAIN',
      sessionId: 'S',
    });

    const prevSnap: SnapshotData = {
      snapId: 'snap_1',
      status: 'READY',
      url: 'https://app.example.com/list',
      rawUrl: 'https://app.example.com/list',
      title: 'Items',
      content: 'Page: Items\nURL: https://app.example.com/list\n@e1 [textbox] "Search"\n@e2 [button] "Submit"',
      refs: baseRefMap,
      redactedCount: 0,
      frameCount: 1,
    };

    const nextRefMap = new Map(baseRefMap);
    nextRefMap.set('@e1', {
      ref: '@e1',
      backendDOMNodeId: 10,
      role: 'textbox',
      name: 'Search',
      redactedName: 'Search',
      redactedValue: 'kuroko',
      isReadonly: false,
      isRedacted: false,
      isSensitiveContext: false,
      frameId: 'MAIN',
      sessionId: 'S',
    });
    nextRefMap.set('@e3', {
      ref: '@e3',
      backendDOMNodeId: 12,
      role: 'link',
      name: 'Result Row 1',
      redactedName: 'Result Row 1',
      isReadonly: false,
      isRedacted: false,
      isSensitiveContext: false,
      frameId: 'MAIN',
      sessionId: 'S',
    });

    const nextSnap: SnapshotData = {
      ...prevSnap,
      snapId: 'snap_2',
      content:
        'Page: Items\nURL: https://app.example.com/list\n@e1 [textbox] "Search" value="kuroko"\n@e2 [button] "Submit"\n@e3 [link] "Result Row 1"',
      refs: nextRefMap,
      webmcpTools: [{ name: 'search_items', description: 'Search catalog', source: 'native', readOnly: true }],
    };

    // Same-URL diff produces compact delta with +added and ~changed
    const diff = computeSnapshotDiff(prevSnap, nextSnap);
    assert.equal(diff.mode, 'diff');
    assert.equal(diff.changed, true);
    assert.equal(diff.addedCount, 1);
    assert.equal(diff.changedCount, 1);
    assert.equal(diff.removedCount, 0);
    assert.ok(diff.text.includes('Result Row 1'), diff.text);
    assert.ok(diff.text.includes('kuroko'), diff.text);
    assert.ok(!diff.text.includes('Submit'), 'Unchanged button should be omitted in compact diff');

    // URL navigation falls back to full mode automatically
    const navigatedSnap: SnapshotData = {
      ...nextSnap,
      snapId: 'snap_3',
      url: 'https://app.example.com/detail/1',
      rawUrl: 'https://app.example.com/detail/1',
      title: 'Detail 1',
    };
    const navDiff = computeSnapshotDiff(nextSnap, navigatedSnap);
    assert.equal(navDiff.mode, 'full');
    assert.equal(navDiff.urlChanged, true);

    // Compact snapshot includes interactive refs & WebMCP banner
    const compact = formatCompactSnapshot(nextSnap);
    assert.ok(compact.includes('@e1'));
    assert.ok(compact.includes('@e3'));
    assert.ok(compact.includes('search_items'));
  });
});
