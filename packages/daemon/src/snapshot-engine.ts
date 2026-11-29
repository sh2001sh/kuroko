import {
  evaluateUrlPolicy,
  redactUrl,
  SecretRedactor,
  type IpcStatus,
  type KurokoPolicy,
  type UrlPolicyOptions,
} from '@kuroko/core';
import type { CdpClient } from './cdp-client.js';

interface RawAxValue {
  type?: string;
  value?: unknown;
}

interface RawAxProperty {
  name: string;
  value?: RawAxValue;
}

interface RawAxNode {
  nodeId: string;
  ignored?: boolean;
  role?: RawAxValue;
  name?: RawAxValue;
  value?: RawAxValue;
  description?: RawAxValue;
  properties?: RawAxProperty[];
  backendDOMNodeId?: number;
  childIds?: string[];
}

export interface SnapshotRefEntry {
  ref: string;
  backendDOMNodeId: number;
  sessionId: string;
  frameId?: string;
  role: string;
  name: string;
  redactedName: string;
  redactedValue?: string;
  isReadonly: boolean;
  isRedacted: boolean;
  isSensitiveContext: boolean;
}

export interface SnapshotData {
  snapId: string;
  url: string;
  rawUrl: string;
  title: string;
  status: IpcStatus;
  redactedCount: number;
  frameCount: number;
  oauthSummary?: { host: string; scopes: string[] };
  blocker?: { kind: string; detail: string };
  content: string;
  refs: Map<string, SnapshotRefEntry>;
}

const INTERACTIVE_ROLES = new Set([
  'link',
  'button',
  'textbox',
  'searchbox',
  'combobox',
  'listbox',
  'option',
  'checkbox',
  'radio',
  'switch',
  'tab',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'slider',
  'spinbutton',
]);

const CONTENT_ROLES = new Set([
  'heading',
  'code',
  'status',
  'alert',
  'StaticText',
  'listitem',
  'cell',
]);

const SENSITIVE_HINT_RE =
  /\b(api\s*key|secret|token|password|passphrase|credential|copy|regenerate|reveal|private\s*key|webhook\s*secret)\b/i;

const CAPTCHA_HOST_HINTS = [
  'challenges.cloudflare.com',
  'google.com/recaptcha',
  'recaptcha.net',
  'hcaptcha.com',
  'arkoselabs.com',
  'funcaptcha.com',
];

const CAPTCHA_TEXT_RE =
  /\b(verify you are human|just a moment|checking your browser|i['’]?m not a robot|security check|human verification|complete the captcha|slide to verify)\b/i;

const TWO_FA_TEXT_RE =
  /\b(two-factor authentication|2-step verification|enter (?:the )?(?:6-digit )?verification code|authenticator app|security key|passkey)\b/i;

function getBoolProp(node: RawAxNode, propName: string): boolean {
  const prop = node.properties?.find((p) => p.name === propName);
  return prop?.value?.value === true;
}

function getStringVal(val?: RawAxValue): string {
  if (!val || val.value === undefined || val.value === null) return '';
  return String(val.value).replace(/\s+/g, ' ').trim();
}

interface CandidateAxItem {
  node: RawAxNode;
  role: string;
  name: string;
  value: string;
  isReadonly: boolean;
  isFocused: boolean;
  isChecked?: boolean;
}

function extractFrameCandidates(rawNodes: RawAxNode[]): {
  pageTitle: string;
  filtered: CandidateAxItem[];
} {
  let pageTitle = '';
  const candidateItems: CandidateAxItem[] = [];

  for (const node of rawNodes) {
    if (node.ignored) continue;
    const role = getStringVal(node.role);
    const name = getStringVal(node.name);
    const value = getStringVal(node.value);

    if (role === 'RootWebArea' && !pageTitle) {
      pageTitle = name;
      continue;
    }

    const isInteractive = INTERACTIVE_ROLES.has(role);
    const isContent = CONTENT_ROLES.has(role);
    if (!isInteractive && !isContent) continue;

    if (!isInteractive && !name && !value) continue;
    if (role === 'StaticText' && name.length < 2) continue;

    candidateItems.push({
      node,
      role,
      name,
      value,
      isReadonly: getBoolProp(node, 'readonly'),
      isFocused: getBoolProp(node, 'focused'),
      isChecked: node.properties?.find((p) => p.name === 'checked')?.value?.value as
        | boolean
        | undefined,
    });
  }

  const filtered: CandidateAxItem[] = [];
  for (const item of candidateItems) {
    const prev = filtered[filtered.length - 1];
    if (
      item.role === 'StaticText' &&
      prev &&
      prev.role !== 'StaticText' &&
      prev.name &&
      (prev.name === item.name || prev.name.includes(item.name))
    ) {
      continue;
    }
    filtered.push(item);
  }

  return { pageTitle, filtered };
}

function appendRedactedItems(options: {
  items: CandidateAxItem[];
  refPrefix: string;
  sessionId: string;
  frameId?: string;
  redactor: SecretRedactor;
  refs: Map<string, SnapshotRefEntry>;
  lines: string[];
  visibleTexts: string[];
}): number {
  const { items, refPrefix, sessionId, frameId, redactor, refs, lines, visibleTexts } = options;

  const sensitiveFlags = items.map((item, idx) => {
    if (item.isReadonly && (item.role === 'textbox' || item.role === 'code')) return true;
    if (item.role === 'code') return true;
    const windowStart = Math.max(0, idx - 2);
    const windowEnd = Math.min(items.length - 1, idx + 2);
    for (let i = windowStart; i <= windowEnd; i++) {
      const n = items[i]!;
      if (SENSITIVE_HINT_RE.test(n.name) || SENSITIVE_HINT_RE.test(n.value)) {
        return true;
      }
    }
    return false;
  });

  let redactedCount = 0;
  let refCounter = 1;

  for (let i = 0; i < items.length; i++) {
    const item = items[i]!;
    const isSensitiveContext = sensitiveFlags[i] ?? false;

    const nameRed = redactor.redactText(item.name, { isSensitiveContext });
    const valueRed = redactor.redactText(item.value, { isSensitiveContext });
    const itemRedacted = nameRed.redactedCount + valueRed.redactedCount;
    redactedCount += itemRedacted;

    visibleTexts.push(nameRed.text, valueRed.text);

    const ref = `${refPrefix}e${refCounter++}`;
    if (typeof item.node.backendDOMNodeId === 'number') {
      refs.set(ref, {
        ref,
        backendDOMNodeId: item.node.backendDOMNodeId,
        sessionId,
        frameId,
        role: item.role,
        name: item.name,
        redactedName: nameRed.text,
        redactedValue: valueRed.text || undefined,
        isReadonly: item.isReadonly,
        isRedacted: itemRedacted > 0,
        isSensitiveContext,
      });
    }

    const attrs: string[] = [item.role];
    if (item.isReadonly) attrs.push('readonly');
    if (item.isFocused) attrs.push('focused');
    if (item.isChecked === true) attrs.push('checked');

    let line = `${ref} [${attrs.join(' ')}]`;
    if (nameRed.text) {
      line += ` ${JSON.stringify(nameRed.text)}`;
    }
    if (valueRed.text && valueRed.text !== nameRed.text) {
      line += ` value=${JSON.stringify(valueRed.text)}`;
    }
    lines.push(line);
  }

  return redactedCount;
}

export async function captureProtectedSnapshot(options: {
  cdp: CdpClient;
  sessionId: string;
  snapId: string;
  policy: KurokoPolicy;
  stripQueryParams: string[];
  extraFrameSessions?: Array<{ sessionId: string; url: string }>;
  urlPolicyOptions?: UrlPolicyOptions;
}): Promise<SnapshotData> {
  const {
    cdp,
    sessionId,
    snapId,
    policy,
    stripQueryParams,
    extraFrameSessions = [],
    urlPolicyOptions,
  } = options;

  // Gather current page URL, frame tree, and child frames (for CAPTCHA & iframe penetration)
  const frameTreeRes = await cdp.send<{
    frameTree: {
      frame: { id: string; url: string; name?: string };
      childFrames?: Array<{ frame: { id: string; url: string }; childFrames?: unknown[] }>;
    };
  }>('Page.getFrameTree', {}, sessionId);

  const mainFrameId = frameTreeRes.frameTree?.frame?.id;
  const rawUrl = frameTreeRes.frameTree?.frame?.url ?? 'about:blank';
  const safeUrl = redactUrl(rawUrl, stripQueryParams);

  const childFrames: Array<{ id: string; url: string }> = [];
  const collectFrames = (node: {
    frame?: { id?: string; url?: string };
    childFrames?: unknown[];
  }) => {
    for (const child of (node.childFrames ?? []) as Array<{
      frame?: { id?: string; url?: string };
      childFrames?: unknown[];
    }>) {
      if (child.frame?.id && child.frame?.url) {
        childFrames.push({ id: child.frame.id, url: child.frame.url });
      }
      collectFrames(child);
    }
  };
  collectFrames(frameTreeRes.frameTree ?? {});

  const childFrameUrls = [
    ...childFrames.map((f) => f.url),
    ...extraFrameSessions.map((f) => f.url),
  ];

  // Note: Chromium Accessibility.getFullAXTree automatically pierces open & closed Shadow DOM.
  const mainAxRes = await cdp.send<{ nodes: RawAxNode[] }>(
    'Accessibility.getFullAXTree',
    mainFrameId ? { frameId: mainFrameId } : {},
    sessionId,
  );
  const { pageTitle, filtered: mainFiltered } = extractFrameCandidates(mainAxRes.nodes ?? []);

  const redactor = new SecretRedactor(policy);
  const refs = new Map<string, SnapshotRefEntry>();
  const lines: string[] = [];
  const visibleTextsForDetection: string[] = [pageTitle];

  let redactedCount = appendRedactedItems({
    items: mainFiltered,
    refPrefix: '@',
    sessionId,
    redactor,
    refs,
    lines,
    visibleTexts: visibleTextsForDetection,
  });

  // Track which backendDOMNodeIds were already captured in main tree to avoid duplicating inline frames
  const seenBackendIds = new Set<number>();
  for (const r of refs.values()) {
    seenBackendIds.add(r.backendDOMNodeId);
  }

  let frameIndex = 0;
  const seenChildUrls = new Set<string>();

  // 1. Same-origin child iframes via frameId on active session
  for (const child of childFrames) {
    if (!child.url || child.url === 'about:blank') continue;
    try {
      const childAx = await cdp.send<{ nodes: RawAxNode[] }>(
        'Accessibility.getFullAXTree',
        { frameId: child.id },
        sessionId,
      );
      const { filtered } = extractFrameCandidates(childAx.nodes ?? []);
      const uniqueItems = filtered.filter(
        (it) =>
          typeof it.node.backendDOMNodeId !== 'number' ||
          !seenBackendIds.has(it.node.backendDOMNodeId),
      );
      if (uniqueItems.length === 0) continue;

      frameIndex++;
      seenChildUrls.add(child.url);
      const safeFrameUrl = redactUrl(child.url, stripQueryParams);
      lines.push(`--- iframe #${frameIndex} (${safeFrameUrl}) ---`);
      redactedCount += appendRedactedItems({
        items: uniqueItems,
        refPrefix: `@f${frameIndex}:`,
        sessionId,
        frameId: child.id,
        redactor,
        refs,
        lines,
        visibleTexts: visibleTextsForDetection,
      });
      for (const it of uniqueItems) {
        if (typeof it.node.backendDOMNodeId === 'number') {
          seenBackendIds.add(it.node.backendDOMNodeId);
        }
      }
    } catch {
      // Cross-origin frame (OOPIF) may reject frameId on main session; handled below via extraFrameSessions
    }
  }

  // 2. Cross-origin OOPIF child iframes attached via Target.setAutoAttach
  for (const oopif of extraFrameSessions) {
    if (!oopif.url || oopif.url === 'about:blank' || seenChildUrls.has(oopif.url)) continue;
    try {
      const childAx = await cdp.send<{ nodes: RawAxNode[] }>(
        'Accessibility.getFullAXTree',
        {},
        oopif.sessionId,
      );
      const { filtered } = extractFrameCandidates(childAx.nodes ?? []);
      if (filtered.length === 0) continue;

      frameIndex++;
      const safeFrameUrl = redactUrl(oopif.url, stripQueryParams);
      lines.push(`--- iframe #${frameIndex} [cross-origin] (${safeFrameUrl}) ---`);
      redactedCount += appendRedactedItems({
        items: filtered,
        refPrefix: `@f${frameIndex}:`,
        sessionId: oopif.sessionId,
        redactor,
        refs,
        lines,
        visibleTexts: visibleTextsForDetection,
      });
    } catch {
      // ignore detached OOPIF
    }
  }

  // OAuth & Blocker detection
  const urlDecision = evaluateUrlPolicy(rawUrl, policy, urlPolicyOptions);
  let status: IpcStatus = 'READY';
  let oauthSummary: { host: string; scopes: string[] } | undefined;
  let blocker: { kind: string; detail: string } | undefined;

  const fullText = visibleTextsForDetection.join('\n');

  const matchedCaptchaFrame = childFrameUrls.find((u) =>
    CAPTCHA_HOST_HINTS.some((hint) => u.toLowerCase().includes(hint)),
  );
  if (matchedCaptchaFrame) {
    status = 'HUMAN_ACTION_REQUIRED';
    blocker = {
      kind: 'captcha_iframe',
      detail: `Detected anti-bot challenge iframe (${redactUrl(matchedCaptchaFrame, stripQueryParams)})`,
    };
  } else if (CAPTCHA_TEXT_RE.test(fullText)) {
    status = 'HUMAN_ACTION_REQUIRED';
    blocker = {
      kind: 'captcha_challenge',
      detail: 'Detected human verification / CAPTCHA challenge on page',
    };
  } else if (TWO_FA_TEXT_RE.test(fullText)) {
    status = 'HUMAN_ACTION_REQUIRED';
    blocker = {
      kind: 'two_factor_auth',
      detail: 'Detected 2FA / Passkey / verification prompt requiring human action',
    };
  } else if (urlDecision.isOAuth && policy.browser.require_oauth_summary) {
    status = 'OAUTH_CONSENT';
    const scopes = mainFiltered
      .filter((it) => it.role === 'listitem' || it.role === 'StaticText')
      .map((it) => it.name)
      .filter(
        (t) =>
          t.length >= 6 &&
          t.length <= 140 &&
          /(?:read|write|access|view|email|profile|repo|manage|permission|scope)/i.test(t),
      )
      .slice(0, 10);
    let host = rawUrl;
    try {
      host = new URL(rawUrl).hostname;
    } catch {
      // keep raw
    }
    oauthSummary = { host, scopes };
  }

  const bannerLines: string[] = [];
  if (status === 'OAUTH_CONSENT' && oauthSummary) {
    bannerLines.push(`[OAUTH_CONSENT_PAGE] provider=${oauthSummary.host}`);
    if (oauthSummary.scopes.length > 0) {
      bannerLines.push(`[OAUTH_SCOPES] ${oauthSummary.scopes.join(' | ')}`);
    }
  } else if (status === 'HUMAN_ACTION_REQUIRED' && blocker) {
    bannerLines.push(`[HUMAN_ACTION_REQUIRED] kind=${blocker.kind} detail=${blocker.detail}`);
  }

  const safeTitle = redactor.redactText(pageTitle, { placeholderMode: 'simple' }).text;
  const content = [...bannerLines, ...lines].join('\n');

  return {
    snapId,
    url: safeUrl,
    rawUrl,
    title: safeTitle,
    status,
    redactedCount,
    frameCount: 1 + frameIndex,
    oauthSummary,
    blocker,
    content,
    refs,
  };
}
