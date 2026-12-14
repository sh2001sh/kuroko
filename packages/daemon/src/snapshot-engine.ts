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

export interface WebMcpToolSummary {
  name: string;
  description: string;
  source: 'native' | 'form-synth';
  readOnly?: boolean;
  requiredParams?: string[];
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
  webmcpTools?: WebMcpToolSummary[];
  content: string;
  refs: Map<string, SnapshotRefEntry>;
}

export interface SnapshotDiffResult {
  mode: 'full' | 'diff';
  changed: boolean;
  fromSnapId?: string;
  toSnapId: string;
  urlChanged: boolean;
  titleChanged: boolean;
  addedCount: number;
  changedCount: number;
  removedCount: number;
  text: string;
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
  webmcpTools?: WebMcpToolSummary[];
}): Promise<SnapshotData> {
  const {
    cdp,
    sessionId,
    snapId,
    policy,
    stripQueryParams,
    extraFrameSessions = [],
    urlPolicyOptions,
    webmcpTools,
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
  if (webmcpTools && webmcpTools.length > 0) {
    const summary = webmcpTools
      .slice(0, 12)
      .map(
        (t) =>
          `${t.name}(${(t.requiredParams ?? []).join(', ')})[${t.source}${t.readOnly ? ',ro' : ''}]`,
      )
      .join(' | ');
    bannerLines.push(`[WEBMCP_TOOLS] ${summary}`);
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
    webmcpTools: webmcpTools && webmcpTools.length > 0 ? webmcpTools : undefined,
    content,
    refs,
  };
}

/**
 * Compact view: keeps only banners, interactive @refs, headings, alerts, and status lines.
 */
export function formatCompactSnapshot(snap: SnapshotData): string {
  const lines = snap.content.split(/\r?\n/);
  const kept = lines.filter(
    (line) =>
      line.startsWith('[') ||
      line.startsWith('--- iframe') ||
      line.startsWith('@') ||
      /^\[(heading|alert|status)\b/i.test(line),
  );
  if (
    snap.webmcpTools &&
    snap.webmcpTools.length > 0 &&
    !kept.some((line) => line.startsWith('[WEBMCP_TOOLS]'))
  ) {
    kept.unshift(
      `[WEBMCP_TOOLS] ${snap.webmcpTools
        .map((t) => `${t.name}(${t.source}${t.readOnly ? ',ro' : ''})`)
        .join(', ')}`,
    );
  }
  return kept.join('\n') || '(empty interactive snapshot)';
}

/**
 * Computes a compact semantic diff between two snapshots to minimize LLM context token usage.
 * Falls back to full snapshot when navigating to a different URL or when there is no prior snapshot.
 */
export function computeSnapshotDiff(
  prev: SnapshotData | undefined,
  next: SnapshotData,
  options: { compact?: boolean } = {},
): SnapshotDiffResult {
  const formatLine = (s: SnapshotData) => (options.compact ? formatCompactSnapshot(s) : s.content);

  if (!prev) {
    return {
      mode: 'full',
      changed: true,
      toSnapId: next.snapId,
      urlChanged: true,
      titleChanged: true,
      addedCount: next.refs.size,
      changedCount: 0,
      removedCount: 0,
      text: formatLine(next),
    };
  }

  const urlChanged = prev.rawUrl !== next.rawUrl;
  const titleChanged = prev.title !== next.title;
  const statusChanged = prev.status !== next.status;

  // Different page path -> emit full snapshot so the agent has complete orientation
  let samePage = !urlChanged;
  if (urlChanged) {
    try {
      const a = new URL(prev.rawUrl);
      const b = new URL(next.rawUrl);
      samePage = a.origin === b.origin && a.pathname === b.pathname;
    } catch {
      samePage = false;
    }
  }
  if (!samePage) {
    return {
      mode: 'full',
      changed: true,
      fromSnapId: prev.snapId,
      toSnapId: next.snapId,
      urlChanged: true,
      titleChanged,
      addedCount: next.refs.size,
      changedCount: 0,
      removedCount: prev.refs.size,
      text: `[NAVIGATED] ${prev.url} -> ${next.url}\n${formatLine(next)}`,
    };
  }

  const prevLines = formatLine(prev).split(/\r?\n/).filter(Boolean);
  const nextLines = formatLine(next).split(/\r?\n/).filter(Boolean);

  // Semantic matching for @ref lines by (role + label + frameId) and exact line matching for text lines
  const prevRefBySig = new Map<string, { ref: string; value?: string; line: string }>();
  const nextRefBySig = new Map<string, { ref: string; value?: string; line: string }>();
  const parseRefLine = (line: string): { ref: string; sig: string; value?: string } | null => {
    const m = /^(@(?:f\d+:)?e\d+)\s+\[([^\]]+)\]\s+"([^"]*)"(?:\s+value="([^"]*)")?/.exec(line);
    if (!m) return null;
    const framePrefix = m[1]!.includes(':') ? m[1]!.split(':')[0] : '@';
    return {
      ref: m[1]!,
      sig: `${framePrefix}|${m[2]}|${m[3]}`,
      value: m[4],
    };
  };

  const prevNonRef = new Set<string>();
  const nextNonRef = new Set<string>();
  for (const l of prevLines) {
    const p = parseRefLine(l);
    if (p) prevRefBySig.set(p.sig, { ref: p.ref, value: p.value, line: l });
    else prevNonRef.add(l);
  }
  for (const l of nextLines) {
    const p = parseRefLine(l);
    if (p) nextRefBySig.set(p.sig, { ref: p.ref, value: p.value, line: l });
    else nextNonRef.add(l);
  }

  const diffLines: string[] = [];
  if (statusChanged) diffLines.push(`[STATUS] ${prev.status} -> ${next.status}`);
  if (urlChanged) diffLines.push(`[URL] ${next.url}`);
  if (titleChanged) diffLines.push(`[TITLE] ${next.title}`);

  let addedCount = 0;
  let changedCount = 0;
  let removedCount = 0;

  for (const [sig, cur] of nextRefBySig.entries()) {
    const old = prevRefBySig.get(sig);
    if (!old) {
      diffLines.push(`+ ${cur.line}`);
      addedCount++;
    } else if (old.value !== cur.value || old.ref !== cur.ref) {
      diffLines.push(`~ ${cur.line}`);
      changedCount++;
    }
  }
  for (const [sig, old] of prevRefBySig.entries()) {
    if (!nextRefBySig.has(sig)) {
      diffLines.push(`- ${old.line}`);
      removedCount++;
    }
  }
  for (const l of nextNonRef) {
    if (!prevNonRef.has(l)) {
      diffLines.push(`+ ${l}`);
      addedCount++;
    }
  }
  for (const l of prevNonRef) {
    if (!nextNonRef.has(l)) {
      diffLines.push(`- ${l}`);
      removedCount++;
    }
  }

  const changed = diffLines.length > 0;
  const header = `[SNAPSHOT_DIFF ${prev.snapId} -> ${next.snapId} | +${addedCount} ~${changedCount} -${removedCount}]`;
  return {
    mode: 'diff',
    changed,
    fromSnapId: prev.snapId,
    toSnapId: next.snapId,
    urlChanged,
    titleChanged,
    addedCount,
    changedCount,
    removedCount,
    text: changed ? `${header}\n${diffLines.join('\n')}` : `${header}\n(no semantic changes)`,
  };
}

/**
 * Readability-style main content extractor: converts the visible semantic body of a page
 * into clean Markdown while stripping navigation/ads/scripts and running SecretRedactor.
 */
export async function extractReadableMarkdown(options: {
  cdp: CdpClient;
  sessionId: string;
  policy: KurokoPolicy;
  stripQueryParams: string[];
  maxChars?: number;
}): Promise<{
  url: string;
  rawUrl: string;
  title: string;
  markdown: string;
  redactedCount: number;
  truncated: boolean;
}> {
  const { cdp, sessionId, policy, stripQueryParams, maxChars = 48_000 } = options;
  const evalRes = await cdp.send<{
    result?: { value?: { url: string; title: string; markdown: string } };
  }>(
    'Runtime.evaluate',
    {
      returnByValue: true,
      expression: `(() => {
        const SKIP_TAGS = new Set(['SCRIPT','STYLE','NOSCRIPT','SVG','CANVAS','IFRAME','TEMPLATE','HEAD','META','LINK']);
        const CHROME_TAGS = new Set(['NAV','ASIDE','FOOTER']);
        const root = document.querySelector('main, article, [role="main"]') || document.body;
        const out = [];
        const isHidden = (el) => {
          if (!el || el.nodeType !== 1) return false;
          if (el.hidden || el.getAttribute('aria-hidden') === 'true') return true;
          try {
            const st = getComputedStyle(el);
            return st.display === 'none' || st.visibility === 'hidden';
          } catch { return false; }
        };
        const inlineText = (node) => {
          if (!node) return '';
          if (node.nodeType === 3) return (node.nodeValue || '').replace(/\\s+/g, ' ');
          if (node.nodeType !== 1) return '';
          const tag = node.tagName;
          if (SKIP_TAGS.has(tag) || isHidden(node)) return '';
          if (tag === 'CODE') return '\`' + (node.textContent || '').trim() + '\`';
          if (tag === 'A') {
            const href = node.getAttribute('href') || '';
            const txt = (node.textContent || '').replace(/\\s+/g, ' ').trim();
            if (!txt) return '';
            if (href && /^https?:\\/\\//i.test(href)) return '[' + txt + '](' + href + ')';
            return txt;
          }
          if (tag === 'BR') return '\\n';
          let acc = '';
          for (const ch of node.childNodes) acc += inlineText(ch);
          return acc;
        };
        const walk = (node) => {
          if (!node) return;
          if (node.nodeType === 3) {
            const t = (node.nodeValue || '').replace(/\\s+/g, ' ').trim();
            if (t) out.push(t);
            return;
          }
          if (node.nodeType !== 1) return;
          const tag = node.tagName;
          if (SKIP_TAGS.has(tag) || isHidden(node)) return;
          if (root === document.body && CHROME_TAGS.has(tag)) return;
          if (/^H[1-6]$/.test(tag)) {
            const lvl = Number(tag[1]);
            const txt = inlineText(node).trim();
            if (txt) out.push('#'.repeat(lvl) + ' ' + txt);
            return;
          }
          if (tag === 'PRE') {
            const code = (node.textContent || '').trim();
            if (code) out.push('\`\`\`\\n' + code + '\\n\`\`\`');
            return;
          }
          if (tag === 'LI') {
            const txt = inlineText(node).trim();
            if (txt) out.push('- ' + txt);
            return;
          }
          if (tag === 'P' || tag === 'BLOCKQUOTE') {
            const txt = inlineText(node).trim();
            if (txt) out.push(tag === 'BLOCKQUOTE' ? '> ' + txt : txt);
            return;
          }
          if (tag === 'TR') {
            const cells = Array.from(node.querySelectorAll('th,td')).map((c) => inlineText(c).trim());
            if (cells.some(Boolean)) out.push('| ' + cells.join(' | ') + ' |');
            return;
          }
          if (tag === 'INPUT' || tag === 'TEXTAREA') {
            if (node.type === 'password') return;
            const val = (node.value || '').trim();
            const lbl = node.getAttribute('aria-label') || node.getAttribute('placeholder') || node.name || '';
            if (val) out.push((lbl ? lbl + ': ' : '') + val);
            return;
          }
          for (const ch of node.childNodes) walk(ch);
        };
        if (root) walk(root);
        return {
          url: location.href,
          title: document.title || '',
          markdown: out.join('\\n\\n').replace(/\\n{3,}/g, '\\n\\n').trim(),
        };
      })()`,
    },
    sessionId,
    10_000,
  );

  const val = evalRes.result?.value ?? { url: 'about:blank', title: '', markdown: '' };
  const rawUrl = val.url || 'about:blank';
  const safeUrl = redactUrl(rawUrl, stripQueryParams);
  const redactor = new SecretRedactor(policy);
  const safeTitle = redactor.redactText(val.title || '', { placeholderMode: 'simple' });
  const truncated = val.markdown.length > maxChars;
  const bodySlice = truncated ? val.markdown.slice(0, maxChars) : val.markdown;
  const safeBody = redactor.redactText(bodySlice, { placeholderMode: 'detailed' });

  const header = `# ${safeTitle.text || safeUrl}\nSource: ${safeUrl}\n\n`;
  return {
    url: safeUrl,
    rawUrl,
    title: safeTitle.text,
    markdown: `${header}${safeBody.text}${truncated ? '\n\n...(truncated)' : ''}`,
    redactedCount: safeTitle.redactedCount + safeBody.redactedCount,
    truncated,
  };
}
