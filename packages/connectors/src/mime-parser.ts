export interface ParsedEmailMessage {
  from: string;
  subject: string;
  date?: string;
  receivedAtMs?: number;
  textBody: string;
  htmlBody: string;
  combinedText: string;
}

export function decodeRfc2047(input: string): string {
  return input.replace(/=\?([^?]+)\?([BQ])\?([^?]*)\?=/gi, (_match, _charset, encoding, payload) => {
    try {
      const enc = String(encoding).toUpperCase();
      if (enc === 'B') {
        return Buffer.from(String(payload), 'base64').toString('utf8');
      }
      if (enc === 'Q') {
        const bytes: number[] = [];
        const raw = String(payload).replace(/_/g, ' ');
        for (let i = 0; i < raw.length; i++) {
          if (raw[i] === '=' && i + 2 < raw.length && /^[0-9A-Fa-f]{2}$/.test(raw.slice(i + 1, i + 3))) {
            bytes.push(parseInt(raw.slice(i + 1, i + 3), 16));
            i += 2;
          } else {
            bytes.push(raw.charCodeAt(i));
          }
        }
        return Buffer.from(bytes).toString('utf8');
      }
    } catch {
      // fall through
    }
    return _match;
  });
}

export function decodeQuotedPrintable(input: string): string {
  const unfolded = input.replace(/=\r?\n/g, '');
  const bytes: number[] = [];
  for (let i = 0; i < unfolded.length; i++) {
    if (
      unfolded[i] === '=' &&
      i + 2 < unfolded.length &&
      /^[0-9A-Fa-f]{2}$/.test(unfolded.slice(i + 1, i + 3))
    ) {
      bytes.push(parseInt(unfolded.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(unfolded.charCodeAt(i) & 0xff);
    }
  }
  return Buffer.from(bytes).toString('utf8');
}

export function decodeTransferBody(body: string, transferEncoding?: string): string {
  const enc = (transferEncoding ?? '').trim().toLowerCase();
  if (enc === 'base64') {
    const cleaned = body.replace(/\s+/g, '');
    return Buffer.from(cleaned, 'base64').toString('utf8');
  }
  if (enc === 'quoted-printable') {
    return decodeQuotedPrintable(body);
  }
  return body;
}

export function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/&#(\d+);/g, (_m, code) => String.fromCharCode(Number(code)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
}

export function htmlToSearchableText(html: string): string {
  // Preserve href URLs next to link text so activation links in HTML-only emails remain extractable
  const withLinks = html.replace(
    /<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi,
    (_m, href, inner) => ` ${inner} (${decodeHtmlEntities(String(href))}) `,
  );
  const withoutScripts = withLinks
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ');
  const stripped = withoutScripts.replace(/<[^>]+>/g, ' ');
  return decodeHtmlEntities(stripped).replace(/\s+/g, ' ').trim();
}

function parseHeadersBlock(headerBlock: string): Record<string, string> {
  const unfolded = headerBlock.replace(/\r?\n[ \t]+/g, ' ');
  const headers: Record<string, string> = {};
  for (const line of unfolded.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      headers[key] = headers[key] ? `${headers[key]}, ${val}` : val;
    }
  }
  return headers;
}

function extractBoundary(contentType: string): string | null {
  const quoted = /boundary="([^"]+)"/i.exec(contentType);
  if (quoted?.[1]) return quoted[1];
  const bare = /boundary=([^;\s]+)/i.exec(contentType);
  return bare?.[1] ?? null;
}

function extractMimeParts(
  rawSection: string,
  out: { textParts: string[]; htmlParts: string[] },
  depth = 0,
): void {
  if (depth > 8) return;
  const splitMatch = /\r?\n\r?\n/.exec(rawSection);
  const headerBlock = splitMatch ? rawSection.slice(0, splitMatch.index) : rawSection;
  const bodyBlock = splitMatch ? rawSection.slice(splitMatch.index + splitMatch[0].length) : '';

  const headers = parseHeadersBlock(headerBlock);
  const contentType = (headers['content-type'] ?? 'text/plain').toLowerCase();
  const transferEnc = headers['content-transfer-encoding'];

  if (contentType.startsWith('multipart/')) {
    const boundary = extractBoundary(headers['content-type'] ?? '');
    if (!boundary) return;
    const delimiter = `--${boundary}`;
    const chunks = bodyBlock.split(delimiter);
    for (let i = 1; i < chunks.length; i++) {
      const part = chunks[i]!;
      if (part.startsWith('--')) break; // closing boundary
      const trimmed = part.replace(/^\r?\n/, '').replace(/\r?\n$/, '');
      if (trimmed) extractMimeParts(trimmed, out, depth + 1);
    }
    return;
  }

  const decoded = decodeTransferBody(bodyBlock, transferEnc);
  if (contentType.startsWith('text/html')) {
    out.htmlParts.push(decoded);
  } else if (contentType.startsWith('text/plain') || !headers['content-type']) {
    out.textParts.push(decoded);
  }
}

export function parseRfc822Message(raw: string, fallbackReceivedAtMs?: number): ParsedEmailMessage {
  const splitMatch = /\r?\n\r?\n/.exec(raw);
  const headerBlock = splitMatch ? raw.slice(0, splitMatch.index) : raw;
  const headers = parseHeadersBlock(headerBlock);

  const out = { textParts: [] as string[], htmlParts: [] as string[] };
  extractMimeParts(raw, out, 0);

  const textBody = out.textParts.join('\n').trim();
  const htmlBody = out.htmlParts.join('\n').trim();
  const combinedText = [textBody, htmlBody ? htmlToSearchableText(htmlBody) : '']
    .filter(Boolean)
    .join('\n')
    .trim();

  const dateHeader = headers['date'];
  const parsedTs = dateHeader ? Date.parse(dateHeader) : NaN;
  const receivedAtMs = !Number.isNaN(parsedTs) ? parsedTs : fallbackReceivedAtMs;

  return {
    from: decodeRfc2047(headers['from'] ?? ''),
    subject: decodeRfc2047(headers['subject'] ?? ''),
    date: dateHeader,
    receivedAtMs,
    textBody,
    htmlBody,
    combinedText,
  };
}

export function senderMatchesDomain(fromHeader: string, targetDomain: string): boolean {
  const domain = targetDomain.trim().toLowerCase().replace(/^@/, '');
  const emailMatch = /[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+)/.exec(fromHeader);
  if (!emailMatch?.[1]) return false;
  const senderDomain = emailMatch[1].toLowerCase();
  return senderDomain === domain || senderDomain.endsWith(`.${domain}`);
}
