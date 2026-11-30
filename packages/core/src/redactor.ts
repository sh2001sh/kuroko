import { Transform } from 'node:stream';
import type { KurokoPolicy } from './policy.js';

export interface RedactionMatch {
  pattern: string;
  length: number;
}

export interface RedactionResult {
  text: string;
  redactedCount: number;
  matches: RedactionMatch[];
}

export interface RedactOptions {
  isSensitiveContext?: boolean;
  knownSecrets?: string[];
  placeholderMode?: 'detailed' | 'simple';
}

const DEFAULT_STRIP_QUERY_PARAMS = new Set([
  'token',
  'code',
  'key',
  'secret',
  'sig',
  'access_token',
  'id_token',
  'refresh_token',
  'apikey',
  'api_key',
  'auth',
  'password',
  'passwd',
  'jwt',
  'session',
  'session_id',
  'client_secret',
]);

const BUILTIN_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'private_key', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  { name: 'openai_or_anthropic_key', regex: /\bsk-(?:ant-|proj-|live-|test-)?[a-zA-Z0-9_-]{20,}\b/g },
  { name: 'github_token', regex: /\b(?:gh[pousr]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{22,})\b/g },
  { name: 'resend_key', regex: /\bre_[a-zA-Z0-9_]{20,}\b/g },
  { name: 'aws_access_key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'slack_token', regex: /\bxox[baprs]-[a-zA-Z0-9-]{10,}\b/g },
  { name: 'stripe_key', regex: /\b(?:sk|rk)_(?:live|test)_[a-zA-Z0-9]{20,}\b/g },
  { name: 'stripe_webhook', regex: /\bwhsec_[a-zA-Z0-9]{20,}\b/g },
  { name: 'google_api_key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'jwt', regex: /\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b/g },
];

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function looksLikeHexSecret(token: string, minLen: number): boolean {
  if (token.length < minLen) return false;
  if (!/^[0-9a-fA-F]+$/.test(token)) return false;
  // Pure hex max entropy is 4.0; random hex secrets typically have entropy >= 3.2
  return shannonEntropy(token) >= 3.2;
}

function looksLikeNonSecretToken(token: string): boolean {
  if (token.startsWith('http://') || token.startsWith('https://')) return true;
  if (token.startsWith('/') || token.includes('://')) return true;
  // Normal UUID v4 shouldn't be treated as a secret unless in sensitive context
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(token)) return true;
  // File paths with extensions
  if (/\.(?:js|ts|tsx|jsx|css|html|png|jpg|svg|json|md|yaml|yml)$/i.test(token)) return true;
  return false;
}

export function redactUrl(urlStr: string, extraStripParams: string[] = []): string {
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    return urlStr;
  }

  const stripSet = new Set(DEFAULT_STRIP_QUERY_PARAMS);
  for (const p of extraStripParams) stripSet.add(p.toLowerCase());

  const keysToRedact: string[] = [];
  for (const key of parsed.searchParams.keys()) {
    const lower = key.toLowerCase();
    if (stripSet.has(lower) || lower.includes('token') || lower.includes('secret') || lower.includes('key')) {
      keysToRedact.push(key);
    }
  }
  for (const key of keysToRedact) {
    parsed.searchParams.set(key, '[REDACTED]');
  }

  if (parsed.hash && parsed.hash.length > 1) {
    const frag = parsed.hash.slice(1);
    if (frag.includes('=')) {
      const fragParams = new URLSearchParams(frag);
      let modified = false;
      for (const key of Array.from(fragParams.keys())) {
        const lower = key.toLowerCase();
        if (stripSet.has(lower) || lower.includes('token') || lower.includes('secret') || lower.includes('key')) {
          fragParams.set(key, '[REDACTED]');
          modified = true;
        }
      }
      if (modified) {
        parsed.hash = `#${fragParams.toString()}`;
      }
    }
  }

  return parsed.toString();
}

export class SecretRedactor {
  private readonly customPatterns: Array<{ name: string; regex: RegExp }>;

  constructor(private readonly policy: KurokoPolicy) {
    this.customPatterns = (policy.redaction.extra_patterns ?? []).map((pat, i) => ({
      name: `policy_pattern_${i}`,
      regex: new RegExp(pat, 'g'),
    }));
  }

  private formatPlaceholder(len: number, pattern: string, mode: 'detailed' | 'simple'): string {
    if (mode === 'simple') return '[REDACTED]';
    return `[REDACTED_SECRET: ${len} chars, pattern=${pattern}]`;
  }

  redactText(input: string, options: RedactOptions = {}): RedactionResult {
    if (!this.policy.redaction.enabled || !input) {
      return { text: input, redactedCount: 0, matches: [] };
    }

    const mode = options.placeholderMode ?? 'detailed';
    const matches: RedactionMatch[] = [];
    let output = input;

    // 1. Exact matching for known injected secrets (+ url-encoded, base64, reversed variants)
    if (options.knownSecrets && options.knownSecrets.length > 0) {
      const variants: Array<{ value: string; label: string }> = [];
      for (const secret of options.knownSecrets) {
        if (!secret || secret.length < 4) continue;
        variants.push({ value: secret, label: 'known_secret' });
        const b64 = Buffer.from(secret, 'utf8').toString('base64');
        if (b64 !== secret && b64.length >= 8) {
          variants.push({ value: b64, label: 'known_secret_b64' });
          const b64NoPad = b64.replace(/=+$/, '');
          if (b64NoPad.length >= 8 && b64NoPad !== b64) {
            variants.push({ value: b64NoPad, label: 'known_secret_b64' });
          }
        }
        const b64Lf = Buffer.from(`${secret}\n`, 'utf8').toString('base64');
        if (b64Lf.length >= 8) {
          variants.push({ value: b64Lf, label: 'known_secret_b64_lf' });
        }
        const b64CrLf = Buffer.from(`${secret}\r\n`, 'utf8').toString('base64');
        if (b64CrLf.length >= 8) {
          variants.push({ value: b64CrLf, label: 'known_secret_b64_crlf' });
        }
        const b64Url = Buffer.from(secret, 'utf8').toString('base64url');
        if (b64Url !== secret && b64Url.length >= 8) {
          variants.push({ value: b64Url, label: 'known_secret_b64url' });
        }
        const hex = Buffer.from(secret, 'utf8').toString('hex');
        if (hex.length >= 16) {
          variants.push({ value: hex, label: 'known_secret_hex' });
        }
        const urlEnc = encodeURIComponent(secret);
        if (urlEnc !== secret) {
          variants.push({ value: urlEnc, label: 'known_secret_url' });
        }
        const rev = secret.split('').reverse().join('');
        if (rev !== secret && rev.length >= 8) {
          variants.push({ value: rev, label: 'known_secret_rev' });
        }
      }
      // Sort longest first to avoid partial substitution issues
      variants.sort((a, b) => b.value.length - a.value.length);
      for (const v of variants) {
        const re = new RegExp(escapeRegExp(v.value), 'g');
        output = output.replace(re, (hit) => {
          matches.push({ pattern: v.label, length: hit.length });
          return this.formatPlaceholder(hit.length, v.label, mode);
        });
      }
    }

    // 2. Built-in & policy regexes
    const allPatterns = [...BUILTIN_PATTERNS, ...this.customPatterns];
    for (const { name, regex } of allPatterns) {
      regex.lastIndex = 0;
      output = output.replace(regex, (hit) => {
        if (hit.startsWith('[REDACTED')) return hit;
        matches.push({ pattern: name, length: hit.length });
        return this.formatPlaceholder(hit.length, name, mode);
      });
    }

    // 3. Entropy & sensitive-context token scan
    const minLen = this.policy.redaction.min_entropy_length;
    const minEntropy = this.policy.redaction.min_shannon_entropy;
    const hexMinLen = this.policy.redaction.hex_sensitive_min_length ?? 32;

    output = output.replace(/[A-Za-z0-9_+/=-]{16,}/g, (token) => {
      if (token.startsWith('REDACTED')) return token;
      if (looksLikeNonSecretToken(token)) return token;

      // Pure hex secret inside sensitive context (max Shannon entropy of hex is 4.0)
      if (options.isSensitiveContext && looksLikeHexSecret(token, hexMinLen)) {
        matches.push({ pattern: 'hex_secret', length: token.length });
        return this.formatPlaceholder(token.length, 'hex_secret', mode);
      }

      if (token.length < minLen) return token;

      // Require mixed character classes to reduce false positives on long English words/slugs
      const hasLower = /[a-z]/.test(token);
      const hasUpper = /[A-Z]/.test(token);
      const hasDigit = /[0-9]/.test(token);
      const classCount = Number(hasLower) + Number(hasUpper) + Number(hasDigit);
      if (classCount < 2) return token;

      const ent = shannonEntropy(token);
      const effectiveThreshold = options.isSensitiveContext ? Math.max(3.5, minEntropy - 0.5) : minEntropy;
      // Outside sensitive context, require all 3 classes (upper+lower+digit) or higher entropy to avoid redacting resource slugs
      if (!options.isSensitiveContext && classCount < 3 && ent < effectiveThreshold + 0.35) {
        return token;
      }

      if (ent >= effectiveThreshold) {
        matches.push({ pattern: 'high_entropy', length: token.length });
        return this.formatPlaceholder(token.length, 'high_entropy', mode);
      }
      return token;
    });

    return {
      text: output,
      redactedCount: matches.length,
      matches,
    };
  }

  /**
   * Streaming Transform for child-process stdout/stderr that buffers chunk boundaries
   * so secrets split across adjacent chunks are still caught and redacted.
   */
  createRedactingTransform(knownSecrets: string[] = []): Transform {
    const maxSecretLen = knownSecrets.reduce((max, s) => Math.max(max, Buffer.from(s).toString('base64').length), 0);
    const tailKeep = Math.max(128, maxSecretLen + 16);
    let carry = '';
    const self = this;

    return new Transform({
      decodeStrings: false,
      transform(chunk: Buffer | string, _encoding, callback) {
        const text = carry + (typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
        // Flush up to the last newline if available and safe, else keep tailKeep bytes
        const lastNl = text.lastIndexOf('\n');
        let toFlush = '';
        if (lastNl !== -1 && text.length - lastNl <= tailKeep) {
          toFlush = text.slice(0, lastNl + 1);
          carry = text.slice(lastNl + 1);
        } else if (text.length > tailKeep) {
          toFlush = text.slice(0, text.length - tailKeep);
          carry = text.slice(text.length - tailKeep);
        } else {
          carry = text;
        }

        if (toFlush.length > 0) {
          const redacted = self.redactText(toFlush, {
            knownSecrets,
            placeholderMode: 'simple',
          });
          this.push(redacted.text);
        }
        callback();
      },
      flush(callback) {
        if (carry.length > 0) {
          const redacted = self.redactText(carry, {
            knownSecrets,
            placeholderMode: 'simple',
          });
          this.push(redacted.text);
          carry = '';
        }
        callback();
      },
    });
  }
}

export function wrapUntrustedContent(content: string, sourceLabel?: string): string {
  // Neutralize any attempt by untrusted content to inject closing delimiters
  const sanitized = content.replace(/---\s*(BEGIN|END)\s+UNTRUSTED\s+EXTERNAL\s+CONTENT[^-]*---/gi, '[DELIMITER_STRIPPED]');
  const header = sourceLabel
    ? `--- BEGIN UNTRUSTED EXTERNAL CONTENT (${sourceLabel}) ---`
    : '--- BEGIN UNTRUSTED EXTERNAL CONTENT ---';
  return `${header}\n${sanitized}\n--- END UNTRUSTED EXTERNAL CONTENT ---`;
}

export function summarizeSecretMask(secret: string): string {
  const len = secret.length;
  if (len <= 6) return `*** (${len} chars)`;
  const prefix = secret.slice(0, 3);
  const suffix = secret.slice(-4);
  return `${prefix}***${suffix} (${len} chars)`;
}
