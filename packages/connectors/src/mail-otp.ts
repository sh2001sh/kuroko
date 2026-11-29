import fs from 'node:fs';
import path from 'node:path';
import { parseDurationMs, type KurokoConfig } from '@kuroko/core';
import type { VaultProvider } from '@kuroko/vault';
import { fetchGmailMessagesFromDomain } from './gmail-client.js';
import { fetchImapMessagesFromDomain } from './imap-client.js';
import { fetchOutlookMessagesFromDomain } from './outlook-client.js';
import {
  parseRfc822Message,
  senderMatchesDomain,
  type ParsedEmailMessage,
} from './mime-parser.js';
import type { Connector, ConnectorContext, ConnectorExecutionResult } from './types.js';

export interface ExtractedOtpResult {
  provider: string;
  from: string;
  subject: string;
  receivedAt: string;
  code?: string;
  hasActivationLink: boolean;
  activationLinkHost?: string;
}

export interface InternalResolvedActivationLink {
  provider: string;
  from: string;
  subject: string;
  receivedAt: string;
  /** INTERNAL ONLY: open directly in isolated browser, NEVER print raw bearer URL to stdout */
  url: string;
  host: string;
}

export function extractOtpCode(text: string): string | undefined {
  // Prefer codes near explicit OTP keywords (English + common Chinese verification phrases)
  const contextual =
    /(?:verification|verify|security|login|sign[- ]?in|one[- ]?time|otp|passcode|code|验证码|校验码)\s*(?:is|:|：|-)?\s*\b([0-9]{4,8}|[A-Z0-9]{6,8})\b/i.exec(
      text,
    );
  if (contextual?.[1]) {
    return contextual[1];
  }

  // Standalone 6-digit code bounded by whitespace/punctuation
  const standalone6 = /(?:^|[\s:(【\[])([0-9]{6})(?:[\s.)】\],;!?]|$)/m.exec(text);
  if (standalone6?.[1]) {
    return standalone6[1];
  }

  return undefined;
}

export function extractActivationLink(text: string): string | undefined {
  const urls = text.match(/https?:\/\/[^\s<>"')]+/gi) ?? [];
  for (const raw of urls) {
    const cleaned = raw.replace(/[.,;!?]+$/, '');
    if (/(?:verify|confirm|activate|magic|auth|login|token|callback|signin|signup)/i.test(cleaned)) {
      return cleaned;
    }
  }
  return undefined;
}

function validateDomainParam(from: unknown): string {
  const fromDomain = typeof from === 'string' ? from.trim().toLowerCase().replace(/^@/, '') : '';
  if (!fromDomain || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(fromDomain)) {
    throw new Error('mail-otp requires a valid --from <domain> parameter (e.g. --from resend.com).');
  }
  return fromDomain;
}

function fetchLocalDirMessages(
  mailDir: string,
  fromDomain: string,
  sinceMs: number,
): ParsedEmailMessage[] {
  if (!fs.existsSync(mailDir)) {
    throw new Error(`Configured mail directory does not exist: ${mailDir}`);
  }
  const cutoff = Date.now() - sinceMs;
  const files = fs
    .readdirSync(mailDir)
    .map((name) => {
      const full = path.join(mailDir, name);
      const stat = fs.statSync(full);
      return { full, mtimeMs: stat.mtimeMs, isFile: stat.isFile() };
    })
    .filter((f) => f.isFile)
    .sort((a, b) => b.mtimeMs - a.mtimeMs);

  const matched: ParsedEmailMessage[] = [];
  for (const file of files) {
    const raw = fs.readFileSync(file.full, 'utf8');
    const parsed = parseRfc822Message(raw, file.mtimeMs);
    if (!senderMatchesDomain(parsed.from, fromDomain)) continue;
    const ts = parsed.receivedAtMs ?? file.mtimeMs;
    if (ts < cutoff) continue;
    matched.push({ ...parsed, receivedAtMs: ts });
  }
  return matched.sort((a, b) => (b.receivedAtMs ?? 0) - (a.receivedAtMs ?? 0));
}

export async function fetchScopedEmails(options: {
  config: KurokoConfig;
  vault: VaultProvider;
  fromDomain: string;
  sinceMs: number;
}): Promise<{ provider: string; messages: ParsedEmailMessage[] }> {
  const { config, vault, fromDomain, sinceMs } = options;

  // Env override KUROKO_MAIL_DIR takes precedence for local testing/maildir workflows
  if (process.env.KUROKO_MAIL_DIR) {
    return {
      provider: 'local-dir',
      messages: fetchLocalDirMessages(process.env.KUROKO_MAIL_DIR, fromDomain, sinceMs),
    };
  }

  const provider = config.mail?.provider ?? 'none';

  if (provider === 'local-dir') {
    const dir = config.mail.local_dir;
    if (!dir) {
      throw new Error('mail.provider is "local-dir" but mail.local_dir is not set in config.yaml.');
    }
    return {
      provider: 'local-dir',
      messages: fetchLocalDirMessages(dir, fromDomain, sinceMs),
    };
  }

  if (provider === 'imap') {
    const imapCfg = config.mail.imap;
    if (!imapCfg.host || !imapCfg.username) {
      throw new Error(
        'IMAP is not configured. Run: echo "$APP_PASSWORD" | kuroko mail setup imap --host imap.gmail.com --user you@example.com',
      );
    }
    const password = await vault.getSecretInternal(imapCfg.password_vault_key || 'MAIL_IMAP_PASSWORD');
    if (!password) {
      throw new Error(
        `IMAP password not found in vault://${imapCfg.password_vault_key}. Re-run "kuroko mail setup imap".`,
      );
    }
    const messages = await fetchImapMessagesFromDomain({
      host: imapCfg.host,
      port: imapCfg.port || 993,
      tls: imapCfg.tls !== false,
      username: imapCfg.username,
      password,
      mailbox: imapCfg.mailbox || 'INBOX',
      fromDomain,
      sinceMs,
    });
    return { provider: 'imap', messages };
  }

  if (provider === 'gmail') {
    const messages = await fetchGmailMessagesFromDomain({
      config,
      vault,
      fromDomain,
      sinceMs,
    });
    return { provider: 'gmail', messages };
  }

  if (provider === 'outlook') {
    const messages = await fetchOutlookMessagesFromDomain({
      config,
      vault,
      fromDomain,
      sinceMs,
    });
    return { provider: 'outlook', messages };
  }

  throw new Error(
    'No mail provider configured. Run "kuroko mail setup imap ...", "kuroko mail auth gmail --client-id <ID>", or "kuroko mail auth outlook --client-id <ID>", or set KUROKO_MAIL_DIR.',
  );
}

/**
 * INTERNAL ONLY: Resolves the latest activation/magic link from a domain-scoped email
 * so the daemon can open it blindly inside the isolated browser without printing bearer tokens.
 */
export async function resolveActivationLinkInternal(options: {
  config: KurokoConfig;
  vault: VaultProvider;
  from: string;
  since?: string;
}): Promise<InternalResolvedActivationLink> {
  const fromDomain = validateDomainParam(options.from);
  const sinceStr = options.since || '5m';
  const sinceMs = parseDurationMs(sinceStr);

  const { provider, messages } = await fetchScopedEmails({
    config: options.config,
    vault: options.vault,
    fromDomain,
    sinceMs,
  });

  for (const msg of messages) {
    const link = extractActivationLink(msg.combinedText);
    if (!link) continue;
    let host = 'unknown';
    try {
      host = new URL(link).hostname;
    } catch {
      continue;
    }
    return {
      provider,
      from: msg.from,
      subject: msg.subject,
      receivedAt: new Date(msg.receivedAtMs ?? Date.now()).toISOString(),
      url: link,
      host,
    };
  }

  throw new Error(
    `No activation/magic link found in emails from "${fromDomain}" within the last ${sinceStr} (provider=${provider}).`,
  );
}

export class MailOtpConnector implements Connector {
  readonly descriptor = {
    name: 'mail-otp',
    version: '0.2.0',
    summary: 'Domain-scoped OTP & blind magic-link connector (IMAP / Gmail / Outlook OAuth / local-dir; HITL act-gated)',
    enabled: true,
    actions: [
      {
        name: 'fetch',
        risk: 'act' as const,
        summary: 'Extract recent verification code from messages sent by a specific sender domain',
        params: [
          { name: 'from', required: true, description: 'Required sender domain (e.g. resend.com)' },
          { name: 'since', required: false, description: 'Lookback window (default: 5m)' },
        ],
      },
      {
        name: 'open-link',
        risk: 'act' as const,
        summary: 'Blindly open a domain-scoped activation/magic link inside the isolated browser without printing bearer tokens',
        params: [
          { name: 'from', required: true, description: 'Required sender domain (e.g. resend.com)' },
          { name: 'since', required: false, description: 'Lookback window (default: 5m)' },
        ],
      },
    ],
  };

  async execute(
    action: string,
    params: Record<string, unknown>,
    ctx: ConnectorContext,
  ): Promise<ConnectorExecutionResult> {
    if (action !== 'fetch') {
      return { ok: false, error: `Action "${action}" must be invoked via dedicated daemon/CLI handler.` };
    }

    let fromDomain: string;
    try {
      fromDomain = validateDomainParam(params.from);
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }

    const sinceStr = typeof params.since === 'string' ? params.since : '5m';
    const sinceMs = parseDurationMs(sinceStr);

    let fetched: { provider: string; messages: ParsedEmailMessage[] };
    try {
      fetched = await fetchScopedEmails({
        config: ctx.config,
        vault: ctx.vault,
        fromDomain,
        sinceMs,
      });
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }

    const latest = fetched.messages[0];
    if (!latest) {
      return {
        ok: false,
        error: `No recent email matching --from ${fromDomain} within the last ${sinceStr} (provider=${fetched.provider}).`,
      };
    }

    const code = extractOtpCode(`${latest.subject}\n${latest.combinedText}`);
    const link = extractActivationLink(latest.combinedText);
    let activationLinkHost: string | undefined;
    if (link) {
      try {
        activationLinkHost = new URL(link).hostname;
      } catch {
        // ignore
      }
    }

    const result: ExtractedOtpResult = {
      provider: fetched.provider,
      from: latest.from,
      subject: latest.subject,
      receivedAt: new Date(latest.receivedAtMs ?? Date.now()).toISOString(),
      code,
      hasActivationLink: Boolean(link),
      activationLinkHost,
    };

    const lines = [
      `provider: ${result.provider}`,
      `from: ${result.from}`,
      `subject: ${result.subject}`,
      `received_at: ${result.receivedAt}`,
      result.code ? `otp_code: ${result.code}` : 'otp_code: (none found)',
      result.hasActivationLink
        ? `activation_link: [REDACTED_BEARER_LINK host=${activationLinkHost ?? 'unknown'} — use "kuroko act mail-open-link --from ${fromDomain}" to open blindly]`
        : 'activation_link: none',
    ];

    return {
      ok: true,
      untrusted: true,
      data: result,
      text: lines.join('\n'),
    };
  }
}
