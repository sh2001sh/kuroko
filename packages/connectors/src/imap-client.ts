import net from 'node:net';
import tls from 'node:tls';
import {
  parseRfc822Message,
  senderMatchesDomain,
  type ParsedEmailMessage,
} from './mime-parser.js';

export interface ImapFetchOptions {
  host: string;
  port: number;
  tls: boolean;
  username: string;
  password: string;
  mailbox?: string;
  fromDomain: string;
  sinceMs: number;
  maxMessages?: number;
  timeoutMs?: number;
  rejectUnauthorized?: boolean;
}

const IMAP_MONTHS = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

function formatImapDate(ms: number): string {
  const d = new Date(ms);
  const day = String(d.getUTCDate()).padStart(2, '0');
  const mon = IMAP_MONTHS[d.getUTCMonth()]!;
  const year = d.getUTCFullYear();
  return `${day}-${mon}-${year}`;
}

function escapeImapQuoted(val: string): string {
  if (/[\r\n]/.test(val)) {
    throw new Error('IMAP parameter cannot contain CR or LF characters.');
  }
  return `"${val.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

interface ImapCommandResult {
  status: 'OK' | 'NO' | 'BAD';
  statusLine: string;
  lines: string[];
  literals: Buffer[];
}

class MinimalImapConnection {
  private socket: net.Socket | tls.TLSSocket | null = null;
  private buf: Buffer = Buffer.alloc(0);
  private tagCounter = 0;

  private activeTag: string | null = null;
  private activeLines: string[] = [];
  private activeLiterals: Buffer[] = [];
  private pendingLiteralBytes = 0;
  private currentResolve: ((res: ImapCommandResult) => void) | null = null;
  private currentReject: ((err: Error) => void) | null = null;
  private awaitingGreeting = false;
  private greetingResolve: (() => void) | null = null;
  private greetingReject: ((err: Error) => void) | null = null;

  async connect(options: {
    host: string;
    port: number;
    useTls: boolean;
    timeoutMs: number;
    rejectUnauthorized?: boolean;
  }): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.destroy();
        reject(new Error(`IMAP connection to ${options.host}:${options.port} timed out`));
      }, options.timeoutMs);

      this.awaitingGreeting = true;
      this.greetingResolve = () => {
        clearTimeout(timer);
        resolve();
      };
      this.greetingReject = (err) => {
        clearTimeout(timer);
        reject(err);
      };

      const onError = (err: Error) => {
        clearTimeout(timer);
        this.failPending(err);
      };

      const sock = options.useTls
        ? tls.connect({
            host: options.host,
            port: options.port,
            servername: options.host,
            rejectUnauthorized: options.rejectUnauthorized ?? true,
          })
        : net.connect({ host: options.host, port: options.port });

      this.socket = sock;
      sock.on('error', onError);
      sock.on('data', (chunk: Buffer) => this.onData(chunk));
      sock.on('close', () => {
        this.failPending(new Error('IMAP connection closed unexpectedly'));
      });
    });
  }

  private failPending(err: Error): void {
    if (this.awaitingGreeting && this.greetingReject) {
      const rej = this.greetingReject;
      this.awaitingGreeting = false;
      this.greetingResolve = null;
      this.greetingReject = null;
      rej(err);
    }
    if (this.currentReject) {
      const rej = this.currentReject;
      this.activeTag = null;
      this.currentResolve = null;
      this.currentReject = null;
      rej(err);
    }
  }

  private onData(chunk: Buffer): void {
    this.buf = Buffer.concat([this.buf, chunk]);
    this.drainBuffer();
  }

  private drainBuffer(): void {
    while (this.buf.length > 0) {
      if (this.pendingLiteralBytes > 0) {
        if (this.buf.length < this.pendingLiteralBytes) return;
        const lit = this.buf.subarray(0, this.pendingLiteralBytes);
        this.buf = this.buf.subarray(this.pendingLiteralBytes);
        this.pendingLiteralBytes = 0;
        this.activeLiterals.push(Buffer.from(lit));
        continue;
      }

      const crlfIdx = this.buf.indexOf('\r\n');
      if (crlfIdx === -1) return;
      const line = this.buf.subarray(0, crlfIdx).toString('utf8');
      this.buf = this.buf.subarray(crlfIdx + 2);

      if (this.awaitingGreeting) {
        if (line.startsWith('* OK') || line.startsWith('* PREAUTH')) {
          this.awaitingGreeting = false;
          const res = this.greetingResolve;
          this.greetingResolve = null;
          this.greetingReject = null;
          res?.();
        } else if (line.startsWith('* BYE')) {
          this.failPending(new Error(`IMAP server rejected connection: ${line}`));
        }
        continue;
      }

      if (!this.activeTag) continue;

      // Check for trailing literal marker `{1234}`
      const litMatch = /\{(\d+)\}$/.exec(line);
      if (litMatch?.[1]) {
        this.activeLines.push(line);
        this.pendingLiteralBytes = Number(litMatch[1]);
        continue;
      }

      if (line.startsWith(`${this.activeTag} `)) {
        const rest = line.slice(this.activeTag.length + 1);
        const statusWord = rest.split(/\s+/)[0]?.toUpperCase();
        const status: 'OK' | 'NO' | 'BAD' =
          statusWord === 'OK' ? 'OK' : statusWord === 'NO' ? 'NO' : 'BAD';

        const resolve = this.currentResolve;
        const result: ImapCommandResult = {
          status,
          statusLine: rest,
          lines: this.activeLines,
          literals: this.activeLiterals,
        };
        this.activeTag = null;
        this.activeLines = [];
        this.activeLiterals = [];
        this.currentResolve = null;
        this.currentReject = null;
        resolve?.(result);
        continue;
      }

      this.activeLines.push(line);
    }
  }

  async command(cmd: string, timeoutMs = 15_000): Promise<ImapCommandResult> {
    if (!this.socket || this.socket.destroyed) {
      throw new Error('IMAP socket is not connected');
    }
    const tag = `K${String(++this.tagCounter).padStart(4, '0')}`;
    this.activeTag = tag;
    this.activeLines = [];
    this.activeLiterals = [];

    return new Promise<ImapCommandResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.failPending(new Error(`IMAP command timed out (${tag})`));
      }, timeoutMs);

      this.currentResolve = (res) => {
        clearTimeout(timer);
        resolve(res);
      };
      this.currentReject = (err) => {
        clearTimeout(timer);
        reject(err);
      };

      this.socket!.write(`${tag} ${cmd}\r\n`);
    });
  }

  destroy(): void {
    if (this.socket) {
      this.socket.removeAllListeners();
      this.socket.destroy();
      this.socket = null;
    }
  }
}

/**
 * Connects over TLS/TCP to an IMAP server strictly read-only (`EXAMINE` + `BODY.PEEK[]`),
 * searches recent emails from `fromDomain`, and returns parsed messages newest-first.
 */
export async function fetchImapMessagesFromDomain(
  options: ImapFetchOptions,
): Promise<ParsedEmailMessage[]> {
  const timeoutMs = options.timeoutMs ?? 15_000;
  const maxMessages = Math.max(1, Math.min(20, options.maxMessages ?? 8));
  const mailbox = options.mailbox || 'INBOX';
  const cutoffMs = Date.now() - options.sinceMs;
  // Pad IMAP SINCE date by 24h because IMAP SINCE ignores time-of-day and server timezone
  const imapSinceDate = formatImapDate(cutoffMs - 24 * 60 * 60 * 1000);

  const conn = new MinimalImapConnection();
  try {
    await conn.connect({
      host: options.host,
      port: options.port,
      useTls: options.tls,
      timeoutMs,
      rejectUnauthorized: options.rejectUnauthorized,
    });

    const loginRes = await conn.command(
      `LOGIN ${escapeImapQuoted(options.username)} ${escapeImapQuoted(options.password)}`,
      timeoutMs,
    );
    if (loginRes.status !== 'OK') {
      throw new Error(`IMAP login failed: ${loginRes.statusLine}`);
    }

    // EXAMINE opens the mailbox strictly READ-ONLY (never marks messages \Seen)
    const examRes = await conn.command(`EXAMINE ${escapeImapQuoted(mailbox)}`, timeoutMs);
    if (examRes.status !== 'OK') {
      throw new Error(`IMAP EXAMINE ${mailbox} failed: ${examRes.statusLine}`);
    }

    const searchRes = await conn.command(
      `UID SEARCH SINCE ${imapSinceDate} FROM ${escapeImapQuoted(options.fromDomain)}`,
      timeoutMs,
    );
    if (searchRes.status !== 'OK') {
      throw new Error(`IMAP UID SEARCH failed: ${searchRes.statusLine}`);
    }

    const uids: number[] = [];
    for (const line of searchRes.lines) {
      if (line.toUpperCase().startsWith('* SEARCH')) {
        const nums = line
          .slice('* SEARCH'.length)
          .trim()
          .split(/\s+/)
          .map(Number)
          .filter((n) => Number.isInteger(n) && n > 0);
        uids.push(...nums);
      }
    }

    if (uids.length === 0) {
      await conn.command('LOGOUT', 3_000).catch(() => {});
      return [];
    }

    // Fetch newest UIDs first
    const recentUids = uids.sort((a, b) => b - a).slice(0, maxMessages);
    const results: ParsedEmailMessage[] = [];

    for (const uid of recentUids) {
      const fetchRes = await conn.command(`UID FETCH ${uid} (INTERNALDATE BODY.PEEK[])`, timeoutMs);
      if (fetchRes.status !== 'OK' || fetchRes.literals.length === 0) continue;

      let internalDateMs: number | undefined;
      for (const line of fetchRes.lines) {
        const m = /INTERNALDATE\s+"([^"]+)"/i.exec(line);
        if (m?.[1]) {
          const parsed = Date.parse(m[1]);
          if (!Number.isNaN(parsed)) internalDateMs = parsed;
        }
      }

      const rawEmail = fetchRes.literals[0]!.toString('utf8');
      const parsed = parseRfc822Message(rawEmail, internalDateMs);

      if (!senderMatchesDomain(parsed.from, options.fromDomain)) continue;
      const effectiveTs = parsed.receivedAtMs ?? internalDateMs ?? Date.now();
      if (effectiveTs < cutoffMs) continue;

      results.push({ ...parsed, receivedAtMs: effectiveTs });
    }

    await conn.command('LOGOUT', 3_000).catch(() => {});
    return results.sort((a, b) => (b.receivedAtMs ?? 0) - (a.receivedAtMs ?? 0));
  } finally {
    conn.destroy();
  }
}
