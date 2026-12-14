import fs from 'node:fs';
import path from 'node:path';
import type { KurokoPaths } from './paths.js';
import { redactUrl } from './redactor.js';

export interface AuditEntry {
  ts: string;
  action: string;
  risk: 'local' | 'read' | 'write' | 'exec';
  status: 'ok' | 'blocked' | 'human_required' | 'oauth_consent' | 'pending_approval' | 'error';
  agentId?: string;
  sessionId?: string;
  cwd?: string;
  profile?: string;
  url?: string;
  target?: string;
  keyName?: string;
  redactedCount?: number;
  detail?: string;
}

export class AuditLogger {
  private readonly listeners = new Set<(entry: AuditEntry) => void>();

  constructor(private readonly paths: KurokoPaths) {}

  subscribe(listener: (entry: AuditEntry) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  log(entry: Omit<AuditEntry, 'ts'>): AuditEntry {
    const record: AuditEntry = {
      ts: new Date().toISOString(),
      ...entry,
      url: entry.url ? redactUrl(entry.url) : undefined,
    };
    const dir = path.dirname(this.paths.auditFile);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.appendFileSync(this.paths.auditFile, `${JSON.stringify(record)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    for (const fn of this.listeners) {
      try {
        fn(record);
      } catch {
        // ignore listener errors
      }
    }
    return record;
  }

  tail(limit = 20): AuditEntry[] {
    if (!fs.existsSync(this.paths.auditFile)) return [];
    const lines = fs
      .readFileSync(this.paths.auditFile, 'utf8')
      .split(/\r?\n/)
      .filter(Boolean);
    const sliced = lines.slice(-Math.max(1, limit));
    const entries: AuditEntry[] = [];
    for (const line of sliced) {
      try {
        entries.push(JSON.parse(line) as AuditEntry);
      } catch {
        // skip malformed lines
      }
    }
    return entries;
  }

  readAll(maxEntries = 2000): AuditEntry[] {
    return this.tail(maxEntries);
  }
}
