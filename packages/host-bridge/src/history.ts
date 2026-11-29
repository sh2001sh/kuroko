import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  evaluateUrlPolicy,
  redactUrl,
  SecretRedactor,
  type KurokoConfig,
  type KurokoPolicy,
} from '@kuroko/core';
import { resolveHostChromeProfile } from './chrome-paths.js';
import { loadNodeSqlite } from './sqlite-loader.js';

export interface HistoryItem {
  url: string;
  title: string;
  visitCount: number;
  lastVisitAt: string;
}

export interface HistoryQueryOptions {
  query?: string;
  limit?: number;
  days?: number;
  profileDirOverride?: string;
}

const WEBKIT_EPOCH_OFFSET_MS = 11644473600n * 1000n;

function webkitTimestampToIso(webkitMicros: bigint | number): string {
  const micros = typeof webkitMicros === 'bigint' ? webkitMicros : BigInt(Math.trunc(webkitMicros || 0));
  if (micros <= 0n) return new Date(0).toISOString();
  const unixMs = Number(micros / 1000n - WEBKIT_EPOCH_OFFSET_MS);
  return new Date(unixMs).toISOString();
}

function unixMsToWebkitTimestamp(unixMs: number): bigint {
  return (BigInt(Math.trunc(unixMs)) + WEBKIT_EPOCH_OFFSET_MS) * 1000n;
}

function copySqliteWithWal(sourceDbPath: string, tempDir: string): string {
  const destDbPath = path.join(tempDir, 'History');
  fs.copyFileSync(sourceDbPath, destDbPath);
  for (const suffix of ['-wal', '-shm', '-journal']) {
    const sidecar = `${sourceDbPath}${suffix}`;
    if (fs.existsSync(sidecar)) {
      try {
        fs.copyFileSync(sidecar, `${destDbPath}${suffix}`);
      } catch {
        // Sidecar may disappear mid-checkpoint; best-effort copy
      }
    }
  }
  return destDbPath;
}

export async function queryHostChromeHistory(
  config: KurokoConfig,
  policy: KurokoPolicy,
  options: HistoryQueryOptions = {},
): Promise<{ profile: string; items: HistoryItem[]; filteredByPolicy: number }> {
  const profileDir =
    options.profileDirOverride ?? resolveHostChromeProfile(config)?.profilePath ?? null;
  if (!profileDir) {
    throw new Error(
      'Could not locate host Chrome/Edge/Brave profile directory. Configure host_bridge.chrome_profile_path in config.yaml.',
    );
  }

  const historyPath = path.join(profileDir, 'History');
  if (!fs.existsSync(historyPath)) {
    throw new Error(`Host browser History database not found at: ${historyPath}`);
  }

  const limit = Math.max(1, Math.min(200, options.limit ?? 20));
  const maxDays = options.days ?? config.host_bridge.history_max_days ?? 30;
  const minWebkitTs = unixMsToWebkitTimestamp(Date.now() - maxDays * 24 * 60 * 60 * 1000);

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-history-'));
  try {
    const tempDbPath = copySqliteWithWal(historyPath, tempDir);
    const { DatabaseSync } = await loadNodeSqlite();
    const db = new DatabaseSync(tempDbPath);
    try {
      const fetchLimit = Math.min(500, limit * 4);
      let rows: Array<{
        url: string;
        title: string;
        visit_count: number | bigint;
        last_visit_time: number | bigint;
      }>;

      if (options.query && options.query.trim()) {
        const like = `%${options.query.trim()}%`;
        const stmt = db.prepare(`
          SELECT url, title, visit_count, last_visit_time
          FROM urls
          WHERE last_visit_time >= ?
            AND (url LIKE ? COLLATE NOCASE OR title LIKE ? COLLATE NOCASE)
          ORDER BY last_visit_time DESC
          LIMIT ?
        `);
        stmt.setReadBigInts(true);
        rows = stmt.all(minWebkitTs, like, like, fetchLimit) as typeof rows;
      } else {
        const stmt = db.prepare(`
          SELECT url, title, visit_count, last_visit_time
          FROM urls
          WHERE last_visit_time >= ?
          ORDER BY last_visit_time DESC
          LIMIT ?
        `);
        stmt.setReadBigInts(true);
        rows = stmt.all(minWebkitTs, fetchLimit) as typeof rows;
      }

      const redactor = new SecretRedactor(policy);
      const items: HistoryItem[] = [];
      let filteredByPolicy = 0;

      for (const row of rows) {
        const decision = evaluateUrlPolicy(row.url, policy);
        if (!decision.allowed) {
          filteredByPolicy++;
          continue;
        }
        const safeUrl = redactUrl(row.url, config.host_bridge.strip_query_params);
        const safeTitle = redactor.redactText(row.title ?? '', { placeholderMode: 'simple' }).text;
        items.push({
          url: safeUrl,
          title: safeTitle,
          visitCount: Number(row.visit_count ?? 0),
          lastVisitAt: webkitTimestampToIso(row.last_visit_time ?? 0n),
        });
        if (items.length >= limit) break;
      }

      return { profile: profileDir, items, filteredByPolicy };
    } finally {
      db.close();
    }
  } finally {
    try {
      fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    } catch {
      // Best-effort cleanup of temp directory
    }
  }
}
