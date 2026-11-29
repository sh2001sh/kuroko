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
import type { BookmarkItem, BookmarkQueryOptions } from './bookmarks.js';
import type { HistoryItem, HistoryQueryOptions } from './history.js';
import { loadNodeSqlite } from './sqlite-loader.js';

export interface HostFirefoxProfile {
  browser: string;
  profilePath: string;
  displayName: string;
}

interface FirefoxBaseCandidate {
  browser: string;
  baseDir: string;
}

function getFirefoxBaseCandidates(): FirefoxBaseCandidate[] {
  const home = os.homedir();
  if (process.platform === 'win32') {
    const appData = process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming');
    return [
      { browser: 'Mozilla Firefox', baseDir: path.join(appData, 'Mozilla', 'Firefox') },
      { browser: 'Zen Browser', baseDir: path.join(appData, 'zen') },
      { browser: 'LibreWolf', baseDir: path.join(appData, 'librewolf') },
    ];
  }
  if (process.platform === 'darwin') {
    const appSupport = path.join(home, 'Library', 'Application Support');
    return [
      { browser: 'Mozilla Firefox', baseDir: path.join(appSupport, 'Firefox') },
      { browser: 'Zen Browser', baseDir: path.join(appSupport, 'zen') },
      { browser: 'LibreWolf', baseDir: path.join(appSupport, 'librewolf') },
    ];
  }
  return [
    { browser: 'Mozilla Firefox', baseDir: path.join(home, '.mozilla', 'firefox') },
    { browser: 'Zen Browser', baseDir: path.join(home, '.zen') },
    { browser: 'LibreWolf', baseDir: path.join(home, '.librewolf') },
  ];
}

interface ParsedIniSection {
  header: string;
  values: Record<string, string>;
}

function parseProfilesIni(raw: string): ParsedIniSection[] {
  const sections: ParsedIniSection[] = [];
  let current: ParsedIniSection | null = null;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      current = { header: trimmed.slice(1, -1).trim(), values: {} };
      sections.push(current);
      continue;
    }
    const eq = trimmed.indexOf('=');
    if (eq !== -1 && current) {
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim();
      current.values[key] = val;
    }
  }
  return sections;
}

function resolveProfileFromIni(baseDir: string): { profilePath: string; displayName: string } | null {
  const iniPath = path.join(baseDir, 'profiles.ini');
  if (!fs.existsSync(iniPath)) return null;

  const sections = parseProfilesIni(fs.readFileSync(iniPath, 'utf8'));
  const profiles = sections.filter((s) => s.header.toLowerCase().startsWith('profile'));
  const installs = sections.filter((s) => s.header.toLowerCase().startsWith('install'));

  const resolveSectionPath = (sec: ParsedIniSection): string | null => {
    const relPath = sec.values.Path;
    if (!relPath) return null;
    const isRelative = sec.values.IsRelative !== '0';
    const full = isRelative ? path.join(baseDir, relPath) : relPath;
    return fs.existsSync(path.join(full, 'places.sqlite')) ? full : null;
  };

  // 1. Prefer [Install*] Default= path (Firefox 67+ dedicated per-install default)
  for (const inst of installs) {
    const def = inst.values.Default;
    if (!def) continue;
    const candidate = path.isAbsolute(def) ? def : path.join(baseDir, def);
    if (fs.existsSync(path.join(candidate, 'places.sqlite'))) {
      const matched = profiles.find((p) => p.values.Path === def);
      return {
        profilePath: candidate,
        displayName: matched?.values.Name || path.basename(candidate),
      };
    }
  }

  // 2. Fallback to [Profile*] Default=1
  const defaultSec = profiles.find((p) => p.values.Default === '1');
  if (defaultSec) {
    const full = resolveSectionPath(defaultSec);
    if (full) {
      return { profilePath: full, displayName: defaultSec.values.Name || path.basename(full) };
    }
  }

  // 3. Fallback to first profile containing places.sqlite
  for (const p of profiles) {
    const full = resolveSectionPath(p);
    if (full) {
      return { profilePath: full, displayName: p.values.Name || path.basename(full) };
    }
  }

  return null;
}

export function resolveHostFirefoxProfile(config: KurokoConfig): HostFirefoxProfile | null {
  const configured = config.host_bridge.firefox_profile_path;
  if (configured && configured !== 'auto') {
    const resolved = path.resolve(configured);
    if (fs.existsSync(path.join(resolved, 'places.sqlite'))) {
      return {
        browser: 'Firefox (custom)',
        profilePath: resolved,
        displayName: path.basename(resolved),
      };
    }
    const fromIni = resolveProfileFromIni(resolved);
    if (fromIni) {
      return {
        browser: 'Firefox (custom)',
        profilePath: fromIni.profilePath,
        displayName: fromIni.displayName,
      };
    }
    return null;
  }

  for (const cand of getFirefoxBaseCandidates()) {
    if (!fs.existsSync(cand.baseDir)) continue;
    const found = resolveProfileFromIni(cand.baseDir);
    if (found) {
      return {
        browser: cand.browser,
        profilePath: found.profilePath,
        displayName: found.displayName,
      };
    }
  }
  return null;
}

function copyPlacesSqliteWithWal(sourceDbPath: string, tempDir: string): string {
  const destDbPath = path.join(tempDir, 'places.sqlite');
  fs.copyFileSync(sourceDbPath, destDbPath);
  for (const suffix of ['-wal', '-shm', '-journal']) {
    const sidecar = `${sourceDbPath}${suffix}`;
    if (fs.existsSync(sidecar)) {
      try {
        fs.copyFileSync(sidecar, `${destDbPath}${suffix}`);
      } catch {
        // best-effort copy
      }
    }
  }
  return destDbPath;
}

function prTimeMicrosToIso(micros: bigint | number | null | undefined): string {
  if (micros === null || micros === undefined) return new Date(0).toISOString();
  const bi = typeof micros === 'bigint' ? micros : BigInt(Math.trunc(micros || 0));
  if (bi <= 0n) return new Date(0).toISOString();
  return new Date(Number(bi / 1000n)).toISOString();
}

export async function queryHostFirefoxHistory(
  config: KurokoConfig,
  policy: KurokoPolicy,
  options: HistoryQueryOptions = {},
): Promise<{ profile: string; items: HistoryItem[]; filteredByPolicy: number }> {
  const profileDir =
    options.profileDirOverride ?? resolveHostFirefoxProfile(config)?.profilePath ?? null;
  if (!profileDir) {
    throw new Error(
      'Could not locate host Firefox/Zen/LibreWolf profile directory. Configure host_bridge.firefox_profile_path in config.yaml.',
    );
  }

  const placesPath = path.join(profileDir, 'places.sqlite');
  if (!fs.existsSync(placesPath)) {
    throw new Error(`Host Firefox places.sqlite database not found at: ${placesPath}`);
  }

  const limit = Math.max(1, Math.min(200, options.limit ?? 20));
  const maxDays = options.days ?? config.host_bridge.history_max_days ?? 30;
  const minPrTimeMicros = BigInt(Date.now() - maxDays * 24 * 60 * 60 * 1000) * 1000n;

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-ff-history-'));
  try {
    const tempDbPath = copyPlacesSqliteWithWal(placesPath, tempDir);
    const { DatabaseSync } = await loadNodeSqlite();
    const db = new DatabaseSync(tempDbPath);
    try {
      const fetchLimit = Math.min(500, limit * 4);
      let rows: Array<{
        url: string;
        title: string | null;
        visit_count: number | bigint;
        last_visit_date: number | bigint | null;
      }>;

      if (options.query && options.query.trim()) {
        const like = `%${options.query.trim()}%`;
        const stmt = db.prepare(`
          SELECT url, title, visit_count, last_visit_date
          FROM moz_places
          WHERE last_visit_date IS NOT NULL
            AND last_visit_date >= ?
            AND (url LIKE ? COLLATE NOCASE OR COALESCE(title, '') LIKE ? COLLATE NOCASE)
          ORDER BY last_visit_date DESC
          LIMIT ?
        `);
        stmt.setReadBigInts(true);
        rows = stmt.all(minPrTimeMicros, like, like, fetchLimit) as typeof rows;
      } else {
        const stmt = db.prepare(`
          SELECT url, title, visit_count, last_visit_date
          FROM moz_places
          WHERE last_visit_date IS NOT NULL
            AND last_visit_date >= ?
          ORDER BY last_visit_date DESC
          LIMIT ?
        `);
        stmt.setReadBigInts(true);
        rows = stmt.all(minPrTimeMicros, fetchLimit) as typeof rows;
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
          lastVisitAt: prTimeMicrosToIso(row.last_visit_date),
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
      // ignore
    }
  }
}

export async function queryHostFirefoxBookmarks(
  config: KurokoConfig,
  policy: KurokoPolicy,
  options: BookmarkQueryOptions = {},
): Promise<{ profile: string; items: BookmarkItem[]; filteredByPolicy: number }> {
  const profileDir =
    options.profileDirOverride ?? resolveHostFirefoxProfile(config)?.profilePath ?? null;
  if (!profileDir) {
    throw new Error(
      'Could not locate host Firefox/Zen/LibreWolf profile directory. Configure host_bridge.firefox_profile_path in config.yaml.',
    );
  }

  const placesPath = path.join(profileDir, 'places.sqlite');
  if (!fs.existsSync(placesPath)) {
    throw new Error(`Host Firefox places.sqlite database not found at: ${placesPath}`);
  }

  const limit = Math.max(1, Math.min(500, options.limit ?? 50));
  const queryLower = options.query?.trim().toLowerCase() ?? '';

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-ff-bookmarks-'));
  try {
    const tempDbPath = copyPlacesSqliteWithWal(placesPath, tempDir);
    const { DatabaseSync } = await loadNodeSqlite();
    const db = new DatabaseSync(tempDbPath);
    try {
      // Load folders for path resolution
      const folderStmt = db.prepare(`SELECT id, parent, title FROM moz_bookmarks WHERE type = 2`);
      const folderRows = folderStmt.all() as Array<{
        id: number;
        parent: number;
        title: string | null;
      }>;
      const folderMap = new Map<number, { parent: number; title: string }>();
      for (const f of folderRows) {
        folderMap.set(Number(f.id), { parent: Number(f.parent), title: f.title ?? '' });
      }

      const resolveFolderPath = (parentId: number): string => {
        const parts: string[] = [];
        let cur = parentId;
        let guard = 0;
        while (cur > 0 && guard++ < 16) {
          const folder = folderMap.get(cur);
          if (!folder) break;
          if (folder.title && folder.title !== 'root________') {
            parts.unshift(folder.title);
          }
          if (folder.parent === cur) break;
          cur = folder.parent;
        }
        return parts.join('/');
      };

      const bmStmt = db.prepare(`
        SELECT b.title AS bm_title, b.parent AS parent_id, p.url AS url, p.title AS place_title
        FROM moz_bookmarks b
        JOIN moz_places p ON b.fk = p.id
        WHERE b.type = 1
        ORDER BY b.lastModified DESC
      `);
      const rows = bmStmt.all() as Array<{
        bm_title: string | null;
        parent_id: number;
        url: string;
        place_title: string | null;
      }>;

      const redactor = new SecretRedactor(policy);
      const items: BookmarkItem[] = [];
      let filteredByPolicy = 0;

      for (const row of rows) {
        const name = row.bm_title || row.place_title || '';
        const folder = resolveFolderPath(Number(row.parent_id));
        if (
          queryLower &&
          !name.toLowerCase().includes(queryLower) &&
          !row.url.toLowerCase().includes(queryLower) &&
          !folder.toLowerCase().includes(queryLower)
        ) {
          continue;
        }
        const decision = evaluateUrlPolicy(row.url, policy);
        if (!decision.allowed) {
          filteredByPolicy++;
          continue;
        }
        const safeUrl = redactUrl(row.url, config.host_bridge.strip_query_params);
        const safeName = redactor.redactText(name, { placeholderMode: 'simple' }).text;
        items.push({ name: safeName, url: safeUrl, folder });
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
      // ignore
    }
  }
}
