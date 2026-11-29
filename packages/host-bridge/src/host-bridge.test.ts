import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULT_CONFIG, DEFAULT_POLICY } from '@kuroko/core';
import {
  listHostBrowserProfiles,
  loadNodeSqlite,
  queryHostChromeBookmarks,
  queryHostChromeHistory,
  queryHostFirefoxBookmarks,
  queryHostFirefoxHistory,
  resolveHostFirefoxProfile,
} from './index.js';

describe('@kuroko/host-bridge Chrome read-only bridge', () => {
  it('reads WAL-mode History copy and Bookmarks while filtering blocked domains and scrubbing tokens', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-bridge-test-'));
    try {
      const profileDir = path.join(tmp, 'Default');
      fs.mkdirSync(profileDir, { recursive: true });

      // Create Local State
      fs.writeFileSync(
        path.join(tmp, 'Local State'),
        JSON.stringify({ profile: { info_cache: { Default: { name: 'Dev Main' } } } }),
        'utf8',
      );
      const profiles = listHostBrowserProfiles(tmp, 'Chrome');
      assert.equal(profiles.length, 1);
      assert.equal(profiles[0]?.displayName, 'Dev Main');

      // Create WAL-mode History SQLite db
      const { DatabaseSync } = await loadNodeSqlite();
      const historyDbPath = path.join(profileDir, 'History');
      const db = new DatabaseSync(historyDbPath);
      try {
        db.exec('PRAGMA journal_mode = WAL;');
        db.exec(`
          CREATE TABLE urls (
            id INTEGER PRIMARY KEY,
            url LONGVARCHAR,
            title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0,
            last_visit_time INTEGER NOT NULL
          );
        `);
        const nowWebkit = (BigInt(Date.now()) + 11644473600n * 1000n) * 1000n;
        const insert = db.prepare(
          'INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?)',
        );
        insert.run('https://resend.com/api-keys?token=secret_abc&tab=keys', 'Resend — Email API Keys', 5, nowWebkit);
        insert.run('https://github.com/settings/tokens', 'GitHub Personal Access Tokens', 3, nowWebkit);
        insert.run('https://secure.chase.com/dashboard', 'Chase Bank', 2, nowWebkit);

        // Keep db OPEN while querying to simulate live running Chrome holding WAL files!
        const res = await queryHostChromeHistory(DEFAULT_CONFIG, DEFAULT_POLICY, {
          profileDirOverride: profileDir,
          query: 'Resend',
        });
        assert.equal(res.items.length, 1);
        assert.ok(res.items[0]!.url.includes('resend.com/api-keys'));
        assert.ok(!res.items[0]!.url.includes('secret_abc'));

        const allRes = await queryHostChromeHistory(DEFAULT_CONFIG, DEFAULT_POLICY, {
          profileDirOverride: profileDir,
        });
        assert.equal(allRes.items.length, 1);
        assert.equal(allRes.filteredByPolicy, 2); // GitHub tokens + Chase blocked!
      } finally {
        db.close();
      }

      // Bookmarks JSON
      fs.writeFileSync(
        path.join(profileDir, 'Bookmarks'),
        JSON.stringify({
          roots: {
            bookmark_bar: {
              type: 'folder',
              name: 'Bookmarks Bar',
              children: [
                {
                  type: 'url',
                  name: 'Resend Dashboard',
                  url: 'https://resend.com/overview?code=oauth_code_999',
                },
                {
                  type: 'url',
                  name: 'Chase Banking',
                  url: 'https://www.chase.com/personal',
                },
              ],
            },
          },
        }),
        'utf8',
      );

      const bm = queryHostChromeBookmarks(DEFAULT_CONFIG, DEFAULT_POLICY, {
        profileDirOverride: profileDir,
      });
      assert.equal(bm.items.length, 1);
      assert.equal(bm.filteredByPolicy, 1);
      assert.ok(!bm.items[0]!.url.includes('oauth_code_999'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('discovers Firefox profiles.ini and reads WAL-mode places.sqlite history & bookmarks with policy filtering', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-ff-bridge-test-'));
    try {
      const ffRoot = path.join(tmp, 'Firefox');
      const profileDir = path.join(ffRoot, 'Profiles', 'abc123.default-release');
      fs.mkdirSync(profileDir, { recursive: true });

      fs.writeFileSync(
        path.join(ffRoot, 'profiles.ini'),
        `[Install308046B0AF4A39CB]
Default=Profiles/abc123.default-release
Locked=1

[Profile0]
Name=default-release
IsRelative=1
Path=Profiles/abc123.default-release
Default=1
`,
        'utf8',
      );

      const { DatabaseSync } = await loadNodeSqlite();
      const placesPath = path.join(profileDir, 'places.sqlite');
      const db = new DatabaseSync(placesPath);
      try {
        db.exec('PRAGMA journal_mode = WAL;');
        db.exec(`
          CREATE TABLE moz_places (
            id INTEGER PRIMARY KEY,
            url LONGVARCHAR,
            title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0,
            last_visit_date INTEGER
          );
          CREATE TABLE moz_bookmarks (
            id INTEGER PRIMARY KEY,
            type INTEGER,
            fk INTEGER,
            parent INTEGER,
            title LONGVARCHAR,
            lastModified INTEGER
          );
        `);
        const nowPrMicros = BigInt(Date.now()) * 1000n;
        const insPlace = db.prepare(
          'INSERT INTO moz_places (id, url, title, visit_count, last_visit_date) VALUES (?, ?, ?, ?, ?)',
        );
        insPlace.run(1, 'https://developers.cloudflare.com/workers?token=ff_secret_123&tab=api', 'Cloudflare Workers Docs', 8, nowPrMicros);
        insPlace.run(2, 'https://github.com/settings/tokens', 'GitHub Tokens', 2, nowPrMicros);
        insPlace.run(3, 'https://www.chase.com/account', 'Chase Bank', 1, nowPrMicros);

        const insBm = db.prepare(
          'INSERT INTO moz_bookmarks (id, type, fk, parent, title, lastModified) VALUES (?, ?, ?, ?, ?, ?)',
        );
        insBm.run(1, 2, null, 0, 'root________', nowPrMicros);
        insBm.run(2, 2, null, 1, 'Dev Docs', nowPrMicros);
        insBm.run(3, 1, 1, 2, 'Workers Guide', nowPrMicros);
        insBm.run(4, 1, 3, 2, 'Chase Banking', nowPrMicros);

        const cfg = structuredClone(DEFAULT_CONFIG);
        cfg.host_bridge.firefox_profile_path = ffRoot;
        const resolved = resolveHostFirefoxProfile(cfg);
        assert.ok(resolved);
        assert.equal(resolved.displayName, 'default-release');

        // Keep db OPEN to prove WAL-safe temp copy works under live Firefox lock
        const hist = await queryHostFirefoxHistory(cfg, DEFAULT_POLICY, { query: 'Cloudflare' });
        assert.equal(hist.items.length, 1);
        assert.ok(hist.items[0]!.url.includes('developers.cloudflare.com/workers'));
        assert.ok(!hist.items[0]!.url.includes('ff_secret_123'));

        const histAll = await queryHostFirefoxHistory(cfg, DEFAULT_POLICY);
        assert.equal(histAll.items.length, 1);
        assert.equal(histAll.filteredByPolicy, 2);

        const bm = await queryHostFirefoxBookmarks(cfg, DEFAULT_POLICY);
        assert.equal(bm.items.length, 1);
        assert.equal(bm.filteredByPolicy, 1);
        assert.equal(bm.items[0]!.folder, 'Dev Docs');
        assert.equal(bm.items[0]!.name, 'Workers Guide');
        assert.ok(!bm.items[0]!.url.includes('ff_secret_123'));
      } finally {
        db.close();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
