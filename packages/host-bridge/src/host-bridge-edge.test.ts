import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULT_CONFIG, DEFAULT_POLICY } from '@kuroko/core';
import {
  loadNodeSqlite,
  queryHostChromeBookmarks,
  queryHostChromeHistory,
  queryHostFirefoxBookmarks,
  queryHostFirefoxHistory,
} from './index.js';

describe('@kuroko/host-bridge filtering, nesting & error edge cases', () => {
  it('enforces days/limit/query filters and deeply nested bookmark traversal for Chrome', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-hb-chrome-edge-'));
    try {
      const profileDir = path.join(tmp, 'Default');
      fs.mkdirSync(profileDir, { recursive: true });

      const { DatabaseSync } = await loadNodeSqlite();
      const db = new DatabaseSync(path.join(profileDir, 'History'));
      try {
        db.exec(`
          CREATE TABLE urls (
            id INTEGER PRIMARY KEY,
            url LONGVARCHAR,
            title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0,
            last_visit_time INTEGER NOT NULL
          );
        `);
        const toWebkit = (ms: number) => (BigInt(ms) + 11644473600n * 1000n) * 1000n;
        const now = Date.now();
        const ins = db.prepare('INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?)');
        ins.run('https://docs.example.com/a', 'Doc A', 10, toWebkit(now - 1000));
        ins.run('https://docs.example.com/b', 'Doc B', 5, toWebkit(now - 2000));
        ins.run('https://docs.example.com/old', 'Very Old Doc', 2, toWebkit(now - 60 * 86_400_000));

        // days=7 should exclude the 60-day-old item; limit=1 returns only most recent
        const limited = await queryHostChromeHistory(DEFAULT_CONFIG, DEFAULT_POLICY, {
          profileDirOverride: profileDir,
          days: 7,
          limit: 1,
        });
        assert.equal(limited.items.length, 1);
        assert.equal(limited.items[0]?.title, 'Doc A');

        const sevenDays = await queryHostChromeHistory(DEFAULT_CONFIG, DEFAULT_POLICY, {
          profileDirOverride: profileDir,
          days: 7,
        });
        assert.equal(sevenDays.items.length, 2);
      } finally {
        db.close();
      }

      // Deeply nested Chrome bookmark tree + query + limit
      fs.writeFileSync(
        path.join(profileDir, 'Bookmarks'),
        JSON.stringify({
          roots: {
            bookmark_bar: {
              type: 'folder',
              name: 'Bar',
              children: [
                {
                  type: 'folder',
                  name: 'Work',
                  children: [
                    {
                      type: 'folder',
                      name: 'Infra',
                      children: [
                        { type: 'url', name: 'Cloudflare DNS', url: 'https://dash.cloudflare.com/dns?api_key=leak1' },
                        { type: 'url', name: 'Vercel Builds', url: 'https://vercel.com/builds' },
                      ],
                    },
                  ],
                },
              ],
            },
          },
        }),
        'utf8',
      );

      const nested = queryHostChromeBookmarks(DEFAULT_CONFIG, DEFAULT_POLICY, {
        profileDirOverride: profileDir,
        query: 'Cloudflare',
      });
      assert.equal(nested.items.length, 1);
      assert.ok(nested.items[0]!.folder.includes('Infra'));
      assert.ok(!nested.items[0]!.url.includes('leak1'));

      const capped = queryHostChromeBookmarks(DEFAULT_CONFIG, DEFAULT_POLICY, {
        profileDirOverride: profileDir,
        limit: 1,
      });
      assert.equal(capped.items.length, 1);

      // Missing files throw clean errors
      const emptyDir = path.join(tmp, 'EmptyProfile');
      fs.mkdirSync(emptyDir, { recursive: true });
      await assert.rejects(() =>
        queryHostChromeHistory(DEFAULT_CONFIG, DEFAULT_POLICY, { profileDirOverride: emptyDir }),
      );
      assert.throws(() =>
        queryHostChromeBookmarks(DEFAULT_CONFIG, DEFAULT_POLICY, { profileDirOverride: emptyDir }),
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('enforces Firefox days/limit/query filters and handles missing places.sqlite cleanly', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-hb-ff-edge-'));
    try {
      const profileDir = path.join(tmp, 'ff-profile');
      fs.mkdirSync(profileDir, { recursive: true });

      const { DatabaseSync } = await loadNodeSqlite();
      const db = new DatabaseSync(path.join(profileDir, 'places.sqlite'));
      try {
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
        const now = Date.now();
        const insP = db.prepare(
          'INSERT INTO moz_places (id, url, title, visit_count, last_visit_date) VALUES (?, ?, ?, ?, ?)',
        );
        insP.run(1, 'https://linear.app/issues', 'Linear Issues', 4, BigInt(now - 5000) * 1000n);
        insP.run(2, 'https://linear.app/old', 'Linear Old', 1, BigInt(now - 45 * 86_400_000) * 1000n);
        const insB = db.prepare(
          'INSERT INTO moz_bookmarks (id, type, fk, parent, title, lastModified) VALUES (?, ?, ?, ?, ?, ?)',
        );
        insB.run(1, 2, null, 0, 'root________', BigInt(now) * 1000n);
        insB.run(2, 1, 1, 1, 'Linear Tracker', BigInt(now) * 1000n);

        const recent = await queryHostFirefoxHistory(DEFAULT_CONFIG, DEFAULT_POLICY, {
          profileDirOverride: profileDir,
          days: 10,
        });
        assert.equal(recent.items.length, 1);
        assert.equal(recent.items[0]?.title, 'Linear Issues');

        const bm = await queryHostFirefoxBookmarks(DEFAULT_CONFIG, DEFAULT_POLICY, {
          profileDirOverride: profileDir,
          query: 'Linear',
        });
        assert.equal(bm.items.length, 1);
      } finally {
        db.close();
      }

      const emptyDir = path.join(tmp, 'empty-ff');
      fs.mkdirSync(emptyDir, { recursive: true });
      await assert.rejects(() =>
        queryHostFirefoxHistory(DEFAULT_CONFIG, DEFAULT_POLICY, { profileDirOverride: emptyDir }),
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
