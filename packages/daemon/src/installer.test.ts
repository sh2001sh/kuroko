import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULT_CONFIG, getKurokoPaths } from '@kuroko/core';
import {
  detectBrowserExecutable,
  installChromeForTesting,
  resolveCurrentCftPlatform,
} from './index.js';

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (const byte of buf) {
    c ^= byte;
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

/** Builds a valid uncompressed (STORE) ZIP buffer containing a single file — zero external deps */
function createSingleFileZip(entryName: string, content: Buffer): Buffer {
  const nameBuf = Buffer.from(entryName, 'utf8');
  const crc = crc32(content);

  const localHeader = Buffer.alloc(30 + nameBuf.length);
  localHeader.writeUInt32LE(0x04034b50, 0); // local file header signature
  localHeader.writeUInt16LE(20, 4); // version needed
  localHeader.writeUInt16LE(0, 6); // flags
  localHeader.writeUInt16LE(0, 8); // compression method: STORE
  localHeader.writeUInt16LE(0, 10); // mod time
  localHeader.writeUInt16LE(0, 12); // mod date
  localHeader.writeUInt32LE(crc, 14);
  localHeader.writeUInt32LE(content.length, 18);
  localHeader.writeUInt32LE(content.length, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  localHeader.writeUInt16LE(0, 28);
  nameBuf.copy(localHeader, 30);

  const centralHeader = Buffer.alloc(46 + nameBuf.length);
  centralHeader.writeUInt32LE(0x02014b50, 0); // central dir signature
  centralHeader.writeUInt16LE(20, 4); // version made by
  centralHeader.writeUInt16LE(20, 6); // version needed
  centralHeader.writeUInt16LE(0, 8); // flags
  centralHeader.writeUInt16LE(0, 10); // STORE
  centralHeader.writeUInt16LE(0, 12);
  centralHeader.writeUInt16LE(0, 14);
  centralHeader.writeUInt32LE(crc, 16);
  centralHeader.writeUInt32LE(content.length, 20);
  centralHeader.writeUInt32LE(content.length, 24);
  centralHeader.writeUInt16LE(nameBuf.length, 28);
  centralHeader.writeUInt16LE(0, 30);
  centralHeader.writeUInt16LE(0, 32);
  centralHeader.writeUInt16LE(0, 34);
  centralHeader.writeUInt16LE(0, 36);
  centralHeader.writeUInt32LE(0, 38);
  centralHeader.writeUInt32LE(0, 42); // offset of local header
  nameBuf.copy(centralHeader, 46);

  const centralOffset = localHeader.length + content.length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // EOCD signature
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(1, 8); // total entries on disk
  eocd.writeUInt16LE(1, 10); // total entries
  eocd.writeUInt32LE(centralHeader.length, 12);
  eocd.writeUInt32LE(centralOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([localHeader, content, centralHeader, eocd]);
}

describe('@kuroko/daemon Chrome for Testing installer', () => {
  it('resolves metadata, supports dry-run, downloads & extracts zip archive, and registers managed binary', async () => {
    const cftPlatform = resolveCurrentCftPlatform();
    const expectedEntry =
      process.platform === 'win32'
        ? 'chrome-win64/chrome.exe'
        : process.platform === 'darwin'
          ? 'chrome-mac/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing'
          : 'chrome-linux64/chrome';

    const fakeZip = createSingleFileZip(expectedEntry, Buffer.from('#!/bin/sh\necho mock-chrome\n'));

    const server = http.createServer((req, res) => {
      if (req.url === '/metadata.json') {
        const addr = server.address() as { port: number };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            channels: {
              Stable: {
                version: '136.0.7103.92',
                downloads: {
                  chrome: [
                    {
                      platform: cftPlatform,
                      url: `http://127.0.0.1:${addr.port}/chrome.zip`,
                    },
                  ],
                },
              },
            },
          }),
        );
        return;
      }

      if (req.url === '/chrome.zip') {
        res.writeHead(200, { 'Content-Type': 'application/zip' });
        res.end(fakeZip);
        return;
      }

      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const port = (server.address() as { port: number }).port;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-cft-test-'));

    try {
      const paths = getKurokoPaths(tmp);
      const metadataUrl = `http://127.0.0.1:${port}/metadata.json`;

      // Dry-run resolves version without writing files
      const dry = await installChromeForTesting({ paths, metadataUrl, dryRun: true });
      assert.equal(dry.dryRun, true);
      assert.equal(dry.version, '136.0.7103.92');
      assert.equal(fs.existsSync(dry.installDir), false);

      // Full install downloads, extracts, cleans up zip, and finds executable
      const installed = await installChromeForTesting({ paths, metadataUrl });
      assert.equal(installed.dryRun, false);
      assert.ok(installed.executablePath && fs.existsSync(installed.executablePath));
      assert.equal(fs.existsSync(path.join(installed.installDir, 'chrome.zip')), false);

      // detectBrowserExecutable with executable: 'managed' finds the newly installed binary
      const cfg = structuredClone(DEFAULT_CONFIG);
      cfg.browser.executable = 'managed';
      const detected = detectBrowserExecutable(paths, cfg);
      assert.ok(detected);
      assert.equal(detected.source, 'managed');
      assert.equal(detected.executablePath, installed.executablePath);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
