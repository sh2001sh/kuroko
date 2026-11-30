import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULT_CONFIG, ensureDefaultPolicy, getKurokoPaths } from '@kuroko/core';
import {
  decodeBase32,
  EnvelopeVault,
  FileMasterKeyStore,
  generateStrongPassword,
  generateTotpCode,
  getPolicyLockStatus,
  initDaemonControlToken,
  normalizeSecretKeyName,
  parseTotpInput,
  verifyControlToken,
} from './index.js';

describe('@kuroko/vault hardening & edge cases', () => {
  it('verifies RFC 6238 SHA1, SHA256, and SHA512 test vectors and rejects invalid TOTP inputs', () => {
    // Official RFC 6238 Appendix B test vectors at T = 59s
    // SHA1 seed:   "12345678901234567890" (20 bytes)
    // SHA256 seed: "12345678901234567890123456789012" (32 bytes)
    // SHA512 seed: "1234567890123456789012345678901234567890123456789012345678901234" (64 bytes)
    const b32Sha1 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    const b32Sha256 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====';
    const b32Sha512 =
      'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=';

    assert.equal(
      generateTotpCode(
        `otpauth://totp/Test:a@b.com?secret=${b32Sha1}&algorithm=SHA1&digits=8&period=30`,
        59_000,
      ).code,
      '94287082',
    );
    assert.equal(
      generateTotpCode(
        `otpauth://totp/Test:a@b.com?secret=${b32Sha256}&algorithm=SHA256&digits=8&period=30`,
        59_000,
      ).code,
      '46119246',
    );
    assert.equal(
      generateTotpCode(
        `otpauth://totp/Test:a@b.com?secret=${b32Sha512}&algorithm=SHA512&digits=8&period=30`,
        59_000,
      ).code,
      '90693936',
    );

    // JSON serialized TotpSpec roundtrip & remainingSeconds rollover
    const spec = parseTotpInput(JSON.stringify({ secret: b32Sha1, digits: 6, period: 30, algorithm: 'SHA1' }));
    const atBoundary = generateTotpCode(spec, 60_000);
    assert.equal(atBoundary.remainingSeconds, 30);
    const nearEnd = generateTotpCode(spec, 89_000);
    assert.equal(nearEnd.remainingSeconds, 1);

    // Rejections
    assert.throws(() => parseTotpInput(''));
    assert.throws(() => parseTotpInput('otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP'));
    assert.throws(() => decodeBase32('INVALID0189!'));
    assert.throws(() => decodeBase32('AA')); // < 4 bytes
  });

  it('rejects invalid vault key names, ciphertext/IV/tag tampering, and validates password generation bounds', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-vault-edge-'));
    try {
      const paths = getKurokoPaths(tmp);
      const vault = new EnvelopeVault(paths, 'file-key');

      // Invalid key names rejected
      assert.throws(() => normalizeSecretKeyName(''));
      assert.throws(() => normalizeSecretKeyName('../escape'));
      assert.throws(() => normalizeSecretKeyName('bad key with spaces'));
      assert.throws(() => normalizeSecretKeyName('key;rm'));
      assert.throws(() => normalizeSecretKeyName('k'.repeat(129)));

      const val = ['test', 'tamper', 'secret', '99887766'].join('_');
      await vault.setSecret('T_KEY', val, { site: 'example.com' });
      assert.equal(await vault.deleteSecret('NON_EXISTENT'), false);

      // Tamper ciphertext byte -> GCM auth MUST fail
      const rawJson = JSON.parse(fs.readFileSync(paths.vaultFile, 'utf8')) as {
        version: 1;
        entries: Record<string, { ciphertext: string; iv: string; tag: string }>;
      };
      const orig = structuredClone(rawJson);

      const flipHexByte = (hex: string) => {
        const buf = Buffer.from(hex, 'hex');
        buf[0] = (buf[0]! ^ 0xff) & 0xff;
        return buf.toString('hex');
      };

      rawJson.entries['T_KEY']!.ciphertext = flipHexByte(orig.entries['T_KEY']!.ciphertext);
      fs.writeFileSync(paths.vaultFile, JSON.stringify(rawJson), 'utf8');
      await assert.rejects(() => vault.getSecretInternal('T_KEY'));

      // Tamper auth tag -> GCM auth MUST fail
      const tagTampered = structuredClone(orig);
      tagTampered.entries['T_KEY']!.tag = flipHexByte(orig.entries['T_KEY']!.tag);
      fs.writeFileSync(paths.vaultFile, JSON.stringify(tagTampered), 'utf8');
      await assert.rejects(() => vault.getSecretInternal('T_KEY'));

      // Tamper IV -> GCM auth MUST fail
      const ivTampered = structuredClone(orig);
      ivTampered.entries['T_KEY']!.iv = flipHexByte(orig.entries['T_KEY']!.iv);
      fs.writeFileSync(paths.vaultFile, JSON.stringify(ivTampered), 'utf8');
      await assert.rejects(() => vault.getSecretInternal('T_KEY'));

      // Restore original -> decrypts cleanly
      fs.writeFileSync(paths.vaultFile, JSON.stringify(orig), 'utf8');
      assert.equal(await vault.getSecretInternal('T_KEY'), val);

      // Password generator bounds & symbol toggle
      const noSym = generateStrongPassword({ length: 16, symbols: false });
      assert.equal(noSym.length, 16);
      assert.ok(/^[A-Za-z0-9]+$/.test(noSym));
      assert.equal(generateStrongPassword({ length: 4 }).length, 12); // clamped min 12
      assert.equal(generateStrongPassword({ length: 500 }).length, 128); // clamped max 128
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('validates FileMasterKeyStore corruption detection, ControlToken env override, and corrupted PolicyLock file', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-mk-ctrl-'));
    const prevAdmin = process.env.KUROKO_ADMIN_TOKEN;
    const prevProv = process.env.KUROKO_VAULT_PROVIDER;
    try {
      const paths = getKurokoPaths(tmp);
      const mk = new FileMasterKeyStore(paths);
      const k1 = await mk.getOrCreateMasterKey();
      assert.equal(k1.length, 32);
      const k2 = await mk.getOrCreateMasterKey();
      assert.deepEqual(k1, k2);

      // Corrupted master key file must fail cleanly instead of silently returning weak key
      fs.writeFileSync(paths.vaultKeyFile, 'too-short', 'utf8');
      await assert.rejects(() => mk.getOrCreateMasterKey());

      // ControlToken env override vs short env rejection
      const cfg = structuredClone(DEFAULT_CONFIG);
      cfg.vault.provider = 'file-key';
      process.env.KUROKO_VAULT_PROVIDER = 'file-key';

      process.env.KUROKO_ADMIN_TOKEN = 'short';
      const fallbackCtrl = await initDaemonControlToken(paths, cfg);
      assert.equal(fallbackCtrl.source, 'ephemeral-memory');
      assert.equal(fallbackCtrl.token.length, 64);

      const customToken = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6';
      process.env.KUROKO_ADMIN_TOKEN = customToken;
      const envCtrl = await initDaemonControlToken(paths, cfg);
      assert.equal(envCtrl.source, 'env');
      assert.equal(envCtrl.token, customToken);
      assert.equal(verifyControlToken(customToken, customToken), true);
      assert.equal(verifyControlToken(customToken, ''), false);
      assert.equal(verifyControlToken(customToken, 'different-length'), false);

      // Corrupted policy lock file must fail-closed (locked=true, valid=false)
      ensureDefaultPolicy(paths);
      fs.writeFileSync(paths.policyLockFile, '{broken-lock-json', 'utf8');
      const status = await getPolicyLockStatus(paths, cfg);
      assert.equal(status.locked, true);
      assert.equal(status.valid, false);
    } finally {
      if (prevAdmin === undefined) delete process.env.KUROKO_ADMIN_TOKEN;
      else process.env.KUROKO_ADMIN_TOKEN = prevAdmin;
      if (prevProv === undefined) delete process.env.KUROKO_VAULT_PROVIDER;
      else process.env.KUROKO_VAULT_PROVIDER = prevProv;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
