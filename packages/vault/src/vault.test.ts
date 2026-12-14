import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULT_CONFIG, ensureDefaultPolicy, getKurokoPaths } from '@kuroko/core';
import {
  BitwardenCliVault,
  createVaultProvider,
  EnvelopeVault,
  generateStrongPassword,
  generateTotpCode,
  getPolicyLockStatus,
  initDaemonControlToken,
  lockPolicy,
  OnePasswordCliVault,
  OsKeychainMasterKeyStore,
  parseTotpInput,
  siteCredentialKey,
  unlockPolicy,
  verifyControlToken,
} from './index.js';

describe('@kuroko/vault envelope encryption', () => {
  it('encrypts/decrypts with AES-256-GCM, hides plaintext from metadata, and rejects tampering', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-vault-test-'));
    try {
      const paths = getKurokoPaths(tmp);
      const vault = new EnvelopeVault(paths, 'file-key');

      const secretValue = ['re', 'SuperSecretKey', '1234567890abcdef'].join('_');
      const meta = await vault.setSecret('RESEND_API_KEY', secretValue, {
        site: 'resend.com',
        field: 'api_key',
      });
      assert.equal(meta.key, 'RESEND_API_KEY');
      assert.ok(!meta.mask.includes('SuperSecret'));
      assert.equal(meta.length, secretValue.length);

      // Raw vault file on disk must NOT contain plaintext secret
      const rawDisk = fs.readFileSync(paths.vaultFile, 'utf8');
      assert.ok(!rawDisk.includes(secretValue));

      const listed = await vault.listMeta();
      assert.equal(listed.length, 1);
      assert.equal(listed[0]?.key, 'RESEND_API_KEY');

      const retrieved = await vault.getSecretInternal('RESEND_API_KEY');
      assert.equal(retrieved, secretValue);

      // Strong password generator
      const genMeta = await vault.generateAndStoreSecret(siteCredentialKey('https://app.example.com/login', 'password'), {
        site: 'example.com',
        field: 'password',
      });
      const genSecret = await vault.getSecretInternal(genMeta.key);
      assert.ok(genSecret && genSecret.length === 24);
      assert.ok(/[A-Z]/.test(genSecret));
      assert.ok(/[a-z]/.test(genSecret));
      assert.ok(/[0-9]/.test(genSecret));

      // Verify AAD tamper detection: swap entry under a different key name
      const parsed = JSON.parse(fs.readFileSync(paths.vaultFile, 'utf8')) as {
        version: 1;
        entries: Record<string, unknown>;
      };
      parsed.entries['SWAPPED_KEY'] = parsed.entries['RESEND_API_KEY'];
      fs.writeFileSync(paths.vaultFile, JSON.stringify(parsed, null, 2), 'utf8');
      await assert.rejects(() => vault.getSecretInternal('SWAPPED_KEY'));

      assert.equal(await vault.deleteSecret('RESEND_API_KEY'), true);
      assert.equal(await vault.hasSecret('RESEND_API_KEY'), false);

      // Standalone generator sanity
      const p1 = generateStrongPassword({ length: 32 });
      const p2 = generateStrongPassword({ length: 32 });
      assert.notEqual(p1, p2);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('probes OS keychain health cleanly via @napi-rs/keyring', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-keychain-probe-'));
    try {
      const paths = getKurokoPaths(tmp);
      const store = new OsKeychainMasterKeyStore(paths);
      const health = await store.healthCheck();
      assert.equal(health.backend, 'os-keychain');
      // On desktop OS (Windows/macOS), health.ok should be true
      if (process.platform === 'win32' || process.platform === 'darwin') {
        assert.equal(health.ok, true, health.detail);
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('supports 1Password CLI adapter via stdin JSON templates with zero secret argv leakage', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-op-test-'));
    const stateFile = path.join(tmp, 'op-db.json');
    const argvLogFile = path.join(tmp, 'op-argv.log');
    const mockOpBin = path.join(tmp, 'mock-op.mjs');

    fs.writeFileSync(stateFile, JSON.stringify([]), 'utf8');
    fs.writeFileSync(
      mockOpBin,
      `
import fs from 'node:fs';
const stateFile = ${JSON.stringify(stateFile)};
const argvLogFile = ${JSON.stringify(argvLogFile)};
const args = process.argv.slice(2);
fs.appendFileSync(argvLogFile, JSON.stringify(args) + '\\n', 'utf8');

const readStdin = async () => {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
};

const loadDb = () => JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const saveDb = (items) => fs.writeFileSync(stateFile, JSON.stringify(items), 'utf8');

if (args[0] === 'whoami') {
  process.stdout.write(JSON.stringify({ email: 'dev@1p.test', url: 'https://my.1password.com' }));
  process.exit(0);
}

if (args[0] === 'item' && args[1] === 'list') {
  const db = loadDb().map(({ fields, ...summary }) => summary);
  process.stdout.write(JSON.stringify(db));
  process.exit(0);
}

if (args[0] === 'item' && args[1] === 'create') {
  const tpl = JSON.parse(await readStdin());
  const db = loadDb();
  const item = { ...tpl, id: 'op_' + (db.length + 1), created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' };
  db.push(item);
  saveDb(db);
  const { fields, ...summary } = item;
  process.stdout.write(JSON.stringify(summary));
  process.exit(0);
}

if (args[0] === 'item' && args[1] === 'edit') {
  const id = args[2];
  const tpl = JSON.parse(await readStdin());
  const db = loadDb();
  const idx = db.findIndex((i) => i.id === id);
  if (idx === -1) process.exit(1);
  db[idx] = { ...db[idx], ...tpl, id, updated_at: '2026-01-02T00:00:00Z' };
  saveDb(db);
  const { fields, ...summary } = db[idx];
  process.stdout.write(JSON.stringify(summary));
  process.exit(0);
}

if (args[0] === 'item' && args[1] === 'get') {
  const id = args[2];
  const item = loadDb().find((i) => i.id === id);
  if (!item) process.exit(1);
  process.stdout.write(JSON.stringify(item));
  process.exit(0);
}

if (args[0] === 'item' && args[1] === 'delete') {
  const id = args[2];
  saveDb(loadDb().filter((i) => i.id !== id));
  process.exit(0);
}

process.exit(1);
`,
      'utf8',
    );

    try {
      const cfg = structuredClone(DEFAULT_CONFIG);
      cfg.vault.provider = '1password-cli';
      cfg.vault.onepassword = { bin: mockOpBin, vault: 'kuroko', tag: 'kuroko' };

      const prevEnv = process.env.KUROKO_VAULT_PROVIDER;
      delete process.env.KUROKO_VAULT_PROVIDER;
      const vault = createVaultProvider(getKurokoPaths(tmp), cfg);
      if (prevEnv !== undefined) process.env.KUROKO_VAULT_PROVIDER = prevEnv;
      assert.ok(vault instanceof OnePasswordCliVault);

      const health = await vault.healthCheck();
      assert.equal(health.ok, true);
      assert.equal(health.backend, '1password-cli');

      const secret1 = ['re', '1password', 'secret', 'first', '12345678'].join('_');
      const secret2 = ['re', '1password', 'secret', 'updated', '87654321'].join('_');

      const m1 = await vault.setSecret('RESEND_API_KEY', secret1, { site: 'resend.com', field: 'api_key' });
      assert.equal(m1.key, 'RESEND_API_KEY');
      assert.equal(await vault.getSecretInternal('RESEND_API_KEY'), secret1);

      // Update existing key via stdin edit
      await vault.setSecret('RESEND_API_KEY', secret2, { site: 'resend.com', field: 'api_key' });
      assert.equal(await vault.getSecretInternal('RESEND_API_KEY'), secret2);

      // Verify neither secret ever appeared in CLI argv!
      const loggedArgvs = fs.readFileSync(argvLogFile, 'utf8');
      assert.ok(!loggedArgvs.includes(secret1), 'Secret leaked into op CLI argv!');
      assert.ok(!loggedArgvs.includes(secret2), 'Updated secret leaked into op CLI argv!');

      const listed = await vault.listMeta();
      assert.equal(listed.length, 1);
      assert.equal(listed[0]?.site, 'resend.com');

      assert.equal(await vault.deleteSecret('RESEND_API_KEY'), true);
      assert.equal(await vault.hasSecret('RESEND_API_KEY'), false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('supports Bitwarden CLI adapter via base64 stdin with BW_SESSION env and zero argv leakage', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-bw-test-'));
    const stateFile = path.join(tmp, 'bw-db.json');
    const argvLogFile = path.join(tmp, 'bw-argv.log');
    const mockBwBin = path.join(tmp, 'mock-bw.mjs');

    fs.writeFileSync(stateFile, JSON.stringify([]), 'utf8');
    fs.writeFileSync(
      mockBwBin,
      `
import fs from 'node:fs';
const stateFile = ${JSON.stringify(stateFile)};
const argvLogFile = ${JSON.stringify(argvLogFile)};
const args = process.argv.slice(2).filter((a) => a !== '--nointeraction');
fs.appendFileSync(argvLogFile, JSON.stringify(args) + '\\n', 'utf8');

const readStdin = async () => {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8').trim();
};

const loadDb = () => JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const saveDb = (items) => fs.writeFileSync(stateFile, JSON.stringify(items), 'utf8');

if (args[0] === 'status') {
  const unlocked = Boolean(process.env.BW_SESSION);
  process.stdout.write(JSON.stringify({ status: unlocked ? 'unlocked' : 'locked', userEmail: 'dev@bw.test' }));
  process.exit(0);
}

if (!process.env.BW_SESSION) {
  process.stderr.write('Vault is locked.');
  process.exit(1);
}

if (args[0] === 'list' && args[1] === 'items') {
  const sIdx = args.indexOf('--search');
  const q = sIdx !== -1 ? args[sIdx + 1] : '';
  const hits = loadDb().filter((i) => !q || i.name.includes(q));
  process.stdout.write(JSON.stringify(hits));
  process.exit(0);
}

if (args[0] === 'create' && args[1] === 'item') {
  const b64 = await readStdin();
  const payload = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
  const db = loadDb();
  const item = { ...payload, id: 'bw_' + (db.length + 1), creationDate: '2026-01-01T00:00:00Z', revisionDate: '2026-01-01T00:00:00Z' };
  db.push(item);
  saveDb(db);
  process.stdout.write(JSON.stringify(item));
  process.exit(0);
}

if (args[0] === 'edit' && args[1] === 'item') {
  const id = args[2];
  const b64 = await readStdin();
  const payload = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
  const db = loadDb();
  const idx = db.findIndex((i) => i.id === id);
  if (idx === -1) process.exit(1);
  db[idx] = { ...db[idx], ...payload, id, revisionDate: '2026-01-02T00:00:00Z' };
  saveDb(db);
  process.stdout.write(JSON.stringify(db[idx]));
  process.exit(0);
}

if (args[0] === 'delete' && args[1] === 'item') {
  const id = args[2];
  saveDb(loadDb().filter((i) => i.id !== id));
  process.exit(0);
}

process.exit(1);
`,
      'utf8',
    );

    const prevSession = process.env.BW_SESSION;
    const prevEnv = process.env.KUROKO_VAULT_PROVIDER;
    try {
      delete process.env.KUROKO_VAULT_PROVIDER;
      process.env.BW_SESSION = 'mock_bw_session_key_xyz';

      const cfg = structuredClone(DEFAULT_CONFIG);
      cfg.vault.provider = 'bitwarden-cli';
      cfg.vault.bitwarden = { bin: mockBwBin, item_prefix: 'kuroko::', session_env: 'BW_SESSION' };

      const vault = createVaultProvider(getKurokoPaths(tmp), cfg);
      assert.ok(vault instanceof BitwardenCliVault);

      const health = await vault.healthCheck();
      assert.equal(health.ok, true);
      assert.equal(health.backend, 'bitwarden-cli');

      const bwSecret = ['sk', 'live', 'bitwarden', 'secret', '9876543210'].join('_');
      const meta = await vault.setSecret('STRIPE_KEY', bwSecret, { site: 'stripe.com', field: 'api_key' });
      assert.equal(meta.key, 'STRIPE_KEY');
      assert.equal(await vault.getSecretInternal('STRIPE_KEY'), bwSecret);

      const genMeta = await vault.generateAndStoreSecret('site:example.com:password', {
        site: 'example.com',
      });
      const genPw = await vault.getSecretInternal(genMeta.key);
      assert.ok(genPw && genPw.length === 24);

      const listed = await vault.listMeta();
      assert.equal(listed.length, 2);
      assert.ok(!JSON.stringify(listed).includes(bwSecret));

      // Verify neither secret nor session token appeared in CLI argv!
      const loggedArgvs = fs.readFileSync(argvLogFile, 'utf8');
      assert.ok(!loggedArgvs.includes(bwSecret), 'Secret leaked into bw CLI argv!');
      assert.ok(!loggedArgvs.includes('mock_bw_session_key_xyz'), 'BW_SESSION leaked into bw CLI argv!');

      assert.equal(await vault.deleteSecret('STRIPE_KEY'), true);
      assert.equal(await vault.hasSecret('STRIPE_KEY'), false);
    } finally {
      if (prevSession === undefined) delete process.env.BW_SESSION;
      else process.env.BW_SESSION = prevSession;
      if (prevEnv === undefined) delete process.env.KUROKO_VAULT_PROVIDER;
      else process.env.KUROKO_VAULT_PROVIDER = prevEnv;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('generates RFC 6238 TOTP codes from Base32 and otpauth:// URIs and enforces Policy Lock tamper guard', async () => {
    // Official RFC 6238 SHA1 test vector: ASCII "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    const rfcUri =
      'otpauth://totp/Example:dev@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&digits=8&period=30';
    const parsed = parseTotpInput(rfcUri);
    assert.equal(parsed.digits, 8);
    assert.equal(parsed.period, 30);
    assert.equal(parsed.issuer, 'Example');
    const vec = generateTotpCode(parsed, 59 * 1000);
    assert.equal(vec.code, '94287082');

    const raw6 = generateTotpCode('JBSWY3DPEHPK3PXP', 1_700_000_000_000);
    assert.equal(raw6.code.length, 6);
    assert.ok(/^\d{6}$/.test(raw6.code));

    // Policy lock & tamper detection (master-key-hmac backend under file-key)
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-pol-lock-test-'));
    const prevEnv = process.env.KUROKO_VAULT_PROVIDER;
    try {
      process.env.KUROKO_VAULT_PROVIDER = 'file-key';
      const paths = getKurokoPaths(tmp);
      ensureDefaultPolicy(paths);
      const cfg = structuredClone(DEFAULT_CONFIG);
      cfg.vault.provider = 'file-key';

      const before = await getPolicyLockStatus(paths, cfg);
      assert.equal(before.locked, false);

      const locked = await lockPolicy(paths, cfg);
      assert.equal(locked.locked, true);
      assert.equal(locked.valid, true);

      // Tamper policy.yaml
      fs.appendFileSync(paths.policyFile, '\n# tampered by rogue agent\n', 'utf8');
      const tampered = await getPolicyLockStatus(paths, cfg);
      assert.equal(tampered.locked, true);
      assert.equal(tampered.valid, false);
      assert.ok(tampered.reason?.includes('policy.yaml'));

      // Unlock cleans lock state
      const unlocked = await unlockPolicy(paths, cfg);
      assert.equal(unlocked.unlocked, true);
      const after = await getPolicyLockStatus(paths, cfg);
      assert.equal(after.locked, false);

      // Control-plane token generation & constant-time verification (never written to disk!)
      const ctrl = await initDaemonControlToken(paths, cfg);
      assert.equal(ctrl.token.length, 64);
      assert.equal(ctrl.source, 'ephemeral-memory');
      assert.equal(verifyControlToken(ctrl.token, ctrl.token), true);
      const flippedLast = ctrl.token.endsWith('0') ? '1' : '0';
      assert.equal(verifyControlToken(ctrl.token, `${ctrl.token.slice(0, -1)}${flippedLast}`), false);
      assert.equal(verifyControlToken(ctrl.token, undefined), false);
      assert.equal(verifyControlToken(ctrl.token, 'short'), false);
      // Verify no file inside tmp contains the plaintext control token
      const files = fs.readdirSync(tmp);
      for (const f of files) {
        const full = path.join(tmp, f);
        if (fs.statSync(full).isFile()) {
          assert.ok(!fs.readFileSync(full, 'utf8').includes(ctrl.token), `Control token leaked to ${f}!`);
        }
      }
    } finally {
      if (prevEnv === undefined) delete process.env.KUROKO_VAULT_PROVIDER;
      else process.env.KUROKO_VAULT_PROVIDER = prevEnv;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
