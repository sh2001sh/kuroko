import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  ACCOUNT_PRESETS,
  AccountManager,
  AuditLogger,
  checkEnvWritePolicy,
  DEFAULT_CONFIG,
  DEFAULT_POLICY,
  ensureDefaultConfig,
  ensureDefaultPolicy,
  ensureKurokoDirs,
  EphemeralAllowStore,
  evaluateSecretDomainBinding,
  evaluateUrlPolicy,
  findAccountPreset,
  getKurokoPaths,
  getProfileDir,
  loadConfig,
  loadPolicy,
  normalizeAccountId,
  parseDurationMs,
  saveConfig,
  savePolicy,
  SecretRedactor,
  summarizeSecretMask,
} from './index.js';

describe('@kuroko/core security & state comprehensive tests', () => {
  it('blocks IPv4 private, CGNAT, IPv6 private/link-local, and WHATWG IPv4-mapped IPv6 SSRF bypasses', () => {
    const blockedUrls = [
      'http://127.0.0.1/admin',
      'http://localhost/admin',
      'http://api.localhost/admin',
      'http://0.0.0.0/admin',
      'http://10.0.0.1/internal',
      'http://100.64.0.1/tailscale',
      'http://100.127.255.254/cgnat',
      'http://172.16.0.1/private',
      'http://172.31.255.254/private',
      'http://192.168.1.1/router',
      'http://169.254.169.254/latest/meta-data',
      'http://[::1]/admin',
      'http://[::]/admin',
      'http://[::ffff:127.0.0.1]/admin',
      'http://[::ffff:169.254.169.254]/latest/meta-data',
      'http://[::ffff:10.0.0.1]/internal',
      'http://[::ffff:192.168.1.1]/router',
      'http://[::ffff:100.64.0.1]/cgnat',
      'http://[fe80::1]/link-local',
      'http://[febf::1]/link-local-high',
      'http://[fc00::1]/ula',
      'http://[fd12:3456:789a::1]/ula',
      'data:text/html,<script>alert(1)</script>',
      'blob:https://example.com/123',
      'ftp://files.example.com/a',
    ];

    for (const u of blockedUrls) {
      const res = evaluateUrlPolicy(u, DEFAULT_POLICY);
      assert.equal(res.allowed, false, `Expected SSRF/scheme URL to be blocked: ${u}`);
    }

    // Public IPs and domains outside RFC1918/CGNAT remain allowed
    assert.equal(evaluateUrlPolicy('https://172.32.0.1/public', DEFAULT_POLICY).allowed, true);
    assert.equal(evaluateUrlPolicy('https://100.63.255.254/public', DEFAULT_POLICY).allowed, true);
    assert.equal(evaluateUrlPolicy('https://100.128.0.1/public', DEFAULT_POLICY).allowed, true);
    assert.equal(evaluateUrlPolicy('https://[::ffff:8.8.8.8]/dns', DEFAULT_POLICY).allowed, true);
    assert.equal(evaluateUrlPolicy('https://api.github.com/user', DEFAULT_POLICY).allowed, true);
  });

  it('handles domain-binding edge cases (trailing dots, case sensitivity, IPv6, localhost, schemes)', () => {
    assert.equal(evaluateSecretDomainBinding('https://GITHUB.COM./login', 'github.com').allowed, true);
    assert.equal(evaluateSecretDomainBinding('https://sub.github.com/login', 'GITHUB.COM.').allowed, true);
    assert.equal(evaluateSecretDomainBinding('https://localhost/login', 'localhost').allowed, true);
    assert.equal(evaluateSecretDomainBinding('https://localhost.evil.com/login', 'localhost').allowed, false);
    assert.equal(evaluateSecretDomainBinding('https://127.0.0.1/login', '127.0.0.1').allowed, true);
    assert.equal(evaluateSecretDomainBinding('https://127.0.0.2/login', '127.0.0.1').allowed, false);
    assert.equal(evaluateSecretDomainBinding('javascript:alert(1)', 'github.com').allowed, false);
    assert.equal(evaluateSecretDomainBinding('not-a-valid-url', 'github.com').allowed, false);
    assert.equal(
      evaluateSecretDomainBinding('http://127.0.0.1:4321/login', '127.0.0.1:4321', {
        allowHttpHosts: ['127.0.0.1:4321'],
      }).allowed,
      true,
    );
  });

  it('parses duration strings accurately and manages EphemeralAllowStore lifecycle', () => {
    assert.equal(parseDurationMs('30s'), 30_000);
    assert.equal(parseDurationMs('15m'), 15 * 60_000);
    assert.equal(parseDurationMs('2h'), 2 * 3_600_000);
    assert.equal(parseDurationMs('1d'), 86_400_000);
    assert.equal(parseDurationMs('0s'), 0);
    assert.throws(() => parseDurationMs('invalid'));
    assert.throws(() => parseDurationMs('-5m'));

    const store = new EphemeralAllowStore();
    const added = store.allow('HTTPS://Dev.Local:3000/', 60_000);
    assert.equal(added.pattern, 'dev.local:3000');
    assert.equal(store.getActivePatterns().includes('dev.local:3000'), true);
    assert.equal(store.list().length, 1);
    assert.equal(store.remove('dev.local:3000'), true);
    assert.equal(store.remove('dev.local:3000'), false);
    assert.equal(store.list().length, 0);
    assert.throws(() => store.allow('   ', 60_000));
  });

  it('manages AccountManager presets, CRUD, lookup, validation, and corrupted file recovery', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-acct-test-'));
    try {
      const paths = getKurokoPaths(tmp);
      const mgr = new AccountManager(paths);

      assert.equal(ACCOUNT_PRESETS.length, 8);
      assert.equal(findAccountPreset('github')?.pluginName, 'github-api');
      assert.equal(findAccountPreset('cloudflare-api')?.provider, 'cloudflare');
      assert.equal(findAccountPreset('dashboard.stripe.com')?.provider, 'stripe');

      assert.equal(normalizeAccountId('  My_Corp App!  '), 'my_corp-app');
      assert.throws(() => normalizeAccountId('!!!'));
      assert.throws(() => normalizeAccountId('a'.repeat(45)));

      // Preset-backed upsert
      const gh = mgr.upsert({ id: 'github', username: 'octocat', vaultKeys: { apiKey: 'GITHUB_TOKEN' } });
      assert.equal(gh.domain, 'github.com');
      assert.equal(gh.profile, 'acct-github');
      assert.equal(gh.pluginName, 'github-api');
      assert.equal(gh.permission, 'autonomous');

      // Partial update preserves existing vaultKeys & createdAt
      const ghUpdated = mgr.upsert({ id: 'github', vaultKeys: { totp: 'site:github.com:totp' } });
      assert.equal(ghUpdated.vaultKeys.apiKey, 'GITHUB_TOKEN');
      assert.equal(ghUpdated.vaultKeys.totp, 'site:github.com:totp');
      assert.equal(ghUpdated.createdAt, gh.createdAt);

      // Lookup helpers
      assert.equal(mgr.get('GitHub')?.id, 'github');
      assert.equal(mgr.findByPlugin('github-api')?.id, 'github');
      assert.equal(mgr.findByProfile('acct-github')?.id, 'github');
      assert.equal(mgr.findByUrl('https://gist.github.com/octocat')?.id, 'github');
      assert.equal(mgr.findByUrl('https://evil-github.com')?.id, undefined);

      // Permission & session verification
      const ro = mgr.setPermission('github', 'read-only');
      assert.equal(ro.permission, 'read-only');
      const verified = mgr.markSessionVerified('github');
      assert.ok(Boolean(verified.sessionVerifiedAt));

      // Validation guards
      assert.throws(() => mgr.upsert({ id: 'custom-no-domain' }));
      assert.throws(() => mgr.upsert({ id: 'bad-prof', domain: 'x.com', profile: '../escape' }));
      assert.throws(() =>
        mgr.upsert({ id: 'bad-perm', domain: 'x.com', permission: 'root' as unknown as 'autonomous' }),
      );
      assert.throws(() => mgr.setPermission('missing', 'paused'));

      // Remove
      assert.equal(mgr.remove('github').deleted, true);
      assert.equal(mgr.remove('github').deleted, false);
      assert.equal(mgr.list().length, 0);

      // Corrupted JSON recovery
      fs.writeFileSync(paths.accountsFile, '{corrupt json', 'utf8');
      assert.deepEqual(mgr.list(), []);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('persists config/policy merges, validates profile paths, scrubs audit URLs, and handles mask/redaction edge cases', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-cfg-audit-test-'));
    try {
      const paths = getKurokoPaths(tmp);
      ensureKurokoDirs(paths);

      // Profile path traversal guard
      assert.ok(getProfileDir(paths, 'acct-github').endsWith(path.join('profiles', 'acct-github')));
      assert.throws(() => getProfileDir(paths, '../etc'));
      assert.throws(() => getProfileDir(paths, 'bad/name'));
      assert.throws(() => getProfileDir(paths, 'x'.repeat(50)));

      // Config roundtrip & deep merge
      assert.equal(ensureDefaultConfig(paths), true);
      assert.equal(ensureDefaultConfig(paths), false);
      const cfg = loadConfig(paths);
      cfg.permissions.agent_paused = true;
      saveConfig(paths, cfg);
      assert.equal(loadConfig(paths).permissions.agent_paused, true);
      assert.equal(loadConfig(paths).browser.mode, DEFAULT_CONFIG.browser.mode);

      // Policy roundtrip
      assert.equal(ensureDefaultPolicy(paths), true);
      const pol = loadPolicy(paths);
      pol.actions.run_allowed_commands = ['node'];
      savePolicy(paths, pol);
      assert.deepEqual(loadPolicy(paths).actions.run_allowed_commands, ['node']);

      // AuditLogger: scrubs secret query params, notifies subscribers, survives throwing listener, skips corrupt lines
      const audit = new AuditLogger(paths);
      const seen: string[] = [];
      const unsub = audit.subscribe((e) => seen.push(e.action));
      audit.subscribe(() => {
        throw new Error('listener boom');
      });
      const rec = audit.log({
        action: 'browser.open',
        risk: 'read',
        status: 'ok',
        url: 'https://app.example.com/cb?token=secret_abc_123&tab=1',
      });
      assert.ok(!rec.url?.includes('secret_abc_123'));
      assert.ok(rec.url?.includes('tab=1'));
      assert.deepEqual(seen, ['browser.open']);
      unsub();

      fs.appendFileSync(paths.auditFile, 'not-valid-json\n', 'utf8');
      audit.log({ action: 'daemon.ping', risk: 'local', status: 'ok' });
      const tailed = audit.tail(10);
      assert.equal(tailed.length, 2);
      assert.equal(tailed[1]?.action, 'daemon.ping');

      // Mask summary edge cases
      assert.ok(!summarizeSecretMask('short').includes('short'));
      const longSecret = 'super_secret_token_value_99887766';
      const masked = summarizeSecretMask(longSecret);
      assert.ok(!masked.includes('secret_token'));

      // Multi-secret redaction & short-secret non-false-positive
      const redactor = new SecretRedactor(DEFAULT_POLICY);
      const s1 = 'SecretAlpha_1234567890';
      const s2 = 'SecretBeta_0987654321';
      const multi = redactor.redactText(`a=${s1} b=${s2} ok=yes`, { knownSecrets: [s1, s2, 'yes'] });
      assert.ok(!multi.text.includes(s1));
      assert.ok(!multi.text.includes(s2));
      assert.ok(multi.text.includes('ok=yes'), 'Short <6 char value should not cause false-positive redaction');

      // env-write policy edge cases (allow_env_write=false, nested subdir inheriting parent .gitignore)
      const proj = path.join(tmp, 'repo');
      const sub = path.join(proj, 'apps', 'web');
      fs.mkdirSync(sub, { recursive: true });
      fs.writeFileSync(path.join(proj, '.gitignore'), '.env.*\n', 'utf8');
      assert.equal(checkEnvWritePolicy('.env.local', sub, DEFAULT_POLICY).allowed, true);
      assert.equal(checkEnvWritePolicy('.env', sub, DEFAULT_POLICY).allowed, false);

      const disabledPol = structuredClone(DEFAULT_POLICY);
      disabledPol.actions.allow_env_write = false;
      assert.equal(checkEnvWritePolicy('.env.local', sub, disabledPol).allowed, false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
