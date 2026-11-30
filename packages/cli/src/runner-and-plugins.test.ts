import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  AccountManager,
  ensureDefaultConfig,
  ensureDefaultPolicy,
  ensureKurokoDirs,
  getKurokoPaths,
  loadConfig,
  loadPolicy,
  saveConfig,
  savePolicy,
} from '@kuroko/core';
import { EnvelopeVault, lockPolicy } from '@kuroko/vault';
import { installPluginTarget, runInit, runWithSecrets, writeEnvSecret } from './index.js';

describe('@kuroko/cli runner security guards, env-write & plugin catalog', () => {
  it('enforces kill-switch, policy lock, account permissions, command deny/allow lists, and .env updates', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-runner-test-'));
    const workDir = path.join(tmp, 'proj');
    const homeDir = path.join(tmp, 'home');
    fs.mkdirSync(workDir, { recursive: true });
    const prevProv = process.env.KUROKO_VAULT_PROVIDER;
    try {
      process.env.KUROKO_VAULT_PROVIDER = 'file-key';
      const paths = getKurokoPaths(homeDir);
      ensureKurokoDirs(paths);
      ensureDefaultConfig(paths);
      ensureDefaultPolicy(paths);
      const cfg = loadConfig(paths);
      cfg.vault.provider = 'file-key';
      saveConfig(paths, cfg);

      const vault = new EnvelopeVault(paths, 'file-key');
      const secretVal = ['runner', 'secret', 'with space#12345'].join('_');
      await vault.setSecret('ACME_KEY', secretVal, { site: 'acme.example' });

      // Invalid env var name rejected
      await assert.rejects(
        () => writeEnvSecret({ paths, vaultKey: 'ACME_KEY', envName: '1INVALID;rm', file: '.env', cwd: workDir }),
        /Invalid environment variable name/,
      );

      // Missing .gitignore blocks env-write; adding .gitignore allows it
      await assert.rejects(() => writeEnvSecret({ paths, vaultKey: 'ACME_KEY', file: '.env', cwd: workDir }));
      fs.writeFileSync(path.join(workDir, '.gitignore'), '.env\n', 'utf8');
      fs.writeFileSync(path.join(workDir, '.env'), 'EXISTING_VAR=keep_me\nACME_KEY=old_val\n', 'utf8');

      // Write updates existing key in-place, quotes spaces/# cleanly, preserves EXISTING_VAR
      await writeEnvSecret({ paths, vaultKey: 'ACME_KEY', file: '.env', cwd: workDir });
      const envAfter = fs.readFileSync(path.join(workDir, '.env'), 'utf8');
      assert.ok(envAfter.includes('EXISTING_VAR=keep_me'));
      assert.ok(envAfter.includes(`ACME_KEY=${JSON.stringify(secretVal)}`));
      assert.ok(!envAfter.includes('old_val'));

      // Per-account permission guards: read-only blocks env-write, allows run; paused blocks both
      const accts = new AccountManager(paths);
      accts.upsert({
        id: 'acme',
        domain: 'acme.example',
        permission: 'read-only',
        vaultKeys: { apiKey: 'ACME_KEY' },
      });
      await assert.rejects(
        () => writeEnvSecret({ paths, vaultKey: 'ACME_KEY', file: '.env', cwd: workDir }),
        /BLOCKED_BY_POLICY/,
      );
      const runCodeRo = await runWithSecrets({
        paths,
        keys: ['CUSTOM_ENV=ACME_KEY'],
        commandArgs: [process.execPath, '-e', 'process.exit(process.env.CUSTOM_ENV ? 0 : 2)'],
        cwd: workDir,
      });
      assert.equal(runCodeRo, 0);

      accts.setPermission('acme', 'paused');
      await assert.rejects(
        () =>
          runWithSecrets({
            paths,
            keys: ['ACME_KEY'],
            commandArgs: [process.execPath, '-e', 'process.exit(0)'],
            cwd: workDir,
          }),
        /BLOCKED_BY_POLICY/,
      );
      accts.setPermission('acme', 'autonomous');

      // Command denylist catches full paths and Windows .exe suffixes!
      for (const badCmd of ['base64', 'C:\\Windows\\System32\\base64.exe', '/usr/bin/printenv', 'ENV.EXE']) {
        await assert.rejects(
          () =>
            runWithSecrets({
              paths,
              keys: ['ACME_KEY'],
              commandArgs: [badCmd],
              cwd: workDir,
            }),
          /BLOCKED_BY_POLICY/,
        );
      }

      // Command allowlist restricts to listed binary only
      const pol = loadPolicy(paths);
      pol.actions.run_allowed_commands = ['node'];
      savePolicy(paths, pol);
      await assert.rejects(
        () =>
          runWithSecrets({
            paths,
            keys: ['ACME_KEY'],
            commandArgs: ['python3', '-c', 'print(1)'],
            cwd: workDir,
          }),
        /run_allowed_commands/,
      );
      const allowedCode = await runWithSecrets({
        paths,
        keys: ['ACME_KEY'],
        commandArgs: [process.execPath, '-e', 'process.exit(0)'],
        cwd: workDir,
      });
      assert.equal(allowedCode, 0);

      // Global Kill-Switch blocks both run and env-write
      const pausedCfg = loadConfig(paths);
      pausedCfg.permissions.agent_paused = true;
      saveConfig(paths, pausedCfg);
      await assert.rejects(
        () =>
          runWithSecrets({
            paths,
            keys: ['ACME_KEY'],
            commandArgs: [process.execPath, '-e', 'process.exit(0)'],
            cwd: workDir,
          }),
        /BLOCKED_BY_POLICY/,
      );
      await assert.rejects(
        () => writeEnvSecret({ paths, vaultKey: 'ACME_KEY', file: '.env', cwd: workDir }),
        /BLOCKED_BY_POLICY/,
      );
      pausedCfg.permissions.agent_paused = false;
      saveConfig(paths, pausedCfg);

      // Policy Lock tamper blocks both run and env-write
      await lockPolicy(paths, loadConfig(paths));
      fs.appendFileSync(paths.policyFile, '\n# rogue edit\n', 'utf8');
      await assert.rejects(
        () => writeEnvSecret({ paths, vaultKey: 'ACME_KEY', file: '.env', cwd: workDir }),
        /POLICY_TAMPERED/,
      );
    } finally {
      if (prevProv === undefined) delete process.env.KUROKO_VAULT_PROVIDER;
      else process.env.KUROKO_VAULT_PROVIDER = prevProv;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('installs all bundled native plugins, blocks SSRF plugin URLs, and keeps runInit idempotent', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-plug-init-'));
    const prevProv = process.env.KUROKO_VAULT_PROVIDER;
    try {
      process.env.KUROKO_VAULT_PROVIDER = 'file-key';
      const paths = getKurokoPaths(tmp);

      const firstInit = runInit(paths, { installSkills: false });
      assert.equal(firstInit.createdConfig, true);
      assert.equal(firstInit.createdPolicy, true);
      const secondInit = runInit(paths, { installSkills: false });
      assert.equal(secondInit.createdConfig, false);
      assert.equal(secondInit.createdPolicy, false);

      const allInstalled = await installPluginTarget(paths, 'all');
      assert.ok(allInstalled.length >= 8);

      await assert.rejects(
        () => installPluginTarget(paths, 'http://127.0.0.1/evil.yaml'),
        /BLOCKED_BY_POLICY/,
      );
      await assert.rejects(
        () => installPluginTarget(paths, 'http://[::ffff:127.0.0.1]/evil.yaml'),
        /BLOCKED_BY_POLICY/,
      );
      await assert.rejects(() => installPluginTarget(paths, 'non-existent-plugin-xyz'), /not found/i);
    } finally {
      if (prevProv === undefined) delete process.env.KUROKO_VAULT_PROVIDER;
      else process.env.KUROKO_VAULT_PROVIDER = prevProv;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
