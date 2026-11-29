import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { ContextManager, getKurokoPaths } from '@kuroko/core';
import { ConnectorRegistry } from '@kuroko/connectors';
import {
  installBundledRecipe,
  installPluginTarget,
  listBundledRecipes,
  parseArgv,
  runDoctor,
  runInit,
} from './index.js';

describe('@kuroko/cli argv, init, and doctor', () => {
  it('parses flags, boolean flags, and -- passthrough cleanly', () => {
    const p = parseArgv([
      'run',
      '--with',
      'RESEND_API_KEY,STRIPE_KEY',
      '--json',
      '--',
      'npx',
      'tsx',
      '--watch',
      'test.ts',
    ]);
    assert.deepEqual(p.positional, ['run']);
    assert.equal(p.flags.with, 'RESEND_API_KEY,STRIPE_KEY');
    assert.equal(p.flags.json, true);
    assert.deepEqual(p.passthrough, ['npx', 'tsx', '--watch', 'test.ts']);

    const p2 = parseArgv([
      'act',
      'browser-fill-secret',
      '@e18',
      '--site=example.com',
      '--create-if-missing',
      '--field',
      'password',
    ]);
    assert.deepEqual(p2.positional, ['act', 'browser-fill-secret', '@e18']);
    assert.equal(p2.flags.site, 'example.com');
    assert.equal(p2.flags['create-if-missing'], true);
    assert.equal(p2.flags.field, 'password');

    // PowerShell strips bare "--" before native executables; child flags must stay in passthrough
    const p3 = parseArgv(['run', '--with', 'MOCK_KEY', 'node', '--input-type=module', 'verify.mjs']);
    assert.deepEqual(p3.positional, ['run']);
    assert.equal(p3.flags.with, 'MOCK_KEY');
    assert.deepEqual(p3.passthrough, ['node', '--input-type=module', 'verify.mjs']);
  });

  it('initializes isolated KUROKO_HOME and passes doctor checks', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroko-cli-test-'));
    const prevProvider = process.env.KUROKO_VAULT_PROVIDER;
    try {
      process.env.KUROKO_VAULT_PROVIDER = 'file-key';
      const paths = getKurokoPaths(tmp);
      const initReport = runInit(paths, { installSkills: false });
      assert.equal(initReport.createdConfig, true);
      assert.equal(initReport.createdPolicy, true);
      assert.ok(fs.existsSync(paths.configFile));
      assert.ok(fs.existsSync(paths.policyFile));
      assert.ok(fs.existsSync(path.join(paths.contextsDir, 'profile.md')));

      const doc = await runDoctor(paths);
      assert.equal(doc.checks.find((c) => c.name === 'runtime')?.ok, true);
      assert.equal(doc.checks.find((c) => c.name === 'config_policy')?.ok, true);
      assert.equal(doc.checks.find((c) => c.name === 'vault')?.ok, true);

      // Bundled recipes listing and installation
      const recipes = listBundledRecipes();
      assert.ok(recipes.length >= 6);
      assert.ok(recipes.some((r) => r.name === 'cloudflare'));
      assert.ok(recipes.some((r) => r.name === 'stripe'));

      const installed = installBundledRecipe(paths, 'cloudflare');
      assert.equal(installed.installedAs, 'sites/cloudflare');
      const ctxMgr = new ContextManager(paths);
      assert.equal(ctxMgr.isMounted('sites/cloudflare', 'sandbox'), true);
      assert.ok(ctxMgr.readMountedContext('sites/cloudflare', 'sandbox').includes('Cloudflare'));

      // Plugin CLI helpers: install native shorthand, scaffold exec plugin, install local plugin dir, remove
      const installedNative = await installPluginTarget(paths, 'github');
      assert.equal(installedNative.length, 1);
      assert.equal(installedNative[0]!.connectorName, 'github-api');
      assert.ok(fs.existsSync(path.join(paths.pluginsDir, 'github-api.yaml')));

      const reg = new ConnectorRegistry(paths);
      const scaffoldedExec = reg.scaffoldPlugin('custom-signer', 'exec');
      assert.equal(scaffoldedExec.kind, 'exec');
      assert.ok(fs.existsSync(scaffoldedExec.filePath));
      assert.ok(reg.spec('custom-signer'));

      // Install a local exec plugin directory from outside pluginsDir
      const extDir = path.join(tmp, 'external-exec-plugin');
      fs.mkdirSync(extDir, { recursive: true });
      fs.copyFileSync(scaffoldedExec.filePath, path.join(extDir, 'manifest.yaml'));
      fs.copyFileSync(path.join(path.dirname(scaffoldedExec.filePath), 'handler.mjs'), path.join(extDir, 'handler.mjs'));
      const removedExec = reg.removePlugin('custom-signer');
      assert.equal(removedExec.deleted, true);

      const dirInstalled = await installPluginTarget(paths, extDir, { cwd: tmp });
      assert.equal(dirInstalled[0]!.source, 'dir');
      assert.equal(dirInstalled[0]!.kind, 'exec');
      assert.ok(reg.spec('custom-signer'));

      assert.equal(reg.removePlugin('github-api').deleted, true);
      assert.equal(reg.removePlugin('custom-signer').deleted, true);
    } finally {
      if (prevProvider === undefined) delete process.env.KUROKO_VAULT_PROVIDER;
      else process.env.KUROKO_VAULT_PROVIDER = prevProvider;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
