import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outDir = path.join(rootDir, 'release', 'kuroko-cli');
const distDir = path.join(outDir, 'dist');

const rootPkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
const corePkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'packages', 'core', 'package.json'), 'utf8'));
const vaultPkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'packages', 'vault', 'package.json'), 'utf8'));

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

const commonOpts = {
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  sourcemap: false,
  minify: false,
  external: ['yaml', '@napi-rs/keyring', 'node:*'],
  logLevel: 'info',
};

// 1. Bundle CLI binary entry (dist/bin.js)
await build({
  ...commonOpts,
  entryPoints: [path.join(rootDir, 'packages', 'cli', 'dist', 'bin.js')],
  outfile: path.join(distDir, 'bin.js'),
});

// 2. Bundle Daemon background entry (dist/daemon-entry.js)
await build({
  ...commonOpts,
  entryPoints: [path.join(rootDir, 'packages', 'daemon', 'dist', 'entry.js')],
  outfile: path.join(distDir, 'daemon-entry.js'),
});

// Ensure executable shebang on dist/bin.js and dist/daemon-entry.js
for (const file of ['bin.js', 'daemon-entry.js']) {
  const full = path.join(distDir, file);
  let src = fs.readFileSync(full, 'utf8');
  if (!src.startsWith('#!/usr/bin/env node')) {
    src = `#!/usr/bin/env node\n${src}`;
    fs.writeFileSync(full, src, 'utf8');
  }
  try {
    fs.chmodSync(full, 0o755);
  } catch {
    // Windows chmod no-op
  }
}

// 3. Copy bundled runtime assets (skills/SKILL.md, recipes/, README.md, LICENSE)
fs.cpSync(path.join(rootDir, 'skills'), path.join(outDir, 'skills'), { recursive: true });
fs.cpSync(path.join(rootDir, 'recipes'), path.join(outDir, 'recipes'), { recursive: true });
fs.copyFileSync(path.join(rootDir, 'README.md'), path.join(outDir, 'README.md'));
fs.copyFileSync(path.join(rootDir, 'LICENSE'), path.join(outDir, 'LICENSE'));

// 4. Emit clean publishable package.json for kuroko-cli
const releasePkg = {
  name: 'kuroko-cli',
  version: rootPkg.version || '1.0.0',
  description:
    'Authenticated AI-Native Browser Runtime, zero-plaintext secret vault & multi-agent control plane for Coding Agents (Claude Code, Codex, DeepSeek Harness). Per-Tab Leases, atomic batch exec, WebMCP, Web-to-API distiller & Lightpanda support. Zero MCP.',
  license: 'MIT',
  type: 'module',
  engines: {
    node: '>=22.0.0',
  },
  bin: {
    kuroko: 'dist/bin.js',
  },
  files: ['dist/', 'skills/', 'recipes/', 'README.md', 'LICENSE'],
  keywords: [
    'kuroko',
    'ai-browser',
    'ai-agent',
    'coding-agent',
    'webmcp',
    'lightpanda',
    'multi-agent',
    'claude-code',
    'codex',
    'deepseek-harness',
    'skills',
    'zero-plaintext',
    'vault',
    'cdp',
    'browser-automation',
    'cli',
  ],
  homepage: 'https://github.com/sh2001sh/kuroko#readme',
  repository: {
    type: 'git',
    url: 'git+https://github.com/sh2001sh/kuroko.git',
  },
  bugs: {
    url: 'https://github.com/sh2001sh/kuroko/issues',
  },
  publishConfig: {
    access: 'public',
    registry: 'https://registry.npmjs.org/',
  },
  dependencies: {
    '@napi-rs/keyring': vaultPkg.dependencies['@napi-rs/keyring'] || '^1.2.0',
    yaml: corePkg.dependencies.yaml || '^2.7.0',
  },
};

fs.writeFileSync(path.join(outDir, 'package.json'), JSON.stringify(releasePkg, null, 2) + '\n', 'utf8');
console.log(`Built publishable package kuroko-cli@${releasePkg.version} at ${outDir}`);
