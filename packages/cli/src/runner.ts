import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  AuditLogger,
  checkEnvWritePolicy,
  loadConfig,
  loadPolicy,
  SecretRedactor,
  type KurokoPaths,
} from '@kuroko/core';
import { createVaultProvider } from '@kuroko/vault';

export interface RunWithSecretsOptions {
  paths: KurokoPaths;
  keys: string[];
  commandArgs: string[];
  cwd: string;
}

function resolveCommandForSpawn(
  cmd: string,
  args: string[],
  env: NodeJS.ProcessEnv,
): { file: string; args: string[]; shell: boolean } {
  if (process.platform !== 'win32') {
    return { file: cmd, args, shell: false };
  }

  // Direct path to executable (e.g. D:\Program Files\nodejs\node.exe)
  if (fs.existsSync(cmd)) {
    const ext = path.extname(cmd).toLowerCase();
    if (ext === '.cmd' || ext === '.bat') {
      return {
        file: process.env.ComSpec || 'cmd.exe',
        args: ['/d', '/s', '/c', quoteWindowsCmdLine([cmd, ...args])],
        shell: false,
      };
    }
    return { file: cmd, args, shell: false };
  }

  // Resolve bare command name against PATH + PATHEXT without invoking shell concatenation
  const pathDirs = (env.PATH || env.Path || '').split(path.delimiter).filter(Boolean);
  const pathExts = (env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean);
  const hasExt = path.extname(cmd).length > 0;

  for (const dir of pathDirs) {
    const candidates = hasExt ? [path.join(dir, cmd)] : pathExts.map((ext) => path.join(dir, `${cmd}${ext}`));
    for (const candidate of candidates) {
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        const ext = path.extname(candidate).toLowerCase();
        if (ext === '.cmd' || ext === '.bat') {
          return {
            file: process.env.ComSpec || 'cmd.exe',
            args: ['/d', '/s', '/c', quoteWindowsCmdLine([candidate, ...args])],
            shell: false,
          };
        }
        return { file: candidate, args, shell: false };
      }
    }
  }

  return { file: cmd, args, shell: false };
}

function quoteWindowsCmdLine(parts: string[]): string {
  const escaped = parts.map((p) => {
    if (!/[\s"&|<>^()]/.test(p) && p.length > 0) return p;
    return `"${p.replace(/"/g, '\\"')}"`;
  });
  return `"${escaped.join(' ')}"`;
}

export async function runWithSecrets(options: RunWithSecretsOptions): Promise<number> {
  const { paths, keys, commandArgs, cwd } = options;
  if (keys.length === 0) {
    throw new Error('kuroko run requires --with <KEY1,KEY2>');
  }
  if (commandArgs.length === 0) {
    throw new Error('kuroko run requires a command after "--", e.g. kuroko run --with KEY -- node test.js');
  }

  const config = loadConfig(paths);
  const policy = loadPolicy(paths);
  const vault = createVaultProvider(paths, config);
  const audit = new AuditLogger(paths);

  const injectedEnv: Record<string, string> = {};
  const secretValues: string[] = [];

  for (const keySpec of keys) {
    // Allow KEY or ENV_NAME=VAULT_KEY mapping
    const eqIdx = keySpec.indexOf('=');
    const envName = eqIdx === -1 ? keySpec.trim() : keySpec.slice(0, eqIdx).trim();
    const vaultKey = eqIdx === -1 ? keySpec.trim() : keySpec.slice(eqIdx + 1).trim();

    const value = await vault.getSecretInternal(vaultKey);
    if (value === null) {
      throw new Error(`Secret "${vaultKey}" not found in kuroko vault.`);
    }
    injectedEnv[envName] = value;
    secretValues.push(value);
  }

  const redactor = new SecretRedactor(policy);
  const cmd = commandArgs[0]!;
  const args = commandArgs.slice(1);
  const childEnv: NodeJS.ProcessEnv = { ...process.env, ...injectedEnv };
  const resolved = resolveCommandForSpawn(cmd, args, childEnv);

  audit.log({
    action: 'run',
    risk: 'exec',
    status: 'ok',
    cwd,
    keyName: keys.join(','),
    target: cmd,
  });

  return new Promise<number>((resolve, reject) => {
    const child = spawn(resolved.file, resolved.args, {
      cwd,
      env: childEnv,
      stdio: ['inherit', 'pipe', 'pipe'],
      shell: resolved.shell,
      windowsVerbatimArguments: process.platform === 'win32' && resolved.file.toLowerCase().endsWith('cmd.exe'),
    });

    const stdoutFilter = redactor.createRedactingTransform(secretValues);
    const stderrFilter = redactor.createRedactingTransform(secretValues);

    child.stdout.pipe(stdoutFilter).pipe(process.stdout);
    child.stderr.pipe(stderrFilter).pipe(process.stderr);

    child.once('error', (err) => {
      reject(err);
    });

    child.once('close', (code) => {
      // Wait for filter transforms to flush remaining buffered bytes
      let done = 0;
      const finish = () => {
        done++;
        if (done === 2) resolve(code ?? 1);
      };
      if (stdoutFilter.writableFinished) finish();
      else stdoutFilter.once('finish', finish);
      if (stderrFilter.writableFinished) finish();
      else stderrFilter.once('finish', finish);
    });
  });
}

export async function writeEnvSecret(options: {
  paths: KurokoPaths;
  vaultKey: string;
  envName?: string;
  file: string;
  cwd: string;
}): Promise<{ file: string; envName: string; vaultKey: string }> {
  const { paths, vaultKey, file, cwd } = options;
  const envName = (options.envName || vaultKey).trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(envName)) {
    throw new Error(`Invalid environment variable name: "${envName}"`);
  }

  const config = loadConfig(paths);
  const policy = loadPolicy(paths);
  const audit = new AuditLogger(paths);

  const yoloBypass =
    config.permissions.mode === 'yolo' && config.permissions.yolo_bypass_policy;
  if (!yoloBypass) {
    const policyCheck = checkEnvWritePolicy(file, cwd, policy);
    if (!policyCheck.allowed) {
      audit.log({
        action: 'act.envWrite',
        risk: 'write',
        status: 'blocked',
        cwd,
        keyName: vaultKey,
        target: file,
        detail: policyCheck.reason,
      });
      throw new Error(policyCheck.reason ?? 'Blocked by policy');
    }
  }

  const vault = createVaultProvider(paths, config);
  const secret = await vault.getSecretInternal(vaultKey);
  if (secret === null) {
    throw new Error(`Secret "${vaultKey}" not found in kuroko vault.`);
  }

  const resolvedFile = path.resolve(cwd, file);
  let lines: string[] = [];
  if (fs.existsSync(resolvedFile)) {
    lines = fs.readFileSync(resolvedFile, 'utf8').split(/\r?\n/);
  }

  const encodedVal = /[\s#"'\\]/.test(secret) ? JSON.stringify(secret) : secret;
  const newLine = `${envName}=${encodedVal}`;
  const prefix = `${envName}=`;
  let replaced = false;

  const updated = lines.map((line) => {
    if (line.startsWith(prefix)) {
      replaced = true;
      return newLine;
    }
    return line;
  });

  if (!replaced) {
    if (updated.length > 0 && updated[updated.length - 1] === '') {
      updated.splice(updated.length - 1, 0, newLine);
    } else {
      updated.push(newLine);
    }
  }

  fs.mkdirSync(path.dirname(resolvedFile), { recursive: true });
  fs.writeFileSync(resolvedFile, `${updated.join('\n').replace(/\n*$/, '\n')}`, {
    encoding: 'utf8',
    mode: 0o600,
  });

  audit.log({
    action: 'act.envWrite',
    risk: 'write',
    status: 'ok',
    cwd,
    keyName: vaultKey,
    target: file,
  });

  return { file: resolvedFile, envName, vaultKey };
}
