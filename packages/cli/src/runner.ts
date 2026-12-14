import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  AccountManager,
  AgentManager,
  AuditLogger,
  checkEnvWritePolicy,
  loadConfig,
  loadPolicy,
  resolveEffectiveAccountPermission,
  SecretRedactor,
  type KurokoConfig,
  type KurokoPaths,
  type KurokoPolicy,
} from '@kuroko/core';
import { createVaultProvider, getPolicyLockStatus } from '@kuroko/vault';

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

function normalizeCommandBasename(cmd: string): string {
  const normalized = cmd.trim().replace(/\\/g, '/');
  return path.posix
    .basename(normalized)
    .toLowerCase()
    .replace(/\.(exe|cmd|bat|com|ps1|sh)$/i, '');
}

async function enforceLocalSecretGuards(options: {
  paths: KurokoPaths;
  config: KurokoConfig;
  policy: KurokoPolicy;
  audit: AuditLogger;
  action: 'run' | 'act.envWrite';
  vaultKeys: string[];
  cwd: string;
  target: string;
  requireAutonomousForAccount?: boolean;
}): Promise<void> {
  const { paths, config, audit, action, vaultKeys, cwd, target, requireAutonomousForAccount } = options;

  // 1. Agent identity + Global / Per-Agent Kill-Switch check
  const agentMgr = new AgentManager(paths);
  const caller = agentMgr.resolveCallerIdentity(
    process.env.KUROKO_AGENT_TOKEN,
    Boolean(config.permissions.require_agent_token),
  );
  if (caller.authError) {
    const reason = `[AGENT_AUTH_REQUIRED] ${caller.authError}`;
    audit.log({
      action,
      risk: action === 'run' ? 'exec' : 'write',
      status: 'blocked',
      agentId: 'anonymous',
      cwd,
      keyName: vaultKeys.join(','),
      target,
      detail: reason,
    });
    throw new Error(reason);
  }
  if (caller.agent?.paused) {
    const reason = `[BLOCKED_BY_POLICY] Agent "${caller.agentId}" is individually paused by the user.`;
    audit.log({
      action,
      risk: action === 'run' ? 'exec' : 'write',
      status: 'blocked',
      agentId: caller.agentId,
      cwd,
      keyName: vaultKeys.join(','),
      target,
      detail: reason,
    });
    throw new Error(reason);
  }
  if (config.permissions.agent_paused) {
    const reason =
      '[BLOCKED_BY_POLICY] Agent access is currently paused by the user (Global Kill-Switch active). Ask the user to resume in kuroko ui or interactive terminal.';
    audit.log({
      action,
      risk: action === 'run' ? 'exec' : 'write',
      status: 'blocked',
      agentId: caller.agentId,
      cwd,
      keyName: vaultKeys.join(','),
      target,
      detail: 'AGENT_PAUSED (Global Kill-Switch active)',
    });
    throw new Error(reason);
  }

  // 2. Policy Lock anti-tamper verification
  const lockStatus = await getPolicyLockStatus(paths, config);
  if (lockStatus.locked && !lockStatus.valid) {
    const reason = `[POLICY_TAMPERED] ${lockStatus.reason ?? 'policy.yaml was modified while locked.'}`;
    audit.log({
      action,
      risk: action === 'run' ? 'exec' : 'write',
      status: 'blocked',
      agentId: caller.agentId,
      cwd,
      keyName: vaultKeys.join(','),
      target,
      detail: reason,
    });
    throw new Error(reason);
  }

  // 3. Per-Account × Agent effective permission check for every vault key tied to an account
  const accounts = new AccountManager(paths).list();
  for (const key of vaultKeys) {
    const linked = accounts.find(
      (a) => a.vaultKeys.apiKey === key || a.vaultKeys.password === key || a.vaultKeys.totp === key,
    );
    if (!linked) continue;
    const effPerm = resolveEffectiveAccountPermission({
      globalPaused: Boolean(config.permissions.agent_paused),
      caller,
      account: linked,
    });
    if (effPerm === 'paused') {
      const reason = caller.isAnonymous
        ? `[AGENT_AUTH_REQUIRED] Registered agents exist: accessing secret "${key}" for account "${linked.id}" requires KUROKO_AGENT_TOKEN.`
        : `[BLOCKED_BY_POLICY] Account "${linked.label}" (${linked.id}) is paused for agent "${caller.agentId}". Secret "${key}" cannot be used.`;
      audit.log({
        action,
        risk: action === 'run' ? 'exec' : 'write',
        status: 'blocked',
        agentId: caller.agentId,
        cwd,
        keyName: key,
        target: linked.id,
        detail: reason,
      });
      throw new Error(reason);
    }
    if (requireAutonomousForAccount && effPerm !== 'autonomous') {
      const reason = `[BLOCKED_BY_POLICY] Effective permission for agent "${caller.agentId}" on account "${linked.label}" (${linked.id}) is "${effPerm}". Operation "${action}" requires "autonomous" permission.`;
      audit.log({
        action,
        risk: 'write',
        status: 'blocked',
        agentId: caller.agentId,
        cwd,
        keyName: key,
        target: linked.id,
        detail: reason,
      });
      throw new Error(reason);
    }
  }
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
  const cmd = commandArgs[0]!;

  const parsedVaultKeys = keys.map((keySpec) => {
    const eqIdx = keySpec.indexOf('=');
    return eqIdx === -1 ? keySpec.trim() : keySpec.slice(eqIdx + 1).trim();
  });

  await enforceLocalSecretGuards({
    paths,
    config,
    policy,
    audit,
    action: 'run',
    vaultKeys: parsedVaultKeys,
    cwd,
    target: cmd,
  });

  // Enforce run_allowed_commands / run_denied_commands from policy.yaml
  const normCmd = normalizeCommandBasename(cmd);
  const allowedList = (policy.actions.run_allowed_commands ?? []).map((c) => normalizeCommandBasename(c)).filter(Boolean);
  const deniedList = (policy.actions.run_denied_commands ?? []).map((c) => normalizeCommandBasename(c)).filter(Boolean);
  if (allowedList.length > 0 && !allowedList.includes(normCmd)) {
    const reason = `[BLOCKED_BY_POLICY] Command "${cmd}" is not in policy.actions.run_allowed_commands (${allowedList.join(', ')}).`;
    audit.log({ action: 'run', risk: 'exec', status: 'blocked', cwd, keyName: keys.join(','), target: cmd, detail: reason });
    throw new Error(reason);
  }
  if (allowedList.length === 0 && deniedList.includes(normCmd)) {
    const reason = `[BLOCKED_BY_POLICY] Command "${cmd}" is blocked in kuroko run to prevent raw secret dumping.`;
    audit.log({ action: 'run', risk: 'exec', status: 'blocked', cwd, keyName: keys.join(','), target: cmd, detail: reason });
    throw new Error(reason);
  }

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

  await enforceLocalSecretGuards({
    paths,
    config,
    policy,
    audit,
    action: 'act.envWrite',
    vaultKeys: [vaultKey],
    cwd,
    target: file,
    requireAutonomousForAccount: true,
  });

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
