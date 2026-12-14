import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface KurokoPaths {
  home: string;
  configFile: string;
  policyFile: string;
  auditFile: string;
  runDir: string;
  downloadsDir: string;
  socketPath: string;
  pidFile: string;
  browsersDir: string;
  profilesDir: string;
  pluginsDir: string;
  contextsDir: string;
  sitesDir: string;
  mountStateFile: string;
  trustStoreFile: string;
  policyLockFile: string;
  accountsFile: string;
  agentsFile: string;
  distillDraftsDir: string;
  macrosDir: string;
  vaultFile: string;
  vaultKeyFile: string;
}

export function getKurokoHome(override?: string): string {
  if (override) return path.resolve(override);
  if (process.env.KUROKO_HOME) return path.resolve(process.env.KUROKO_HOME);
  return path.join(os.homedir(), '.kuroko');
}

export function getSocketPath(home: string): string {
  if (process.platform === 'win32') {
    const hash = createHash('sha256').update(path.resolve(home).toLowerCase()).digest('hex').slice(0, 12);
    return `\\\\.\\pipe\\kuroko-daemon-${hash}`;
  }
  return path.join(home, 'run', 'daemon.sock');
}

export function getKurokoPaths(homeOverride?: string): KurokoPaths {
  const home = getKurokoHome(homeOverride);
  const runDir = path.join(home, 'run');
  const contextsDir = path.join(home, 'contexts');
  return {
    home,
    configFile: path.join(home, 'config.yaml'),
    policyFile: path.join(home, 'policy.yaml'),
    auditFile: path.join(home, 'audit.jsonl'),
    runDir,
    downloadsDir: path.join(runDir, 'downloads'),
    socketPath: getSocketPath(home),
    pidFile: path.join(runDir, 'daemon.pid'),
    browsersDir: path.join(home, 'browsers'),
    profilesDir: path.join(home, 'profiles'),
    pluginsDir: path.join(home, 'plugins'),
    contextsDir,
    sitesDir: path.join(contextsDir, 'sites'),
    mountStateFile: path.join(contextsDir, '.mount-state.json'),
    trustStoreFile: path.join(home, 'trusted-projects.json'),
    policyLockFile: path.join(home, '.policy-lock.json'),
    accountsFile: path.join(home, 'accounts.json'),
    agentsFile: path.join(home, 'agents.json'),
    distillDraftsDir: path.join(home, 'distill-drafts'),
    macrosDir: path.join(home, 'macros'),
    vaultFile: path.join(home, 'vault.enc.json'),
    vaultKeyFile: path.join(home, '.vault-master.key'),
  };
}

export function ensureKurokoDirs(paths: KurokoPaths): void {
  const dirs = [
    paths.home,
    paths.runDir,
    paths.downloadsDir,
    paths.browsersDir,
    paths.profilesDir,
    paths.pluginsDir,
    paths.contextsDir,
    paths.sitesDir,
    paths.distillDraftsDir,
    paths.macrosDir,
  ];
  for (const dir of dirs) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
}

export function getProfileDir(paths: KurokoPaths, profileName: string): string {
  if (!/^[a-zA-Z0-9_-]{1,48}$/.test(profileName)) {
    throw new Error(`Invalid profile name: "${profileName}". Must match [a-zA-Z0-9_-]{1,48}.`);
  }
  return path.join(paths.profilesDir, profileName);
}
