import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export interface ExecCliResult {
  code: number;
  stdout: string;
  stderr: string;
}

function quoteWinCmd(parts: string[]): string {
  const escaped = parts.map((p) => {
    if (!/[\s"&|<>^()]/.test(p) && p.length > 0) return p;
    return `"${p.replace(/"/g, '\\"')}"`;
  });
  return `"${escaped.join(' ')}"`;
}

function resolveBin(
  bin: string,
  args: string[],
  env: NodeJS.ProcessEnv,
): { file: string; args: string[]; windowsVerbatimArguments: boolean } {
  const ext = path.extname(bin).toLowerCase();
  if ((ext === '.mjs' || ext === '.js' || ext === '.cjs') && fs.existsSync(bin)) {
    return { file: process.execPath, args: [bin, ...args], windowsVerbatimArguments: false };
  }

  if (process.platform !== 'win32') {
    return { file: bin, args, windowsVerbatimArguments: false };
  }

  if (fs.existsSync(bin)) {
    if (ext === '.cmd' || ext === '.bat') {
      return {
        file: process.env.ComSpec || 'cmd.exe',
        args: ['/d', '/s', '/c', quoteWinCmd([bin, ...args])],
        windowsVerbatimArguments: true,
      };
    }
    return { file: bin, args, windowsVerbatimArguments: false };
  }

  const pathDirs = (env.PATH || env.Path || '').split(path.delimiter).filter(Boolean);
  const pathExts = (env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean);
  const hasExt = ext.length > 0;

  for (const dir of pathDirs) {
    const candidates = hasExt ? [path.join(dir, bin)] : pathExts.map((e) => path.join(dir, `${bin}${e}`));
    for (const c of candidates) {
      if (fs.existsSync(c) && fs.statSync(c).isFile()) {
        const cExt = path.extname(c).toLowerCase();
        if (cExt === '.cmd' || cExt === '.bat') {
          return {
            file: process.env.ComSpec || 'cmd.exe',
            args: ['/d', '/s', '/c', quoteWinCmd([c, ...args])],
            windowsVerbatimArguments: true,
          };
        }
        return { file: c, args, windowsVerbatimArguments: false };
      }
    }
  }

  return { file: bin, args, windowsVerbatimArguments: false };
}

/**
 * Spawns an external vault CLI binary without shell interpolation.
 * Supports passing secrets strictly via stdin so secrets never appear in CLI argv / process lists.
 */
export function execCliCommand(
  bin: string,
  args: string[],
  options: {
    stdin?: string;
    env?: NodeJS.ProcessEnv;
    timeoutMs?: number;
  } = {},
): Promise<ExecCliResult> {
  const env = options.env ?? process.env;
  const timeoutMs = options.timeoutMs ?? 20_000;
  const resolved = resolveBin(bin, args, env);

  return new Promise<ExecCliResult>((resolve, reject) => {
    const child = spawn(resolved.file, resolved.args, {
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
      windowsVerbatimArguments: resolved.windowsVerbatimArguments,
    });

    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill();
      reject(new Error(`External CLI "${bin}" timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => outChunks.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => errChunks.push(chunk));

    child.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    child.once('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        code: code ?? 1,
        stdout: Buffer.concat(outChunks).toString('utf8'),
        stderr: Buffer.concat(errChunks).toString('utf8'),
      });
    });

    if (options.stdin !== undefined) {
      child.stdin.write(options.stdin, 'utf8');
    }
    child.stdin.end();
  });
}
