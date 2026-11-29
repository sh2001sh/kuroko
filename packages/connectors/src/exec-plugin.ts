import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { SecretRedactor } from '@kuroko/core';
import type {
  Connector,
  ConnectorContext,
  ConnectorDescriptor,
  ConnectorExecutionResult,
  ConnectorParamSpec,
} from './types.js';

export interface ExecPluginActionManifest {
  name: string;
  risk: 'read' | 'act';
  summary: string;
  vault_keys?: string[];
  params?: ConnectorParamSpec[];
}

export interface ExecPluginManifest {
  type: 'exec';
  name: string;
  version?: string;
  summary?: string;
  enabled?: boolean;
  command: string[];
  timeout_ms?: number;
  vault_keys?: string[];
  actions: ExecPluginActionManifest[];
}

interface ExecPluginProtocolOutput {
  ok?: boolean;
  text?: string;
  data?: unknown;
  error?: string;
  untrusted?: boolean;
}

const MAX_OUTPUT_BYTES = 64 * 1024;
const SAFE_ENV_KEYS = new Set([
  'PATH',
  'Path',
  'HOME',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'TEMP',
  'TMP',
  'TMPDIR',
  'SystemRoot',
  'SYSTEMROOT',
  'ComSpec',
  'COMSPEC',
  'LANG',
  'LC_ALL',
  'NODE_ENV',
]);

export function isExecPluginManifest(raw: unknown): raw is ExecPluginManifest {
  if (!raw || typeof raw !== 'object') return false;
  const obj = raw as Record<string, unknown>;
  return (
    obj.type === 'exec' &&
    typeof obj.name === 'string' &&
    Array.isArray(obj.command) &&
    obj.command.length > 0 &&
    obj.command.every((c) => typeof c === 'string') &&
    Array.isArray(obj.actions)
  );
}

function buildSanitizedEnv(): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const key of SAFE_ENV_KEYS) {
    if (process.env[key] !== undefined) {
      out[key] = process.env[key];
    }
  }
  return out;
}

function resolveCommandArgs(
  rawCommand: string[],
  manifestDir: string,
  pluginsRootDir: string,
): { file: string; args: string[] } {
  const rootResolved = path.resolve(pluginsRootDir);

  const resolvedParts = rawCommand.map((part, idx) => {
    // Allow special token "$NODE" so Node.js plugins run with the exact current Node binary
    if (idx === 0 && (part === '$NODE' || part === 'node')) {
      return process.execPath;
    }

    if (part.startsWith('./') || part.startsWith('../') || part.startsWith('.\\') || part.startsWith('..\\')) {
      const candidate = path.resolve(manifestDir, part);
      const insideRoot =
        candidate === rootResolved || candidate.startsWith(rootResolved + path.sep);
      if (!insideRoot) {
        throw new Error(
          `Executable plugin path escape rejected: "${part}" resolves outside ${rootResolved}`,
        );
      }
      return candidate;
    }

    return part;
  });

  const file = resolvedParts[0]!;
  if (path.isAbsolute(file) && !fs.existsSync(file)) {
    throw new Error(`Executable plugin binary not found: ${file}`);
  }
  return { file, args: resolvedParts.slice(1) };
}

/**
 * Language-agnostic JSON stdin/stdout executable connector (`kuroko-exec-v1`).
 * - Spawns with `shell: false` and a sanitized environment (strips ambient process secrets)
 * - Injects ONLY explicitly declared `vault_keys` into stdin JSON `secrets` map
 * - Redacts all stdout/stderr/data outputs against injected secrets & policy patterns
 * - Wraps output as untrusted external content by default
 */
export class ExecutablePluginConnector implements Connector {
  readonly descriptor: ConnectorDescriptor;

  constructor(
    private readonly manifest: ExecPluginManifest,
    private readonly manifestDir: string,
    private readonly pluginsRootDir: string,
  ) {
    this.descriptor = {
      name: manifest.name,
      version: manifest.version ?? '0.1.0',
      summary: manifest.summary ?? `Executable plugin (${manifest.command[0]})`,
      enabled: manifest.enabled ?? true,
      actions: manifest.actions.map((a) => ({
        name: a.name,
        risk: a.risk === 'read' ? 'read' : 'act',
        summary: a.summary,
        params: (a.params ?? []).map((p) => ({
          name: p.name,
          required: Boolean(p.required),
          description: p.description ?? '',
        })),
      })),
    };
  }

  async execute(
    actionName: string,
    params: Record<string, unknown>,
    ctx: ConnectorContext,
  ): Promise<ConnectorExecutionResult> {
    const action = this.manifest.actions.find((a) => a.name === actionName);
    if (!action) {
      return { ok: false, error: `Unknown action "${actionName}" on exec plugin "${this.manifest.name}"` };
    }

    // Validate required parameters
    const cleanParams: Record<string, unknown> = {};
    for (const p of action.params ?? []) {
      const val = params[p.name];
      if (val === undefined || val === null || val === '') {
        if (p.required) {
          return {
            ok: false,
            error: `Missing required parameter "--${p.name}" for ${this.manifest.name}.${actionName}`,
          };
        }
        continue;
      }
      cleanParams[p.name] = val;
    }

    // Resolve explicitly allowlisted Vault keys only
    const declaredKeys = new Set<string>([
      ...(this.manifest.vault_keys ?? []),
      ...(action.vault_keys ?? []),
    ]);
    const secrets: Record<string, string> = {};
    const secretValues: string[] = [];
    for (const key of declaredKeys) {
      const val = await ctx.vault.getSecretInternal(key);
      if (val === null) {
        return {
          ok: false,
          error: `Required secret "vault://${key}" not found for exec plugin "${this.manifest.name}"`,
        };
      }
      secrets[key] = val;
      secretValues.push(val);
    }

    let resolvedCmd: { file: string; args: string[] };
    try {
      resolvedCmd = resolveCommandArgs(
        this.manifest.command,
        this.manifestDir,
        this.pluginsRootDir,
      );
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }

    const timeoutMs = Math.max(500, Math.min(60_000, this.manifest.timeout_ms ?? 15_000));
    const stdinPayload = JSON.stringify({
      protocol: 'kuroko-exec-v1',
      connector: this.manifest.name,
      action: actionName,
      params: cleanParams,
      secrets,
    });

    const runResult = await new Promise<{
      code: number;
      stdout: string;
      stderr: string;
      truncated: boolean;
    }>((resolve, reject) => {
      const child = spawn(resolvedCmd.file, resolvedCmd.args, {
        cwd: this.manifestDir,
        env: buildSanitizedEnv(),
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: false,
        windowsHide: true,
      });

      const outChunks: Buffer[] = [];
      const errChunks: Buffer[] = [];
      let outLen = 0;
      let errLen = 0;
      let truncated = false;
      let settled = false;

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        child.kill();
        reject(new Error(`Exec plugin "${this.manifest.name}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      child.stdout.on('data', (chunk: Buffer) => {
        if (outLen < MAX_OUTPUT_BYTES) {
          const remaining = MAX_OUTPUT_BYTES - outLen;
          outChunks.push(chunk.subarray(0, remaining));
          outLen += Math.min(chunk.length, remaining);
        }
        if (chunk.length > MAX_OUTPUT_BYTES - outLen) {
          truncated = true;
        }
      });

      child.stderr.on('data', (chunk: Buffer) => {
        if (errLen < MAX_OUTPUT_BYTES) {
          const remaining = MAX_OUTPUT_BYTES - errLen;
          errChunks.push(chunk.subarray(0, remaining));
          errLen += Math.min(chunk.length, remaining);
        }
      });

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
          truncated,
        });
      });

      child.stdin.write(`${stdinPayload}\n`, 'utf8');
      child.stdin.end();
    });

    const redactor = new SecretRedactor(ctx.policy);
    const redactStr = (s: string): string =>
      redactor.redactText(s, { knownSecrets: secretValues, placeholderMode: 'simple' }).text;

    const rawOut = runResult.stdout.trim();
    const safeErr = redactStr(runResult.stderr.trim());

    if (runResult.code !== 0 && !rawOut) {
      return {
        ok: false,
        error: `Exec plugin "${this.manifest.name}" exited with code ${runResult.code}${safeErr ? `: ${safeErr}` : ''}`,
      };
    }

    let parsed: ExecPluginProtocolOutput | null = null;
    if (rawOut.startsWith('{') && rawOut.endsWith('}')) {
      try {
        parsed = JSON.parse(rawOut) as ExecPluginProtocolOutput;
      } catch {
        parsed = null;
      }
    }

    if (parsed) {
      const ok = parsed.ok !== undefined ? Boolean(parsed.ok) : runResult.code === 0;
      const safeError = parsed.error ? redactStr(String(parsed.error)) : safeErr || undefined;
      const safeDataStr =
        parsed.data !== undefined ? redactStr(JSON.stringify(parsed.data, null, 2)) : undefined;
      let safeData: unknown;
      if (safeDataStr !== undefined) {
        try {
          safeData = JSON.parse(safeDataStr);
        } catch {
          safeData = safeDataStr;
        }
      }
      const rawText =
        parsed.text !== undefined
          ? redactStr(String(parsed.text))
          : safeDataStr ?? '';
      return {
        ok,
        untrusted: parsed.untrusted !== false,
        data: safeData,
        text: runResult.truncated ? `${rawText}\n(truncated to 64KB)` : rawText,
        error: ok ? undefined : safeError ?? `Plugin returned ok=false`,
      };
    }

    // Plain-text stdout fallback
    const safeOut = redactStr(rawOut);
    if (runResult.code !== 0) {
      return {
        ok: false,
        error: `Exec plugin "${this.manifest.name}" exited with code ${runResult.code}: ${safeErr || safeOut}`,
      };
    }

    return {
      ok: true,
      untrusted: true,
      text: runResult.truncated ? `${safeOut}\n(truncated to 64KB)` : safeOut,
    };
  }
}
