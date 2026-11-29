import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import type { KurokoPaths } from '@kuroko/core';
import { ExecutablePluginConnector, isExecPluginManifest } from './exec-plugin.js';
import { MailOtpConnector } from './mail-otp.js';
import type { Connector, ConnectorDescriptor } from './types.js';
import { DeclarativeYamlProxyConnector, isYamlProxyManifest } from './yaml-proxy.js';

export class ConnectorRegistry {
  private readonly builtins = new Map<string, Connector>();

  constructor(private readonly paths: KurokoPaths) {
    this.register(new MailOtpConnector());
  }

  register(connector: Connector): void {
    this.builtins.set(connector.descriptor.name, connector);
  }

  private loadManifestFile(filePath: string): Connector | null {
    try {
      const parsed = YAML.parse(fs.readFileSync(filePath, 'utf8')) as unknown;
      if (isExecPluginManifest(parsed)) {
        return new ExecutablePluginConnector(parsed, path.dirname(filePath), this.paths.pluginsDir);
      }
      if (isYamlProxyManifest(parsed)) {
        return new DeclarativeYamlProxyConnector(parsed);
      }
    } catch {
      // Ignore malformed user plugin manifests
    }
    return null;
  }

  private loadPluginConnectors(): Connector[] {
    if (!fs.existsSync(this.paths.pluginsDir)) return [];
    const loaded: Connector[] = [];

    for (const entry of fs.readdirSync(this.paths.pluginsDir, { withFileTypes: true })) {
      const fullPath = path.join(this.paths.pluginsDir, entry.name);
      if (entry.isFile() && /\.(yaml|yml)$/i.test(entry.name)) {
        const conn = this.loadManifestFile(fullPath);
        if (conn) loaded.push(conn);
      } else if (entry.isDirectory()) {
        for (const manifestName of ['manifest.yaml', 'manifest.yml', 'plugin.yaml', 'plugin.yml']) {
          const candidate = path.join(fullPath, manifestName);
          if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
            const conn = this.loadManifestFile(candidate);
            if (conn) loaded.push(conn);
            break;
          }
        }
      }
    }

    return loaded;
  }

  private allConnectors(): Connector[] {
    return [...Array.from(this.builtins.values()), ...this.loadPluginConnectors()];
  }

  catalog(): Array<{ name: string; summary: string; actions: string[]; enabled: boolean }> {
    return this.allConnectors()
      .map((c) => c.descriptor)
      .filter((d) => d.enabled)
      .map((d) => ({
        name: d.name,
        summary: d.summary,
        actions: d.actions.map((a) => `${a.name} (${a.risk})`),
        enabled: d.enabled,
      }));
  }

  spec(name: string): ConnectorDescriptor | null {
    return this.getConnector(name)?.descriptor ?? null;
  }

  getConnector(name: string): Connector | null {
    const builtin = this.builtins.get(name);
    if (builtin) return builtin;
    return this.loadPluginConnectors().find((c) => c.descriptor.name === name) ?? null;
  }

  getActionRisk(connectorName: string, actionName: string): 'read' | 'act' | null {
    const connector = this.getConnector(connectorName);
    if (!connector) return null;
    const action = connector.descriptor.actions.find((a) => a.name === actionName);
    return action ? action.risk : null;
  }

  listPluginFiles(): Array<{
    filename: string;
    kind: 'yaml-proxy' | 'exec' | 'invalid';
    connectorName?: string;
    vaultKey?: string;
    baseUrl?: string;
    editable: boolean;
  }> {
    if (!fs.existsSync(this.paths.pluginsDir)) return [];
    const results: Array<{
      filename: string;
      kind: 'yaml-proxy' | 'exec' | 'invalid';
      connectorName?: string;
      vaultKey?: string;
      baseUrl?: string;
      editable: boolean;
    }> = [];

    for (const entry of fs.readdirSync(this.paths.pluginsDir, { withFileTypes: true })) {
      const fullPath = path.join(this.paths.pluginsDir, entry.name);
      if (entry.isFile() && /\.(yaml|yml)$/i.test(entry.name)) {
        try {
          const parsed = YAML.parse(fs.readFileSync(fullPath, 'utf8')) as unknown;
          if (isExecPluginManifest(parsed)) {
            results.push({
              filename: entry.name,
              kind: 'exec',
              connectorName: parsed.name,
              vaultKey: parsed.vault_keys?.[0],
              editable: true,
            });
          } else if (isYamlProxyManifest(parsed)) {
            results.push({
              filename: entry.name,
              kind: 'yaml-proxy',
              connectorName: parsed.name,
              vaultKey: parsed.auth?.vault_key,
              baseUrl: parsed.base_url,
              editable: true,
            });
          } else {
            results.push({ filename: entry.name, kind: 'invalid', editable: true });
          }
        } catch {
          results.push({ filename: entry.name, kind: 'invalid', editable: true });
        }
      } else if (entry.isDirectory()) {
        for (const manifestName of ['manifest.yaml', 'manifest.yml', 'plugin.yaml', 'plugin.yml']) {
          const candidate = path.join(fullPath, manifestName);
          if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
            const conn = this.loadManifestFile(candidate);
            results.push({
              filename: `${entry.name}/${manifestName}`,
              kind: conn ? 'exec' : 'invalid',
              connectorName: conn?.descriptor.name,
              editable: false,
            });
            break;
          }
        }
      }
    }

    return results.sort((a, b) => a.filename.localeCompare(b.filename));
  }

  private resolveSafeYamlPluginPath(filename: string): { cleanName: string; fullPath: string } {
    const base = filename.trim().replace(/\\/g, '/').replace(/^\/+/, '');
    const withExt = /\.(yaml|yml)$/i.test(base) ? base : `${base}.yaml`;
    if (!withExt || withExt.includes('/') || withExt.includes('..') || !/^[a-zA-Z0-9._-]+\.(yaml|yml)$/i.test(withExt)) {
      throw new Error(`Invalid plugin filename "${filename}". Expected e.g. "my-api.yaml".`);
    }
    const resolved = path.resolve(this.paths.pluginsDir, withExt);
    if (!resolved.startsWith(path.resolve(this.paths.pluginsDir) + path.sep)) {
      throw new Error(`Path traversal rejected for plugin "${filename}".`);
    }
    return { cleanName: withExt, fullPath: resolved };
  }

  readPluginYaml(filename: string): { filename: string; content: string } {
    const { cleanName, fullPath } = this.resolveSafeYamlPluginPath(filename);
    if (!fs.existsSync(fullPath)) {
      throw new Error(`Plugin file not found: "${cleanName}"`);
    }
    return { filename: cleanName, content: fs.readFileSync(fullPath, 'utf8') };
  }

  saveYamlPlugin(filename: string, content: string): { filename: string; connectorName: string } {
    const { cleanName, fullPath } = this.resolveSafeYamlPluginPath(filename);
    let parsed: unknown;
    try {
      parsed = YAML.parse(content);
    } catch (err) {
      throw new Error(`Invalid YAML syntax: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!isYamlProxyManifest(parsed)) {
      throw new Error(
        'Invalid declarative YAML API plugin manifest. Required fields: name, base_url, actions[] (with name, risk: read|act, method, path).',
      );
    }
    if (this.builtins.has(parsed.name)) {
      throw new Error(`Cannot override built-in connector name "${parsed.name}".`);
    }
    fs.mkdirSync(this.paths.pluginsDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(fullPath, content, { encoding: 'utf8', mode: 0o600 });
    return { filename: cleanName, connectorName: parsed.name };
  }

  deleteYamlPlugin(filename: string): { filename: string; deleted: boolean } {
    const { cleanName, fullPath } = this.resolveSafeYamlPluginPath(filename);
    if (!fs.existsSync(fullPath)) return { filename: cleanName, deleted: false };
    fs.unlinkSync(fullPath);
    return { filename: cleanName, deleted: true };
  }

  private resolveSafeDirName(rawName: string): { cleanDir: string; fullPath: string } {
    const cleanDir = rawName.trim().toLowerCase().replace(/[^a-z0-9._-]/g, '-').replace(/^-+|-+$/g, '');
    if (!cleanDir || cleanDir.includes('..') || cleanDir.includes('/')) {
      throw new Error(`Invalid plugin directory name "${rawName}".`);
    }
    const resolved = path.resolve(this.paths.pluginsDir, cleanDir);
    if (!resolved.startsWith(path.resolve(this.paths.pluginsDir) + path.sep)) {
      throw new Error(`Path traversal rejected for plugin directory "${rawName}".`);
    }
    return { cleanDir, fullPath: resolved };
  }

  savePluginDir(
    sourceDir: string,
    targetDirName?: string,
  ): { dirName: string; connectorName: string; kind: 'exec' | 'yaml-proxy' } {
    const resolvedSrc = path.resolve(sourceDir);
    if (!fs.existsSync(resolvedSrc) || !fs.statSync(resolvedSrc).isDirectory()) {
      throw new Error(`Plugin directory not found: "${sourceDir}"`);
    }
    let manifestPath: string | null = null;
    for (const candidate of ['manifest.yaml', 'manifest.yml', 'plugin.yaml', 'plugin.yml']) {
      const p = path.join(resolvedSrc, candidate);
      if (fs.existsSync(p) && fs.statSync(p).isFile()) {
        manifestPath = p;
        break;
      }
    }
    if (!manifestPath) {
      throw new Error(
        `No manifest.yaml / plugin.yaml found inside "${sourceDir}". Expected a kuroko-exec-v1 or YAML proxy manifest.`,
      );
    }
    const parsed = YAML.parse(fs.readFileSync(manifestPath, 'utf8')) as unknown;
    let connectorName = '';
    let kind: 'exec' | 'yaml-proxy';
    if (isExecPluginManifest(parsed)) {
      connectorName = parsed.name;
      kind = 'exec';
    } else if (isYamlProxyManifest(parsed)) {
      connectorName = parsed.name;
      kind = 'yaml-proxy';
    } else {
      throw new Error('Manifest inside directory is neither a valid kuroko-exec-v1 nor YAML API proxy plugin.');
    }
    if (this.builtins.has(connectorName)) {
      throw new Error(`Cannot override built-in connector name "${connectorName}".`);
    }

    const { cleanDir, fullPath } = this.resolveSafeDirName(targetDirName || connectorName);
    fs.mkdirSync(this.paths.pluginsDir, { recursive: true, mode: 0o700 });
    fs.rmSync(fullPath, { recursive: true, force: true });

    const copySafe = (src: string, dst: string): void => {
      fs.mkdirSync(dst, { recursive: true, mode: 0o700 });
      for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
        if (entry.isSymbolicLink()) continue; // refuse symlinks to prevent path escape
        const s = path.join(src, entry.name);
        const d = path.join(dst, entry.name);
        if (entry.isDirectory()) {
          if (entry.name === 'node_modules' || entry.name === '.git') continue;
          copySafe(s, d);
        } else if (entry.isFile()) {
          fs.copyFileSync(s, d);
        }
      }
    };
    copySafe(resolvedSrc, fullPath);

    return { dirName: cleanDir, connectorName, kind };
  }

  scaffoldPlugin(
    rawName: string,
    kind: 'yaml' | 'exec' = 'yaml',
  ): { filePath: string; connectorName: string; kind: 'yaml-proxy' | 'exec' } {
    const connectorName = rawName
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .replace(/^-+|-+$/g, '');
    if (!connectorName) {
      throw new Error(`Invalid plugin name "${rawName}". Use lowercase letters, digits, and hyphens.`);
    }
    if (this.builtins.has(connectorName)) {
      throw new Error(`Cannot scaffold built-in connector name "${connectorName}".`);
    }

    const envKey = `${connectorName.replace(/-/g, '_').toUpperCase()}_API_KEY`;
    fs.mkdirSync(this.paths.pluginsDir, { recursive: true, mode: 0o700 });

    if (kind === 'yaml') {
      const yaml = `name: ${connectorName}
version: 0.1.0
summary: Zero-plaintext API proxy for ${connectorName}
base_url: https://api.example.com
auth:
  type: bearer
  vault_key: ${envKey}
actions:
  - name: status
    risk: read
    method: GET
    path: /v1/status
    summary: Check service status
    params: []
  - name: trigger
    risk: act
    method: POST
    path: /v1/trigger
    summary: Trigger a write action
    params:
      - name: payload
        in: body
        required: true
`;
      const saved = this.saveYamlPlugin(`${connectorName}.yaml`, yaml);
      return {
        filePath: path.join(this.paths.pluginsDir, saved.filename),
        connectorName: saved.connectorName,
        kind: 'yaml-proxy',
      };
    }

    const { fullPath } = this.resolveSafeDirName(connectorName);
    fs.mkdirSync(fullPath, { recursive: true, mode: 0o700 });
    const manifestYaml = `type: exec
name: ${connectorName}
version: 0.1.0
summary: Executable kuroko-exec-v1 plugin (${connectorName}) with scoped secret injection
command:
  - $NODE
  - ./handler.mjs
timeout_ms: 15000
vault_keys:
  - ${envKey}
actions:
  - name: ping
    risk: read
    summary: Verify plugin runtime and Vault key presence without leaking plaintext
    params: []
  - name: run-task
    risk: act
    summary: Execute custom logic using Vault secret inside isolated child process
    params:
      - name: target
        required: true
        description: Target identifier
`;
    const handlerJs = `#!/usr/bin/env node
// kuroko-exec-v1 handler: reads JSON { action, params, secrets } from stdin, writes JSON { ok, text, data } to stdout.
// Never echo raw secret values — kuroko also redacts stdout automatically.
let raw = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { raw += c; });
process.stdin.on('end', () => {
  try {
    const req = JSON.parse(raw || '{}');
    const hasSecret = Boolean(req.secrets && req.secrets[${JSON.stringify(envKey)}]);
    if (req.action === 'ping') {
      process.stdout.write(JSON.stringify({
        ok: true,
        text: '${connectorName} ready (secret_loaded=' + hasSecret + ')',
        data: { plugin: '${connectorName}', secretLoaded: hasSecret },
      }));
      return;
    }
    if (req.action === 'run-task') {
      process.stdout.write(JSON.stringify({
        ok: true,
        text: 'Executed run-task for target=' + String(req.params?.target ?? ''),
        data: { target: req.params?.target ?? null, secretLoaded: hasSecret },
      }));
      return;
    }
    process.stdout.write(JSON.stringify({ ok: false, error: 'Unknown action: ' + String(req.action) }));
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
  }
});
`;
    const manifestPath = path.join(fullPath, 'manifest.yaml');
    fs.writeFileSync(manifestPath, manifestYaml, { encoding: 'utf8', mode: 0o600 });
    fs.writeFileSync(path.join(fullPath, 'handler.mjs'), handlerJs, { encoding: 'utf8', mode: 0o700 });
    return { filePath: manifestPath, connectorName, kind: 'exec' };
  }

  removePlugin(nameOrFile: string): { target: string; deleted: boolean } {
    const q = nameOrFile.trim();
    const files = this.listPluginFiles();
    const match = files.find(
      (f) =>
        f.filename === q ||
        f.filename === `${q}.yaml` ||
        f.filename === `${q}.yml` ||
        f.connectorName === q ||
        f.filename.startsWith(`${q}/`),
    );
    if (!match) {
      return { target: q, deleted: false };
    }
    if (match.filename.includes('/')) {
      const dirName = match.filename.split('/')[0]!;
      const { fullPath } = this.resolveSafeDirName(dirName);
      if (fs.existsSync(fullPath)) {
        fs.rmSync(fullPath, { recursive: true, force: true });
        return { target: dirName, deleted: true };
      }
      return { target: dirName, deleted: false };
    }
    const del = this.deleteYamlPlugin(match.filename);
    return { target: del.filename, deleted: del.deleted };
  }
}
