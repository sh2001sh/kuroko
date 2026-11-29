import fs from 'node:fs';
import path from 'node:path';
import {
  evaluateUrlPolicy,
  loadConfig,
  loadPolicy,
  type KurokoPaths,
} from '@kuroko/core';
import { ConnectorRegistry } from '@kuroko/connectors';
import {
  listBundledNativePlugins,
  readBundledNativePluginYaml,
  type BundledNativePluginMeta,
} from '@kuroko/daemon';

export interface InstalledPluginReport {
  source: 'native' | 'file' | 'dir' | 'url';
  target: string;
  connectorName: string;
  kind: 'yaml-proxy' | 'exec';
  vaultKey?: string;
}

function matchBundledPlugin(query: string): BundledNativePluginMeta | null {
  const q = query.trim().toLowerCase();
  const catalog = listBundledNativePlugins();
  return (
    catalog.find((p) => p.id.toLowerCase() === q) ??
    catalog.find((p) => p.name.toLowerCase() === q) ??
    catalog.find((p) => p.id.toLowerCase() === `${q}-api`) ??
    catalog.find((p) => p.filename.toLowerCase() === q || p.filename.toLowerCase() === `${q}.yaml`) ??
    null
  );
}

export async function installPluginTarget(
  paths: KurokoPaths,
  target: string,
  options?: { cwd?: string; customFilename?: string },
): Promise<InstalledPluginReport[]> {
  const registry = new ConnectorRegistry(paths);
  const raw = target.trim();
  const cwd = options?.cwd ?? process.cwd();

  if (!raw) {
    throw new Error('Missing plugin target. Provide a native plugin ID, local .yaml/directory, or https:// URL.');
  }

  // 1. Install all bundled native plugins in one command
  if (raw.toLowerCase() === 'all') {
    const all = listBundledNativePlugins();
    if (all.length === 0) throw new Error('Bundled native plugin catalog is empty.');
    const installed: InstalledPluginReport[] = [];
    for (const meta of all) {
      const { content } = readBundledNativePluginYaml(meta.id);
      const saved = registry.saveYamlPlugin(meta.filename, content);
      installed.push({
        source: 'native',
        target: saved.filename,
        connectorName: saved.connectorName,
        kind: 'yaml-proxy',
        vaultKey: meta.vaultKey,
      });
    }
    return installed;
  }

  // 2. Remote URL import (HTTPS/HTTP with policy + anti-SSRF check)
  if (/^https?:\/\//i.test(raw)) {
    const parsedUrl = new URL(raw);
    const config = loadConfig(paths);
    const policy = loadPolicy(paths);
    if (!(config.permissions.mode === 'yolo' && config.permissions.yolo_bypass_policy)) {
      const decision = evaluateUrlPolicy(raw, policy);
      if (!decision.allowed) {
        throw new Error(`[BLOCKED_BY_POLICY] ${decision.blockedReason ?? 'Blocked plugin URL'}`);
      }
    }
    const resp = await fetch(raw, {
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
    if (!resp.ok) {
      throw new Error(`Failed to fetch plugin manifest (HTTP ${resp.status})`);
    }
    const text = await resp.text();
    if (text.length > 64 * 1024) {
      throw new Error('Remote plugin manifest exceeds 64KB size limit.');
    }
    const filename =
      options?.customFilename?.trim() ||
      parsedUrl.pathname.split('/').filter(Boolean).pop() ||
      'imported-plugin.yaml';
    const saved = registry.saveYamlPlugin(filename, text);
    return [
      {
        source: 'url',
        target: saved.filename,
        connectorName: saved.connectorName,
        kind: 'yaml-proxy',
      },
    ];
  }

  // 3. Local file or directory path (YAML proxy OR kuroko-exec-v1 directory bundle)
  const localPath = path.resolve(cwd, raw);
  if (fs.existsSync(localPath)) {
    const stat = fs.statSync(localPath);
    if (stat.isDirectory()) {
      const saved = registry.savePluginDir(localPath, options?.customFilename);
      return [
        {
          source: 'dir',
          target: `${saved.dirName}/manifest.yaml`,
          connectorName: saved.connectorName,
          kind: saved.kind,
        },
      ];
    }
    if (stat.isFile()) {
      const content = fs.readFileSync(localPath, 'utf8');
      const filename = options?.customFilename?.trim() || path.basename(localPath);
      const saved = registry.saveYamlPlugin(filename, content);
      return [
        {
          source: 'file',
          target: saved.filename,
          connectorName: saved.connectorName,
          kind: 'yaml-proxy',
        },
      ];
    }
  }

  // 4. Bundled native plugin catalog lookup (supports exact id e.g. "github-api" or shorthand "github")
  const matched = matchBundledPlugin(raw);
  if (matched) {
    const { content } = readBundledNativePluginYaml(matched.id);
    const saved = registry.saveYamlPlugin(options?.customFilename?.trim() || matched.filename, content);
    return [
      {
        source: 'native',
        target: saved.filename,
        connectorName: saved.connectorName,
        kind: 'yaml-proxy',
        vaultKey: matched.vaultKey,
      },
    ];
  }

  const available = listBundledNativePlugins()
    .map((p) => p.id)
    .join(', ');
  throw new Error(
    `Plugin "${raw}" not found as a local path or bundled native plugin.\nAvailable native plugins: ${available || '(none)'}`,
  );
}
