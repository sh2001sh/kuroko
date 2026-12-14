import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import type { KurokoPaths } from '@kuroko/core';
import type { ConnectorRegistry } from '@kuroko/connectors';

export interface CapturedApiExchange {
  method: string;
  url: string;
  origin: string;
  pathname: string;
  queryKeys: string[];
  requestBodyKeys: string[];
  authStyle: 'bearer' | 'header' | 'none';
  authHeaderName?: string;
  status: number;
  mimeType?: string;
  ts: string;
}

export interface DistilledMacroStep {
  op: string;
  [key: string]: unknown;
}

export interface DistillDraftMeta {
  name: string;
  kind: 'api' | 'macro';
  origin?: string;
  summary: string;
  actionCount: number;
  createdByAgent: string;
  createdAt: string;
  filePath: string;
}

export interface DistilledMacroDefinition {
  version: 1;
  name: string;
  summary: string;
  origin?: string;
  createdByAgent: string;
  createdAt: string;
  variables: string[];
  steps: DistilledMacroStep[];
}

function normalizeDistillName(raw: string): string {
  const clean = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!clean || clean.length > 48) {
    throw new Error(`Invalid distill name "${raw}". Use 1-48 lowercase letters, digits, hyphens, or underscores.`);
  }
  return clean;
}

/**
 * Replaces dynamic numeric IDs and UUIDs in REST paths with parameterized placeholders (`{id}`).
 */
export function parameterizeRestPath(pathname: string): { template: string; pathParams: string[] } {
  const pathParams: string[] = [];
  let idCounter = 0;
  const segments = pathname.split('/').map((seg) => {
    if (!seg) return seg;
    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg);
    const isNumeric = /^\d{2,}$/.test(seg);
    const isOpaqueId = /^[a-z]{2,5}_[a-zA-Z0-9]{10,}$/.test(seg);
    if (isUuid || isNumeric || isOpaqueId) {
      idCounter++;
      const pName = idCounter === 1 ? 'id' : `id_${idCounter}`;
      pathParams.push(pName);
      return `{${pName}}`;
    }
    return seg;
  });
  return { template: segments.join('/') || '/', pathParams };
}

function inferActionName(method: string, templatePath: string, usedNames: Set<string>): string {
  const parts = templatePath
    .split('/')
    .filter((s) => s && !s.startsWith('{') && !/^v\d+$/i.test(s) && s.toLowerCase() !== 'api');
  const tail = parts.slice(-2).join('-').toLowerCase().replace(/[^a-z0-9-]/g, '-') || 'root';
  const verb =
    method === 'GET'
      ? 'get'
      : method === 'POST'
        ? 'create'
        : method === 'PUT' || method === 'PATCH'
          ? 'update'
          : method === 'DELETE'
            ? 'delete'
            : method.toLowerCase();
  let candidate = `${verb}-${tail}`.replace(/-+/g, '-').slice(0, 40);
  let suffix = 2;
  while (usedNames.has(candidate)) {
    candidate = `${verb}-${tail}-${suffix++}`;
  }
  usedNames.add(candidate);
  return candidate;
}

/**
 * Distills captured same-origin XHR/Fetch JSON traffic into a zero-plaintext declarative YAML
 * API proxy draft (replacing real auth tokens/headers with vault://<KEY> references).
 */
export function synthesizeYamlApiDraft(options: {
  name: string;
  exchanges: CapturedApiExchange[];
  agentId: string;
}): { yamlText: string; origin: string; actionCount: number; vaultKey?: string } {
  const connectorName = normalizeDistillName(options.name);
  const valid = options.exchanges.filter(
    (e) =>
      e.status >= 200 &&
      e.status < 400 &&
      (!e.mimeType || e.mimeType.includes('json') || e.mimeType.includes('text/plain')),
  );
  if (valid.length === 0) {
    throw new Error(
      'No successful JSON API exchanges were captured during this distill recording. Interact with the page before calling distill stop.',
    );
  }

  // Pick the most frequent origin as pinned base_url
  const originCounts = new Map<string, number>();
  for (const e of valid) {
    originCounts.set(e.origin, (originCounts.get(e.origin) ?? 0) + 1);
  }
  const primaryOrigin = Array.from(originCounts.entries()).sort((a, b) => b[1] - a[1])[0]![0];
  const scoped = valid.filter((e) => e.origin === primaryOrigin);

  // Determine auth style without ever storing plaintext credentials
  const withBearer = scoped.find((e) => e.authStyle === 'bearer');
  const withHeader = scoped.find((e) => e.authStyle === 'header' && e.authHeaderName);
  const envKey = `${connectorName.replace(/-/g, '_').toUpperCase()}_API_KEY`;

  let authObj: Record<string, string> = { type: 'none' };
  let vaultKey: string | undefined;
  if (withBearer) {
    authObj = { type: 'bearer', vault_key: envKey };
    vaultKey = envKey;
  } else if (withHeader) {
    authObj = { type: 'header', header_name: withHeader.authHeaderName!, vault_key: envKey };
    vaultKey = envKey;
  }

  // Deduplicate by (method, parameterized path)
  const grouped = new Map<
    string,
    {
      method: string;
      template: string;
      pathParams: string[];
      queryKeys: Set<string>;
      bodyKeys: Set<string>;
    }
  >();

  for (const e of scoped) {
    const { template, pathParams } = parameterizeRestPath(e.pathname);
    const key = `${e.method.toUpperCase()} ${template}`;
    const existing = grouped.get(key) ?? {
      method: e.method.toUpperCase(),
      template,
      pathParams,
      queryKeys: new Set<string>(),
      bodyKeys: new Set<string>(),
    };
    for (const qk of e.queryKeys) existing.queryKeys.add(qk);
    for (const bk of e.requestBodyKeys) existing.bodyKeys.add(bk);
    grouped.set(key, existing);
  }

  const usedNames = new Set<string>();
  const actions = Array.from(grouped.values())
    .slice(0, 20)
    .map((g) => {
      const actionName = inferActionName(g.method, g.template, usedNames);
      const params: Array<{ name: string; in: string; required: boolean; description: string }> = [];
      for (const p of g.pathParams) {
        params.push({ name: p, in: 'path', required: true, description: `Path parameter ${p}` });
      }
      for (const q of g.queryKeys) {
        params.push({ name: q, in: 'query', required: false, description: `Query parameter ${q}` });
      }
      if (g.method !== 'GET') {
        for (const b of g.bodyKeys) {
          params.push({ name: b, in: 'body', required: false, description: `JSON body field ${b}` });
        }
      }
      return {
        name: actionName,
        risk: g.method === 'GET' ? 'read' : 'act',
        method: g.method,
        path: g.template,
        summary: `Distilled ${g.method} ${g.template} (from agent ${options.agentId})`,
        params,
      };
    });

  const manifest = {
    name: connectorName,
    version: '1.0.0',
    summary: `Auto-distilled zero-plaintext API proxy for ${primaryOrigin} (review before installing)`,
    base_url: primaryOrigin,
    auth: authObj,
    actions,
  };

  return {
    yamlText: `# Distilled by kuroko v1.0.0 (agent=${options.agentId})\n${YAML.stringify(manifest)}`,
    origin: primaryOrigin,
    actionCount: actions.length,
    vaultKey,
  };
}

/**
 * Persists and reviews distilled YAML API plugin drafts (requiring human approval before
 * promotion into `~/.kuroko/plugins/`) and deterministic replay Macros (`~/.kuroko/macros/`).
 */
export class DistillStore {
  constructor(private readonly paths: KurokoPaths) {}

  saveApiDraft(options: {
    name: string;
    yamlText: string;
    origin: string;
    actionCount: number;
    agentId: string;
  }): DistillDraftMeta {
    const clean = normalizeDistillName(options.name);
    fs.mkdirSync(this.paths.distillDraftsDir, { recursive: true, mode: 0o700 });
    const yamlFile = path.join(this.paths.distillDraftsDir, `${clean}.yaml`);
    const metaFile = path.join(this.paths.distillDraftsDir, `${clean}.meta.json`);
    const meta: DistillDraftMeta = {
      name: clean,
      kind: 'api',
      origin: options.origin,
      summary: `API proxy draft for ${options.origin} (${options.actionCount} actions)`,
      actionCount: options.actionCount,
      createdByAgent: options.agentId,
      createdAt: new Date().toISOString(),
      filePath: yamlFile,
    };
    fs.writeFileSync(yamlFile, options.yamlText, { encoding: 'utf8', mode: 0o600 });
    fs.writeFileSync(metaFile, JSON.stringify(meta, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
    return meta;
  }

  listDrafts(): DistillDraftMeta[] {
    if (!fs.existsSync(this.paths.distillDraftsDir)) return [];
    const results: DistillDraftMeta[] = [];
    for (const entry of fs.readdirSync(this.paths.distillDraftsDir)) {
      if (!entry.endsWith('.meta.json')) continue;
      try {
        const meta = JSON.parse(
          fs.readFileSync(path.join(this.paths.distillDraftsDir, entry), 'utf8'),
        ) as DistillDraftMeta;
        if (fs.existsSync(meta.filePath)) {
          results.push(meta);
        }
      } catch {
        // ignore malformed draft meta
      }
    }
    return results.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  readDraft(name: string): { meta: DistillDraftMeta; content: string } {
    const clean = normalizeDistillName(name);
    const metaFile = path.join(this.paths.distillDraftsDir, `${clean}.meta.json`);
    const yamlFile = path.join(this.paths.distillDraftsDir, `${clean}.yaml`);
    if (!fs.existsSync(yamlFile) || !fs.existsSync(metaFile)) {
      throw new Error(`Distill draft "${clean}" not found.`);
    }
    const meta = JSON.parse(fs.readFileSync(metaFile, 'utf8')) as DistillDraftMeta;
    const content = fs.readFileSync(yamlFile, 'utf8');
    return { meta, content };
  }

  approveApiDraft(
    name: string,
    connectors: ConnectorRegistry,
    overrideYaml?: string,
  ): { filename: string; connectorName: string } {
    const { meta, content } = this.readDraft(name);
    const finalYaml = overrideYaml ?? content;
    const saved = connectors.saveYamlPlugin(`${meta.name}.yaml`, finalYaml);
    this.discardDraft(meta.name);
    return saved;
  }

  discardDraft(name: string): boolean {
    const clean = normalizeDistillName(name);
    const yamlFile = path.join(this.paths.distillDraftsDir, `${clean}.yaml`);
    const metaFile = path.join(this.paths.distillDraftsDir, `${clean}.meta.json`);
    let removed = false;
    if (fs.existsSync(yamlFile)) {
      fs.unlinkSync(yamlFile);
      removed = true;
    }
    if (fs.existsSync(metaFile)) {
      fs.unlinkSync(metaFile);
      removed = true;
    }
    return removed;
  }

  saveMacro(def: Omit<DistilledMacroDefinition, 'version' | 'createdAt'>): DistilledMacroDefinition {
    const clean = normalizeDistillName(def.name);
    fs.mkdirSync(this.paths.macrosDir, { recursive: true, mode: 0o700 });
    const full: DistilledMacroDefinition = {
      version: 1,
      ...def,
      name: clean,
      createdAt: new Date().toISOString(),
    };
    const filePath = path.join(this.paths.macrosDir, `${clean}.json`);
    fs.writeFileSync(filePath, JSON.stringify(full, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
    return full;
  }

  listMacros(): Array<{ name: string; summary: string; stepCount: number; origin?: string; createdAt: string }> {
    if (!fs.existsSync(this.paths.macrosDir)) return [];
    const out: Array<{ name: string; summary: string; stepCount: number; origin?: string; createdAt: string }> = [];
    for (const f of fs.readdirSync(this.paths.macrosDir)) {
      if (!f.endsWith('.json')) continue;
      try {
        const parsed = JSON.parse(
          fs.readFileSync(path.join(this.paths.macrosDir, f), 'utf8'),
        ) as DistilledMacroDefinition;
        out.push({
          name: parsed.name,
          summary: parsed.summary,
          stepCount: parsed.steps.length,
          origin: parsed.origin,
          createdAt: parsed.createdAt,
        });
      } catch {
        // ignore invalid macro
      }
    }
    return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  readMacro(name: string): DistilledMacroDefinition {
    const clean = normalizeDistillName(name);
    const filePath = path.join(this.paths.macrosDir, `${clean}.json`);
    if (!fs.existsSync(filePath)) {
      throw new Error(`Distilled macro "${clean}" not found.`);
    }
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as DistilledMacroDefinition;
  }

  deleteMacro(name: string): boolean {
    const clean = normalizeDistillName(name);
    const filePath = path.join(this.paths.macrosDir, `${clean}.json`);
    if (!fs.existsSync(filePath)) return false;
    fs.unlinkSync(filePath);
    return true;
  }
}

/**
 * Interpolates `{{varName}}` placeholders inside macro step strings using caller-provided `--vars`.
 */
export function instantiateMacroSteps(
  steps: DistilledMacroStep[],
  vars: Record<string, string>,
): DistilledMacroStep[] {
  const replaceStr = (s: string): string =>
    s.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_m, k: string) =>
      Object.prototype.hasOwnProperty.call(vars, k) ? vars[k]! : _m,
    );

  const walk = (val: unknown): unknown => {
    if (typeof val === 'string') return replaceStr(val);
    if (Array.isArray(val)) return val.map(walk);
    if (val && typeof val === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        out[k] = walk(v);
      }
      return out;
    }
    return val;
  };

  return steps.map((s) => walk(s) as DistilledMacroStep);
}
