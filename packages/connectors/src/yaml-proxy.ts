import { evaluateUrlPolicy, SecretRedactor } from '@kuroko/core';
import type {
  Connector,
  ConnectorContext,
  ConnectorDescriptor,
  ConnectorExecutionResult,
  ConnectorParamSpec,
} from './types.js';

export interface YamlActionParamManifest extends ConnectorParamSpec {
  in?: 'path' | 'query' | 'body' | 'header';
}

export interface YamlActionManifest {
  name: string;
  risk: 'read' | 'act';
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  summary: string;
  headers?: Record<string, string>;
  params?: YamlActionParamManifest[];
}

export interface YamlProxyManifest {
  name: string;
  version?: string;
  summary?: string;
  enabled?: boolean;
  base_url: string;
  auth?: {
    type: 'bearer' | 'header' | 'none';
    vault_key?: string;
    header_name?: string;
    prefix?: string;
  };
  actions: YamlActionManifest[];
}

const MAX_RESPONSE_BYTES = 64 * 1024;

export function isYamlProxyManifest(raw: unknown): raw is YamlProxyManifest {
  if (!raw || typeof raw !== 'object') return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.name === 'string' &&
    typeof obj.base_url === 'string' &&
    Array.isArray(obj.actions)
  );
}

/**
 * Zero-plaintext declarative outbound HTTP API proxy connector.
 * - Pins all outbound traffic strictly to `manifest.base_url` origin (defeats exfiltration redirects)
 * - Injects Vault secrets directly in-memory without exposing them to CLI or model context
 * - Redacts responses via SecretRedactor (including known injected secret variants)
 */
export class DeclarativeYamlProxyConnector implements Connector {
  readonly descriptor: ConnectorDescriptor;

  constructor(private readonly manifest: YamlProxyManifest) {
    this.descriptor = {
      name: manifest.name,
      version: manifest.version ?? '0.1.0',
      summary: manifest.summary ?? `Declarative API proxy (${manifest.base_url})`,
      enabled: manifest.enabled ?? true,
      actions: manifest.actions.map((a) => ({
        name: a.name,
        risk: a.risk === 'read' ? 'read' : 'act',
        summary: `[${a.method} ${a.path}] ${a.summary}`,
        params: (a.params ?? []).map((p) => ({
          name: p.name,
          required: Boolean(p.required),
          description: p.description ?? '',
        })),
      })),
    };
  }

  getActionRisk(actionName: string): 'read' | 'act' | null {
    const act = this.manifest.actions.find((a) => a.name === actionName);
    if (!act) return null;
    return act.risk === 'read' ? 'read' : 'act';
  }

  async execute(
    actionName: string,
    params: Record<string, unknown>,
    ctx: ConnectorContext,
  ): Promise<ConnectorExecutionResult> {
    const action = this.manifest.actions.find((a) => a.name === actionName);
    if (!action) {
      return { ok: false, error: `Unknown action "${actionName}" on connector "${this.manifest.name}"` };
    }

    let baseUrl: URL;
    try {
      baseUrl = new URL(this.manifest.base_url);
    } catch {
      return { ok: false, error: `Invalid base_url in connector "${this.manifest.name}"` };
    }

    // Validate required params & route them to path / query / header / body
    let resolvedPath = action.path;
    const queryParams = new URLSearchParams();
    const extraHeaders: Record<string, string> = { ...(action.headers ?? {}) };
    const bodyObj: Record<string, unknown> = {};

    for (const p of action.params ?? []) {
      const val = params[p.name];
      if (val === undefined || val === null || val === '') {
        if (p.required) {
          return { ok: false, error: `Missing required parameter "--${p.name}" for ${this.manifest.name}.${actionName}` };
        }
        continue;
      }

      const loc = p.in ?? (resolvedPath.includes(`{${p.name}}`) ? 'path' : action.method === 'GET' ? 'query' : 'body');
      if (loc === 'path') {
        const str = String(val);
        if (str.includes('..') || str.includes('/') || str.includes('\\')) {
          return { ok: false, error: `Invalid path parameter "${p.name}": slashes and ".." are disallowed` };
        }
        resolvedPath = resolvedPath.replaceAll(`{${p.name}}`, encodeURIComponent(str));
      } else if (loc === 'query') {
        queryParams.set(p.name, String(val));
      } else if (loc === 'header') {
        const headerVal = String(val);
        const lowerHeaderName = p.name.trim().toLowerCase();
        if (
          lowerHeaderName === 'authorization' ||
          lowerHeaderName === 'proxy-authorization' ||
          lowerHeaderName === 'host' ||
          lowerHeaderName === 'cookie' ||
          lowerHeaderName === 'content-length'
        ) {
          return {
            ok: false,
            error: `Header parameter "${p.name}" is forbidden to prevent auth/host override`,
          };
        }
        if (/[\r\n\0]/.test(headerVal)) {
          return {
            ok: false,
            error: `Invalid header parameter "${p.name}": control characters CR/LF/NUL are disallowed`,
          };
        }
        extraHeaders[p.name] = headerVal;
      } else {
        bodyObj[p.name] = val;
      }
    }

    // Enforce origin pinning against base_url (prevents path-override SSRF/exfiltration)
    const normalizedRel = resolvedPath.startsWith('/') ? resolvedPath : `/${resolvedPath}`;
    const targetUrl = new URL(normalizedRel, baseUrl);
    if (targetUrl.origin !== baseUrl.origin) {
      return {
        ok: false,
        error: `Origin escape rejected: resolved URL origin "${targetUrl.origin}" does not match pinned base_url "${baseUrl.origin}"`,
      };
    }
    for (const [k, v] of queryParams.entries()) {
      targetUrl.searchParams.set(k, v);
    }

    // Validate outbound target URL against policy.yaml
    const policyDecision = evaluateUrlPolicy(targetUrl.toString(), ctx.policy);
    if (!policyDecision.allowed) {
      return {
        ok: false,
        error: policyDecision.blockedReason ?? 'Blocked by policy.yaml',
      };
    }

    // Inject Vault credential strictly in memory
    const knownSecrets: string[] = [];
    const auth = this.manifest.auth;
    if (auth && auth.type !== 'none') {
      if (!auth.vault_key) {
        return { ok: false, error: `Connector "${this.manifest.name}" auth requires vault_key` };
      }
      const secret = await ctx.vault.getSecretInternal(auth.vault_key);
      if (!secret) {
        return {
          ok: false,
          error: `Required secret "vault://${auth.vault_key}" not found for connector "${this.manifest.name}"`,
        };
      }
      knownSecrets.push(secret);
      if (auth.type === 'bearer') {
        extraHeaders['Authorization'] = `Bearer ${secret}`;
      } else if (auth.type === 'header') {
        const hName = auth.header_name || 'X-API-Key';
        extraHeaders[hName] = `${auth.prefix ?? ''}${secret}`;
      }
    }

    const hasBody = action.method !== 'GET' && Object.keys(bodyObj).length > 0;
    if (hasBody && !extraHeaders['Content-Type']) {
      extraHeaders['Content-Type'] = 'application/json';
    }

    // Disable automatic cross-origin redirects so credentials are never forwarded elsewhere
    const res = await fetch(targetUrl, {
      method: action.method,
      headers: extraHeaders,
      body: hasBody ? JSON.stringify(bodyObj) : undefined,
      redirect: 'manual',
      signal: AbortSignal.timeout(30_000),
    });

    if (res.status >= 300 && res.status < 400) {
      return {
        ok: false,
        error: `Outbound API proxy blocked HTTP ${res.status} redirect to prevent credential forwarding.`,
      };
    }

    const rawBytes = Buffer.from(await res.arrayBuffer());
    const truncated = rawBytes.length > MAX_RESPONSE_BYTES;
    const rawText = rawBytes.subarray(0, MAX_RESPONSE_BYTES).toString('utf8');

    const redactor = new SecretRedactor(ctx.policy);
    const redacted = redactor.redactText(rawText, {
      knownSecrets,
      placeholderMode: 'simple',
    });

    const summaryHeader = `HTTP ${res.status} ${res.statusText}${truncated ? ' (truncated to 64KB)' : ''}`;
    return {
      ok: res.ok,
      untrusted: true,
      data: {
        httpStatus: res.status,
        redactedCount: redacted.redactedCount,
        truncated,
      },
      text: `${summaryHeader}\n${redacted.text}`,
      error: res.ok ? undefined : `${summaryHeader}: ${redacted.text.slice(0, 300)}`,
    };
  }
}
