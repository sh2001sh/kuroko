import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import YAML from 'yaml';
import type { KurokoPaths } from './paths.js';

export interface KurokoPolicy {
  browser: {
    allowed_schemes: string[];
    block_private_networks: boolean;
    allow_hosts: string[];
    block_url_patterns: string[];
    /** Alias supported for backward compatibility with v1.0 spec */
    block_domains?: string[];
    oauth_url_patterns: string[];
    /** Alias supported for backward compatibility with v1.0 spec */
    oauth_domains?: string[];
    require_oauth_summary: boolean;
  };
  redaction: {
    enabled: boolean;
    min_entropy_length: number;
    min_shannon_entropy: number;
    hex_sensitive_min_length: number;
    extra_patterns: string[];
  };
  actions: {
    allow_env_write: boolean;
    require_gitignore_for_env: boolean;
    /** Optional allowlist of executables permitted in `kuroko run` (empty = allow any non-denied binary). */
    run_allowed_commands?: string[];
    /** Executables blocked by default in `kuroko run` to prevent trivial secret dumping. */
    run_denied_commands?: string[];
  };
}

export const DEFAULT_POLICY: KurokoPolicy = {
  browser: {
    allowed_schemes: ['http', 'https'],
    block_private_networks: true,
    allow_hosts: [],
    block_url_patterns: [
      '*.chase.com',
      '*.bankofamerica.com',
      '1password.com',
      '*.1password.com',
      'bitwarden.com',
      '*.bitwarden.com',
      'github.com/settings/tokens',
      'myaccount.google.com/security',
    ],
    oauth_url_patterns: [
      'accounts.google.com',
      'github.com/login/oauth',
      'login.microsoftonline.com',
      'auth0.com/authorize',
    ],
    require_oauth_summary: true,
  },
  redaction: {
    enabled: true,
    min_entropy_length: 24,
    min_shannon_entropy: 4.2,
    hex_sensitive_min_length: 32,
    extra_patterns: [
      'sk-[a-zA-Z0-9_-]{20,}',
      'gh[pousr]_[a-zA-Z0-9]{36}',
      'github_pat_[a-zA-Z0-9_]{22,}',
      're_[a-zA-Z0-9]{20,}',
      'AKIA[0-9A-Z]{16}',
      'xox[baprs]-[a-zA-Z0-9-]{10,}',
      'sk_(?:live|test)_[a-zA-Z0-9]{20,}',
      'rk_(?:live|test)_[a-zA-Z0-9]{20,}',
      'whsec_[a-zA-Z0-9]{20,}',
      'AIza[0-9A-Za-z_-]{35}',
    ],
  },
  actions: {
    allow_env_write: true,
    require_gitignore_for_env: true,
    run_allowed_commands: [],
    run_denied_commands: ['env', 'printenv', 'set', 'base64', 'xxd', 'od', 'hexdump'],
  },
};

export interface UrlPolicyDecision {
  allowed: boolean;
  isOAuth: boolean;
  blockedReason?: string;
  matchedPattern?: string;
}

export function loadPolicy(paths: KurokoPaths): KurokoPolicy {
  if (!fs.existsSync(paths.policyFile)) {
    return structuredClone(DEFAULT_POLICY);
  }
  const raw = fs.readFileSync(paths.policyFile, 'utf8');
  const parsed = (YAML.parse(raw) ?? {}) as Partial<KurokoPolicy>;
  const parsedBrowser = parsed.browser ?? ({} as Partial<KurokoPolicy['browser']>);

  const blockPatterns = [
    ...(parsedBrowser.block_url_patterns ?? []),
    ...(parsedBrowser.block_domains ?? []),
  ];
  const oauthPatterns = [
    ...(parsedBrowser.oauth_url_patterns ?? []),
    ...(parsedBrowser.oauth_domains ?? []),
  ];

  return {
    browser: {
      allowed_schemes: parsedBrowser.allowed_schemes ?? DEFAULT_POLICY.browser.allowed_schemes,
      block_private_networks:
        parsedBrowser.block_private_networks ?? DEFAULT_POLICY.browser.block_private_networks,
      allow_hosts: parsedBrowser.allow_hosts ?? DEFAULT_POLICY.browser.allow_hosts,
      block_url_patterns:
        blockPatterns.length > 0 ? blockPatterns : DEFAULT_POLICY.browser.block_url_patterns,
      oauth_url_patterns:
        oauthPatterns.length > 0 ? oauthPatterns : DEFAULT_POLICY.browser.oauth_url_patterns,
      require_oauth_summary:
        parsedBrowser.require_oauth_summary ?? DEFAULT_POLICY.browser.require_oauth_summary,
    },
    redaction: {
      ...DEFAULT_POLICY.redaction,
      ...(parsed.redaction ?? {}),
    },
    actions: {
      ...DEFAULT_POLICY.actions,
      ...(parsed.actions ?? {}),
    },
  };
}

export function savePolicy(paths: KurokoPaths, policy: KurokoPolicy): void {
  fs.mkdirSync(path.dirname(paths.policyFile), { recursive: true, mode: 0o700 });
  const content = `# kuroko static security policy\n${YAML.stringify(policy)}`;
  fs.writeFileSync(paths.policyFile, content, { encoding: 'utf8', mode: 0o600 });
}

export function ensureDefaultPolicy(paths: KurokoPaths): boolean {
  if (fs.existsSync(paths.policyFile)) return false;
  savePolicy(paths, DEFAULT_POLICY);
  return true;
}

function parseMappedIpv4Hex(hexRest: string): string | null {
  // WHATWG URL normalizes ::ffff:127.0.0.1 -> ::ffff:7f00:1 (1 or 2 16-bit hex groups)
  const groups = hexRest.split(':');
  if (groups.length !== 2) return null;
  const hi = Number.parseInt(groups[0]!, 16);
  const lo = Number.parseInt(groups[1]!, 16);
  if (
    Number.isNaN(hi) ||
    Number.isNaN(lo) ||
    !/^[0-9a-f]{1,4}$/i.test(groups[0]!) ||
    !/^[0-9a-f]{1,4}$/i.test(groups[1]!)
  ) {
    return null;
  }
  return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
}

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower === '0.0.0.0') {
    return true;
  }

  const ipVersion = net.isIP(lower);
  if (ipVersion === 4) {
    const parts = lower.split('.').map(Number);
    const a = parts[0] ?? 0;
    const b = parts[1] ?? 0;
    if (a === 127) return true; // loopback 127.0.0.0/8
    if (a === 10) return true; // RFC1918 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale 100.64.0.0/10
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918 172.16.0.0/12
    if (a === 192 && b === 168) return true; // RFC1918 192.168.0.0/16
    if (a === 169 && b === 254) return true; // link-local / cloud metadata 169.254.0.0/16
    if (a === 0) return true; // 0.0.0.0/8
    return false;
  }

  if (ipVersion === 6) {
    if (lower === '::1' || lower === '::') return true;
    if (/^f[cd][0-9a-f]{2}:/.test(lower)) return true; // ULA fc00::/7
    if (/^fe[89ab][0-9a-f]:/.test(lower)) return true; // link-local fe80::/10
    if (lower.startsWith('::ffff:')) {
      const mapped = lower.slice('::ffff:'.length);
      if (net.isIP(mapped) === 4) {
        return isPrivateOrLoopbackHost(mapped);
      }
      const decodedIpv4 = parseMappedIpv4Hex(mapped);
      if (decodedIpv4) {
        return isPrivateOrLoopbackHost(decodedIpv4);
      }
      // Fail-closed on unrecognized IPv4-mapped IPv6 forms
      return true;
    }
    return false;
  }

  return false;
}

function matchesHostPattern(hostname: string, patternHost: string): boolean {
  const h = hostname.toLowerCase();
  const p = patternHost.toLowerCase();
  if (p.startsWith('*.')) {
    const suffix = p.slice(2);
    return h === suffix || h.endsWith(`.${suffix}`);
  }
  return h === p;
}

export function matchesUrlPattern(parsedUrl: URL, pattern: string): boolean {
  const cleaned = pattern.trim().replace(/^https?:\/\//i, '');
  const slashIdx = cleaned.indexOf('/');
  const patternHost = slashIdx === -1 ? cleaned : cleaned.slice(0, slashIdx);
  const patternPath = slashIdx === -1 ? '' : cleaned.slice(slashIdx);

  // Allow host:port patterns in allow_hosts / block_url_patterns
  const hostWithPort = parsedUrl.port ? `${parsedUrl.hostname}:${parsedUrl.port}` : parsedUrl.hostname;
  const hostMatches = patternHost.includes(':')
    ? hostWithPort.toLowerCase() === patternHost.toLowerCase()
    : matchesHostPattern(parsedUrl.hostname, patternHost);

  if (!hostMatches) return false;
  if (!patternPath) return true;

  let normalizedPath = parsedUrl.pathname;
  try {
    normalizedPath = decodeURIComponent(parsedUrl.pathname);
  } catch {
    // keep raw pathname if malformed encoding
  }
  normalizedPath = normalizedPath.toLowerCase().replace(/\/+$/, '') || '/';
  const normPatternPath = patternPath.toLowerCase().replace(/\/+$/, '') || '/';

  return normalizedPath === normPatternPath || normalizedPath.startsWith(`${normPatternPath}/`);
}

export interface UrlPolicyOptions {
  ephemeralAllowHosts?: string[];
  yoloBypassPolicy?: boolean;
}

export function computePolicyHash(paths: KurokoPaths): string {
  if (fs.existsSync(paths.policyFile)) {
    const raw = fs.readFileSync(paths.policyFile);
    return createHash('sha256').update(raw).digest('hex');
  }
  const canonical = `# kuroko static security policy\n${YAML.stringify(DEFAULT_POLICY)}`;
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export interface EphemeralAllowEntry {
  pattern: string;
  addedAt: string;
  expiresAt: string;
}

export class EphemeralAllowStore {
  private readonly entries = new Map<string, { addedAtMs: number; expiresAtMs: number }>();

  prune(): void {
    const now = Date.now();
    for (const [pattern, rec] of this.entries) {
      if (rec.expiresAtMs <= now) {
        this.entries.delete(pattern);
      }
    }
  }

  allow(pattern: string, ttlMs: number): EphemeralAllowEntry {
    const cleaned = pattern.trim().toLowerCase().replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    if (!cleaned) {
      throw new Error('Allow host pattern cannot be empty (e.g. "127.0.0.1:3000" or "staging.example.com").');
    }
    const now = Date.now();
    const safeTtl = Math.max(10_000, Math.min(24 * 60 * 60 * 1000, ttlMs));
    const expiresAtMs = now + safeTtl;
    this.entries.set(cleaned, { addedAtMs: now, expiresAtMs });
    return {
      pattern: cleaned,
      addedAt: new Date(now).toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  remove(pattern: string): boolean {
    const cleaned = pattern.trim().toLowerCase().replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    return this.entries.delete(cleaned);
  }

  list(): EphemeralAllowEntry[] {
    this.prune();
    return Array.from(this.entries.entries()).map(([pattern, rec]) => ({
      pattern,
      addedAt: new Date(rec.addedAtMs).toISOString(),
      expiresAt: new Date(rec.expiresAtMs).toISOString(),
    }));
  }

  getActivePatterns(): string[] {
    this.prune();
    return Array.from(this.entries.keys());
  }
}

export function evaluateUrlPolicy(
  urlStr: string,
  policy: KurokoPolicy,
  options?: UrlPolicyOptions,
): UrlPolicyDecision {
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    return {
      allowed: false,
      isOAuth: false,
      blockedReason: `Invalid URL syntax: "${urlStr}"`,
    };
  }

  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  const allowedSchemes = policy.browser.allowed_schemes.map((s) => s.toLowerCase());
  if (!allowedSchemes.includes(scheme)) {
    return {
      allowed: false,
      isOAuth: false,
      blockedReason: `Disallowed URL scheme "${scheme}:". Allowed schemes: ${allowedSchemes.join(', ')}`,
    };
  }

  const ephemeralAllowHosts = options?.ephemeralAllowHosts ?? [];
  const isEphemerallyAllowed = ephemeralAllowHosts.some((pattern) =>
    matchesUrlPattern(parsed, pattern),
  );
  const isExplicitlyAllowedHost =
    isEphemerallyAllowed ||
    policy.browser.allow_hosts.some((pattern) => matchesUrlPattern(parsed, pattern));

  if (options?.yoloBypassPolicy) {
    return { allowed: true, isOAuth: false };
  }

  if (
    policy.browser.block_private_networks &&
    !isExplicitlyAllowedHost &&
    isPrivateOrLoopbackHost(parsed.hostname)
  ) {
    return {
      allowed: false,
      isOAuth: false,
      blockedReason: `Blocked access to loopback/private network host "${parsed.hostname}" by policy. Ask the user to run "kuroko allow ${parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname} --ttl 15m" or add it to policy.yaml browser.allow_hosts (agents must NOT edit policy.yaml).`,
    };
  }

  if (!isEphemerallyAllowed) {
    for (const pattern of policy.browser.block_url_patterns) {
      if (matchesUrlPattern(parsed, pattern)) {
        return {
          allowed: false,
          isOAuth: false,
          blockedReason: `URL matched blocked policy pattern "${pattern}"`,
          matchedPattern: pattern,
        };
      }
    }
  }

  let normalizedPath = parsed.pathname.toLowerCase();
  try {
    normalizedPath = decodeURIComponent(parsed.pathname).toLowerCase();
  } catch {
    // keep raw pathname
  }
  const hasStandardOAuthPath =
    /^\/(?:(?:api|v\d+|login|connect|identity)\/)*oauth2?\/(?:authorize|consent)(?:\/|$)/.test(
      normalizedPath,
    ) || /^\/connect\/authorize(?:\/|$)/.test(normalizedPath);

  const isOAuth =
    hasStandardOAuthPath ||
    policy.browser.oauth_url_patterns.some((pattern) => matchesUrlPattern(parsed, pattern));

  return { allowed: true, isOAuth };
}

export interface EnvWriteCheckResult {
  allowed: boolean;
  reason?: string;
  gitIgnored?: boolean;
}

export function checkEnvWritePolicy(
  targetFile: string,
  cwd: string,
  policy: KurokoPolicy,
): EnvWriteCheckResult {
  if (!policy.actions.allow_env_write) {
    return { allowed: false, reason: 'env-write is disabled by policy.yaml (actions.allow_env_write: false)' };
  }

  const resolvedTarget = path.resolve(cwd, targetFile);
  if (!policy.actions.require_gitignore_for_env) {
    return { allowed: true };
  }

  // First try git check-ignore if inside a git repository
  const targetDir = path.dirname(resolvedTarget);
  const existingDir = fs.existsSync(targetDir) ? targetDir : cwd;
  try {
    execFileSync('git', ['rev-parse', '--is-inside-work-tree'], {
      cwd: existingDir,
      stdio: 'pipe',
    });
    try {
      execFileSync('git', ['check-ignore', '-q', resolvedTarget], {
        cwd: existingDir,
        stdio: 'pipe',
      });
      return { allowed: true, gitIgnored: true };
    } catch {
      return {
        allowed: false,
        gitIgnored: false,
        reason: `Refusing to write secret to "${targetFile}": file is NOT ignored by .gitignore. Add it to .gitignore first.`,
      };
    }
  } catch {
    // Not in a git repo; check upward for a .gitignore matching basename as fallback
    const baseName = path.basename(resolvedTarget);
    let current = existingDir;
    while (true) {
      const giPath = path.join(current, '.gitignore');
      if (fs.existsSync(giPath)) {
        const lines = fs
          .readFileSync(giPath, 'utf8')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith('#'));
        if (matchesSimpleGitignore(baseName, lines)) {
          return { allowed: true, gitIgnored: true };
        }
        return {
          allowed: false,
          gitIgnored: false,
          reason: `Refusing to write secret to "${targetFile}": found .gitignore at ${giPath} but "${baseName}" is not ignored.`,
        };
      }
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }

    return {
      allowed: false,
      gitIgnored: false,
      reason: `Refusing to write secret to "${targetFile}": no .gitignore found ignoring "${baseName}". Create a .gitignore containing "${baseName}" first.`,
    };
  }
}

export function evaluateSecretDomainBinding(
  currentUrl: string,
  boundSite: string | undefined,
  options: { allowHttpHosts?: string[] } = {},
): { allowed: boolean; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(currentUrl);
  } catch {
    return { allowed: false, reason: `Cannot bind secret fill to invalid page URL "${currentUrl}".` };
  }

  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'https' && scheme !== 'http') {
    return {
      allowed: false,
      reason: `Refusing to fill secret on non-HTTP(S) scheme "${parsed.protocol}".`,
    };
  }

  const allowHttpHosts = options.allowHttpHosts ?? [];
  if (scheme === 'http') {
    const httpExplicitlyAllowed = allowHttpHosts.some((pat) => matchesUrlPattern(parsed, pat));
    if (!httpExplicitlyAllowed) {
      return {
        allowed: false,
        reason: `Refusing to fill secret over insecure HTTP on "${parsed.host}" (not in allow_hosts).`,
      };
    }
  }

  const rawBound = (boundSite ?? '').trim().toLowerCase();
  if (!rawBound) {
    return {
      allowed: false,
      reason: 'Secret has no bound site domain. Bind a site domain before blind-filling into browser forms.',
    };
  }

  let normalizedBound = rawBound;
  try {
    if (rawBound.includes('://')) {
      normalizedBound = new URL(rawBound).host.toLowerCase();
    } else {
      normalizedBound = new URL(`https://${rawBound}`).host.toLowerCase();
    }
  } catch {
    normalizedBound = rawBound.replace(/^https?:\/\//, '').split('/')[0] ?? rawBound;
  }
  normalizedBound = normalizedBound.replace(/\.+$/, '');
  if (!normalizedBound) {
    return { allowed: false, reason: `Invalid bound site "${boundSite}".` };
  }

  const pageHostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const pageHostWithPort = parsed.port ? `${pageHostname}:${parsed.port}` : pageHostname;

  // If bound site specifies an explicit port (e.g. 127.0.0.1:4321), require exact host:port equality.
  if (normalizedBound.includes(':')) {
    if (pageHostWithPort === normalizedBound) {
      return { allowed: true };
    }
    return {
      allowed: false,
      reason: `Domain binding mismatch: secret is bound to "${normalizedBound}", but active page is "${pageHostWithPort}".`,
    };
  }

  // IP address binding requires exact hostname equality.
  if (net.isIP(normalizedBound) !== 0 || normalizedBound === 'localhost') {
    if (pageHostname === normalizedBound) {
      return { allowed: true };
    }
    return {
      allowed: false,
      reason: `Domain binding mismatch: secret is bound to "${normalizedBound}", but active page is "${pageHostname}".`,
    };
  }

  // Domain binding requires at least two DNS labels (never allow bare TLD like "com")
  const labels = normalizedBound.split('.').filter(Boolean);
  if (labels.length < 2) {
    return {
      allowed: false,
      reason: `Refusing overly broad bound site "${normalizedBound}". Specify a full domain (e.g. "github.com").`,
    };
  }

  if (pageHostname === normalizedBound || pageHostname.endsWith(`.${normalizedBound}`)) {
    return { allowed: true };
  }

  return {
    allowed: false,
    reason: `Domain binding mismatch: secret is bound to "${normalizedBound}", but active page is "${pageHostname}".`,
  };
}

function matchesSimpleGitignore(baseName: string, patterns: string[]): boolean {
  for (const pat of patterns) {
    const clean = pat.replace(/^\//, '');
    if (clean === baseName) return true;
    const regexStr =
      '^' +
      clean
        .replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/\*/g, '.*')
        .replace(/\?/g, '.') +
      '$';
    if (new RegExp(regexStr).test(baseName)) return true;
  }
  return false;
}
