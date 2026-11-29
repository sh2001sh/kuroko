import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import type { KurokoPaths } from './paths.js';

export interface MountedPackEntry {
  name: string;
  mountedAt: string;
  expiresAt?: string;
}

export interface MountStateFile {
  mounted: MountedPackEntry[];
}

export interface ProjectKurokoConfig {
  profile?: string;
  contexts?: {
    mount?: string[];
    unmount?: string[];
  };
}

export interface TrustRecord {
  sha256: string;
  trustedAt: string;
}

export interface EffectiveContextState {
  profile: string;
  mounted: MountedPackEntry[];
  projectConfigPath?: string;
  projectConfigTrusted?: boolean;
  untrustedProjectWarning?: string;
}

export const VIRTUAL_CONTEXT_PACKS = new Set([
  'chrome-history',
  'chrome-bookmarks',
  'firefox-history',
  'firefox-bookmarks',
]);

export class ContextManager {
  constructor(private readonly paths: KurokoPaths) {}

  private loadMountState(): MountStateFile {
    if (!fs.existsSync(this.paths.mountStateFile)) {
      return { mounted: [] };
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(this.paths.mountStateFile, 'utf8')) as MountStateFile;
      return { mounted: Array.isArray(parsed.mounted) ? parsed.mounted : [] };
    } catch {
      return { mounted: [] };
    }
  }

  private saveMountState(state: MountStateFile): void {
    fs.mkdirSync(this.paths.contextsDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(this.paths.mountStateFile, JSON.stringify(state, null, 2), {
      encoding: 'utf8',
      mode: 0o600,
    });
  }

  pruneExpired(): string[] {
    const state = this.loadMountState();
    const now = Date.now();
    const removed: string[] = [];
    const kept: MountedPackEntry[] = [];
    for (const item of state.mounted) {
      if (item.expiresAt && Date.parse(item.expiresAt) <= now) {
        removed.push(item.name);
      } else {
        kept.push(item);
      }
    }
    if (removed.length > 0) {
      this.saveMountState({ mounted: kept });
    }
    return removed;
  }

  normalizePackName(name: string): string {
    const cleaned = name.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').replace(/\.(md|yaml|yml)$/i, '');
    if (!cleaned || cleaned.includes('..') || !/^[a-zA-Z0-9_/-]+$/.test(cleaned)) {
      throw new Error(`Invalid context pack name: "${name}"`);
    }
    return cleaned;
  }

  resolvePackFilePath(packName: string): string | null {
    const normalized = this.normalizePackName(packName);
    if (VIRTUAL_CONTEXT_PACKS.has(normalized)) return null;

    const candidates = [
      path.join(this.paths.contextsDir, `${normalized}.md`),
      path.join(this.paths.contextsDir, `${normalized}.yaml`),
      path.join(this.paths.contextsDir, `${normalized}.yml`),
    ];
    for (const candidate of candidates) {
      const resolved = path.resolve(candidate);
      if (!resolved.startsWith(path.resolve(this.paths.contextsDir) + path.sep)) {
        throw new Error(`Path traversal rejected for context pack: "${packName}"`);
      }
      if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        return resolved;
      }
    }
    return null;
  }

  listAvailableLocalPacks(): string[] {
    if (!fs.existsSync(this.paths.contextsDir)) return [];
    const results: string[] = [];
    const walk = (dir: string, prefix: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.name.startsWith('.')) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full, prefix ? `${prefix}/${entry.name}` : entry.name);
        } else if (/\.(md|yaml|yml)$/i.test(entry.name)) {
          const base = entry.name.replace(/\.(md|yaml|yml)$/i, '');
          results.push(prefix ? `${prefix}/${base}` : base);
        }
      }
    };
    walk(this.paths.contextsDir, '');
    return results.sort();
  }

  mount(name: string, ttlMs?: number): MountedPackEntry {
    const normalized = this.normalizePackName(name);
    if (!VIRTUAL_CONTEXT_PACKS.has(normalized)) {
      const filePath = this.resolvePackFilePath(normalized);
      if (!filePath) {
        throw new Error(
          `Context pack "${normalized}" not found under ${this.paths.contextsDir} (nor is it a built-in virtual pack like chrome-history / chrome-bookmarks).`,
        );
      }
    }

    this.pruneExpired();
    const state = this.loadMountState();
    const now = Date.now();
    const entry: MountedPackEntry = {
      name: normalized,
      mountedAt: new Date(now).toISOString(),
      expiresAt: ttlMs && ttlMs > 0 ? new Date(now + ttlMs).toISOString() : undefined,
    };

    const filtered = state.mounted.filter((m) => m.name !== normalized);
    filtered.push(entry);
    this.saveMountState({ mounted: filtered });
    return entry;
  }

  unmount(name: string): boolean {
    const normalized = this.normalizePackName(name);
    const state = this.loadMountState();
    const next = state.mounted.filter((m) => m.name !== normalized);
    if (next.length === state.mounted.length) return false;
    this.saveMountState({ mounted: next });
    return true;
  }

  // --- Trusted .kuroko.yaml management ---

  findProjectConfig(cwd?: string): string | null {
    if (!cwd) return null;
    let current = path.resolve(cwd);
    while (true) {
      const candidate = path.join(current, '.kuroko.yaml');
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return candidate;
      }
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
    return null;
  }

  private loadTrustStore(): Record<string, TrustRecord> {
    if (!fs.existsSync(this.paths.trustStoreFile)) return {};
    try {
      return JSON.parse(fs.readFileSync(this.paths.trustStoreFile, 'utf8')) as Record<string, TrustRecord>;
    } catch {
      return {};
    }
  }

  private saveTrustStore(store: Record<string, TrustRecord>): void {
    fs.mkdirSync(this.paths.home, { recursive: true, mode: 0o700 });
    fs.writeFileSync(this.paths.trustStoreFile, JSON.stringify(store, null, 2), {
      encoding: 'utf8',
      mode: 0o600,
    });
  }

  private hashFile(filePath: string): string {
    const content = fs.readFileSync(filePath);
    return createHash('sha256').update(content).digest('hex');
  }

  trustProjectConfig(filePath: string): { path: string; sha256: string } {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Project config not found: ${resolved}`);
    }
    const sha256 = this.hashFile(resolved);
    const store = this.loadTrustStore();
    store[resolved] = { sha256, trustedAt: new Date().toISOString() };
    this.saveTrustStore(store);
    return { path: resolved, sha256 };
  }

  listTrustedProjects(): Array<{ path: string; sha256: string; trustedAt: string; valid: boolean }> {
    const store = this.loadTrustStore();
    return Object.entries(store).map(([filePath, rec]) => ({
      path: filePath,
      sha256: rec.sha256,
      trustedAt: rec.trustedAt,
      valid: fs.existsSync(filePath) && this.hashFile(filePath) === rec.sha256,
    }));
  }

  isProjectConfigTrusted(filePath: string): boolean {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) return false;
    const store = this.loadTrustStore();
    const record = store[resolved];
    if (!record) return false;
    return record.sha256 === this.hashFile(resolved);
  }

  /**
   * Computes effective profile and mounted contexts for a single request
   * WITHOUT mutating global .mount-state.json (safe for concurrent workspaces).
   */
  resolveEffectiveState(defaultProfile: string, cwd?: string): EffectiveContextState {
    this.pruneExpired();
    const globalState = this.loadMountState();
    const mountedMap = new Map<string, MountedPackEntry>();
    for (const m of globalState.mounted) {
      mountedMap.set(m.name, m);
    }

    let profile = defaultProfile;
    const projectConfigPath = this.findProjectConfig(cwd);
    if (!projectConfigPath) {
      return { profile, mounted: Array.from(mountedMap.values()) };
    }

    if (!this.isProjectConfigTrusted(projectConfigPath)) {
      return {
        profile,
        mounted: Array.from(mountedMap.values()),
        projectConfigPath,
        projectConfigTrusted: false,
        untrustedProjectWarning: `Found untrusted ${projectConfigPath}; ignoring profile/context overrides until user runs "kuroko trust ${projectConfigPath}".`,
      };
    }

    const raw = fs.readFileSync(projectConfigPath, 'utf8');
    const parsed = (YAML.parse(raw) ?? {}) as ProjectKurokoConfig;
    if (parsed.profile) {
      profile = parsed.profile;
    }

    for (const toUnmount of parsed.contexts?.unmount ?? []) {
      try {
        mountedMap.delete(this.normalizePackName(toUnmount));
      } catch {
        // ignore invalid name in override
      }
    }

    for (const toMount of parsed.contexts?.mount ?? []) {
      try {
        const normalized = this.normalizePackName(toMount);
        if (!mountedMap.has(normalized)) {
          mountedMap.set(normalized, {
            name: normalized,
            mountedAt: new Date().toISOString(),
          });
        }
      } catch {
        // ignore invalid name
      }
    }

    return {
      profile,
      mounted: Array.from(mountedMap.values()),
      projectConfigPath,
      projectConfigTrusted: true,
    };
  }

  isMounted(name: string, defaultProfile: string, cwd?: string): boolean {
    const normalized = this.normalizePackName(name);
    const effective = this.resolveEffectiveState(defaultProfile, cwd);
    return effective.mounted.some((m) => m.name === normalized);
  }

  readMountedContext(name: string, defaultProfile: string, cwd?: string): string {
    const normalized = this.normalizePackName(name);
    if (!this.isMounted(normalized, defaultProfile, cwd)) {
      throw new Error(`Context pack "${normalized}" is not mounted.`);
    }
    if (VIRTUAL_CONTEXT_PACKS.has(normalized)) {
      throw new Error(
        `"${normalized}" is a virtual host-bridge pack; query it via "kuroko get ${normalized}".`,
      );
    }
    const filePath = this.resolvePackFilePath(normalized);
    if (!filePath) {
      throw new Error(`Context pack file for "${normalized}" no longer exists on disk.`);
    }
    return fs.readFileSync(filePath, 'utf8');
  }

  readLocalContextPackRaw(name: string): { name: string; filePath: string; content: string } {
    const normalized = this.normalizePackName(name);
    if (VIRTUAL_CONTEXT_PACKS.has(normalized)) {
      throw new Error(`"${normalized}" is a virtual host-bridge pack and has no editable file.`);
    }
    const filePath = this.resolvePackFilePath(normalized);
    if (!filePath) {
      throw new Error(`Context pack "${normalized}" not found.`);
    }
    return { name: normalized, filePath, content: fs.readFileSync(filePath, 'utf8') };
  }

  saveLocalContextPack(name: string, content: string): { name: string; filePath: string } {
    const normalized = this.normalizePackName(name);
    if (VIRTUAL_CONTEXT_PACKS.has(normalized)) {
      throw new Error(`Cannot overwrite built-in virtual pack "${normalized}".`);
    }
    const existing = this.resolvePackFilePath(normalized);
    const targetPath = existing ?? path.join(this.paths.contextsDir, `${normalized}.md`);
    const resolved = path.resolve(targetPath);
    if (!resolved.startsWith(path.resolve(this.paths.contextsDir) + path.sep)) {
      throw new Error(`Path traversal rejected for context pack: "${name}"`);
    }
    fs.mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
    fs.writeFileSync(resolved, content, { encoding: 'utf8', mode: 0o600 });
    return { name: normalized, filePath: resolved };
  }

  saveSiteRecipe(relPath: string, content: string): string {
    const cleaned = relPath.replace(/\\/g, '/').replace(/^\/+/, '');
    const normalized = cleaned.startsWith('sites/') ? cleaned.slice('sites/'.length) : cleaned;
    const withExt = normalized.endsWith('.md') ? normalized : `${normalized}.md`;

    if (withExt.includes('..') || !/^[a-zA-Z0-9_-]+\.md$/.test(withExt)) {
      throw new Error(`Invalid site recipe filename "${relPath}". Expected e.g. "sites/resend.md".`);
    }

    fs.mkdirSync(this.paths.sitesDir, { recursive: true, mode: 0o700 });
    const fullPath = path.join(this.paths.sitesDir, withExt);
    fs.writeFileSync(fullPath, content, { encoding: 'utf8', mode: 0o600 });
    return `sites/${withExt.replace(/\.md$/, '')}`;
  }
}
