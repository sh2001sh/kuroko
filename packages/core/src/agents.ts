import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { AccountPermissionLevel, AccountRecord } from './accounts.js';
import type { KurokoPaths } from './paths.js';

export type AgentAccountPermission = AccountPermissionLevel;

export interface AgentRecord {
  id: string;
  label: string;
  tokenHash: string;
  tokenPrefix: string;
  paused: boolean;
  defaultPermission: AgentAccountPermission;
  accountPermissions: Record<string, AgentAccountPermission>;
  maxConcurrentSessions: number;
  notes?: string;
  createdAt: string;
  updatedAt: string;
  lastSeenAt?: string;
}

export interface AgentPublicRecord {
  id: string;
  label: string;
  tokenPrefix: string;
  paused: boolean;
  defaultPermission: AgentAccountPermission;
  accountPermissions: Record<string, AgentAccountPermission>;
  maxConcurrentSessions: number;
  notes?: string;
  createdAt: string;
  updatedAt: string;
  lastSeenAt?: string;
}

export interface ResolvedCallerIdentity {
  agentId: string;
  label: string;
  isRegistered: boolean;
  isAnonymous: boolean;
  isDefaultLocal: boolean;
  agent: AgentRecord | null;
  authError?: string;
}

interface AgentStoreFile {
  version: 1;
  agents: AgentRecord[];
}

const PERMISSION_RANK: Record<AgentAccountPermission, number> = {
  paused: 0,
  'read-only': 1,
  'require-approval': 2,
  autonomous: 3,
};

export function isValidAgentPermission(raw: string): raw is AgentAccountPermission {
  return raw === 'autonomous' || raw === 'require-approval' || raw === 'read-only' || raw === 'paused';
}

export function minPermission(
  a: AgentAccountPermission,
  b: AgentAccountPermission,
): AgentAccountPermission {
  return PERMISSION_RANK[a] <= PERMISSION_RANK[b] ? a : b;
}

export function normalizeAgentId(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!cleaned || cleaned.length > 40 || cleaned === 'anonymous' || cleaned === 'default-local') {
    throw new Error(
      `Invalid agent ID "${raw}". Use 1-40 lowercase letters, digits, hyphens, or underscores (reserved: anonymous, default-local).`,
    );
  }
  return cleaned;
}

function hashAgentToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

function generateRawAgentToken(): string {
  return `krk_ag_${randomBytes(32).toString('hex')}`;
}

function safeHashEqual(expectedHex: string, actualHex: string): boolean {
  const a = Buffer.from(expectedHex, 'utf8');
  const b = Buffer.from(actualHex, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function toPublicAgentRecord(rec: AgentRecord): AgentPublicRecord {
  const { tokenHash: _, ...rest } = rec;
  return rest;
}

/**
 * Computes the strict effective permission for a given (caller, account) pair:
 * Always takes the MINIMUM privilege across:
 *   1. Global Kill-Switch (`globalPaused`)
 *   2. Per-Agent Kill-Switch (`caller.agent?.paused`)
 *   3. Anonymous downgrade (anonymous cannot access registered accounts)
 *   4. Account base permission (`account.permission`)
 *   5. Agent×Account matrix override (`agent.accountPermissions[account.id] ?? agent.defaultPermission`)
 */
export function resolveEffectiveAccountPermission(options: {
  globalPaused: boolean;
  caller: ResolvedCallerIdentity;
  account: Pick<AccountRecord, 'id' | 'permission'>;
}): AgentAccountPermission {
  const { globalPaused, caller, account } = options;
  if (globalPaused) return 'paused';
  if (caller.authError) return 'paused';
  if (caller.isAnonymous) return 'paused';
  if (caller.agent) {
    if (caller.agent.paused) return 'paused';
    const matrixPerm =
      caller.agent.accountPermissions[account.id] ?? caller.agent.defaultPermission;
    return minPermission(account.permission, matrixPerm);
  }
  // default-local (zero registered agents & require_agent_token=false)
  return account.permission;
}

export class AgentManager {
  constructor(private readonly paths: KurokoPaths) {}

  private readStore(): AgentStoreFile {
    if (!fs.existsSync(this.paths.agentsFile)) {
      return { version: 1, agents: [] };
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(this.paths.agentsFile, 'utf8')) as Partial<AgentStoreFile>;
      return {
        version: 1,
        agents: Array.isArray(parsed.agents) ? parsed.agents : [],
      };
    } catch {
      return { version: 1, agents: [] };
    }
  }

  private writeStore(store: AgentStoreFile): void {
    fs.mkdirSync(path.dirname(this.paths.agentsFile), { recursive: true, mode: 0o700 });
    fs.writeFileSync(this.paths.agentsFile, JSON.stringify(store, null, 2) + '\n', {
      encoding: 'utf8',
      mode: 0o600,
    });
  }

  list(): AgentRecord[] {
    return this.readStore().agents.sort((a, b) => a.id.localeCompare(b.id));
  }

  listPublic(): AgentPublicRecord[] {
    return this.list().map(toPublicAgentRecord);
  }

  get(id: string): AgentRecord | null {
    const q = id.trim().toLowerCase();
    return this.readStore().agents.find((a) => a.id.toLowerCase() === q) ?? null;
  }

  create(input: {
    id: string;
    label?: string;
    defaultPermission?: AgentAccountPermission;
    accountPermissions?: Record<string, AgentAccountPermission>;
    maxConcurrentSessions?: number;
    notes?: string;
  }): { record: AgentPublicRecord; token: string } {
    const store = this.readStore();
    const id = normalizeAgentId(input.id);
    if (store.agents.some((a) => a.id === id)) {
      throw new Error(`Agent "${id}" already exists. Use rotate-token or revoke first.`);
    }

    const defaultPermission = input.defaultPermission ?? 'read-only';
    if (!isValidAgentPermission(defaultPermission)) {
      throw new Error(
        `Invalid defaultPermission "${String(defaultPermission)}". Expected autonomous | require-approval | read-only | paused.`,
      );
    }

    const accountPermissions: Record<string, AgentAccountPermission> = {};
    for (const [acctId, perm] of Object.entries(input.accountPermissions ?? {})) {
      if (!isValidAgentPermission(perm)) {
        throw new Error(`Invalid permission "${String(perm)}" for account "${acctId}".`);
      }
      accountPermissions[acctId.trim().toLowerCase()] = perm;
    }

    const token = generateRawAgentToken();
    const now = new Date().toISOString();
    const record: AgentRecord = {
      id,
      label: (input.label || id).trim(),
      tokenHash: hashAgentToken(token),
      tokenPrefix: `${token.slice(0, 13)}...`,
      paused: false,
      defaultPermission,
      accountPermissions,
      maxConcurrentSessions: Math.max(1, Math.min(16, input.maxConcurrentSessions ?? 4)),
      notes: input.notes?.trim() || undefined,
      createdAt: now,
      updatedAt: now,
    };
    store.agents.push(record);
    this.writeStore(store);
    return { record: toPublicAgentRecord(record), token };
  }

  rotateToken(id: string): { record: AgentPublicRecord; token: string } {
    const store = this.readStore();
    const q = id.trim().toLowerCase();
    const idx = store.agents.findIndex((a) => a.id.toLowerCase() === q);
    if (idx < 0) throw new Error(`Agent "${id}" not found.`);
    const token = generateRawAgentToken();
    const updated: AgentRecord = {
      ...store.agents[idx]!,
      tokenHash: hashAgentToken(token),
      tokenPrefix: `${token.slice(0, 13)}...`,
      updatedAt: new Date().toISOString(),
    };
    store.agents[idx] = updated;
    this.writeStore(store);
    return { record: toPublicAgentRecord(updated), token };
  }

  setPaused(id: string, paused: boolean): AgentPublicRecord {
    const store = this.readStore();
    const q = id.trim().toLowerCase();
    const idx = store.agents.findIndex((a) => a.id.toLowerCase() === q);
    if (idx < 0) throw new Error(`Agent "${id}" not found.`);
    const updated: AgentRecord = {
      ...store.agents[idx]!,
      paused,
      updatedAt: new Date().toISOString(),
    };
    store.agents[idx] = updated;
    this.writeStore(store);
    return toPublicAgentRecord(updated);
  }

  setDefaultPermission(id: string, perm: AgentAccountPermission): AgentPublicRecord {
    if (!isValidAgentPermission(perm)) {
      throw new Error(`Invalid permission "${String(perm)}".`);
    }
    const store = this.readStore();
    const q = id.trim().toLowerCase();
    const idx = store.agents.findIndex((a) => a.id.toLowerCase() === q);
    if (idx < 0) throw new Error(`Agent "${id}" not found.`);
    const updated: AgentRecord = {
      ...store.agents[idx]!,
      defaultPermission: perm,
      updatedAt: new Date().toISOString(),
    };
    store.agents[idx] = updated;
    this.writeStore(store);
    return toPublicAgentRecord(updated);
  }

  setAccountPermission(
    agentId: string,
    accountId: string,
    perm: AgentAccountPermission | null,
  ): AgentPublicRecord {
    if (perm !== null && !isValidAgentPermission(perm)) {
      throw new Error(
        `Invalid permission "${String(perm)}". Expected autonomous | require-approval | read-only | paused.`,
      );
    }
    const store = this.readStore();
    const q = agentId.trim().toLowerCase();
    const idx = store.agents.findIndex((a) => a.id.toLowerCase() === q);
    if (idx < 0) throw new Error(`Agent "${agentId}" not found.`);

    const acctKey = accountId.trim().toLowerCase();
    const nextMap = { ...store.agents[idx]!.accountPermissions };
    if (perm === null) {
      delete nextMap[acctKey];
    } else {
      nextMap[acctKey] = perm;
    }

    const updated: AgentRecord = {
      ...store.agents[idx]!,
      accountPermissions: nextMap,
      updatedAt: new Date().toISOString(),
    };
    store.agents[idx] = updated;
    this.writeStore(store);
    return toPublicAgentRecord(updated);
  }

  revoke(id: string): { id: string; deleted: boolean } {
    const store = this.readStore();
    const q = id.trim().toLowerCase();
    const idx = store.agents.findIndex((a) => a.id.toLowerCase() === q);
    if (idx < 0) return { id: q, deleted: false };
    const [removed] = store.agents.splice(idx, 1);
    this.writeStore(store);
    return { id: removed!.id, deleted: true };
  }

  authenticateToken(rawToken: string | undefined | null): AgentRecord | null {
    const trimmed = (rawToken ?? '').trim();
    if (!trimmed) return null;
    const candidateHash = hashAgentToken(trimmed);
    const store = this.readStore();

    let matchedIdx = -1;
    for (let i = 0; i < store.agents.length; i++) {
      if (safeHashEqual(store.agents[i]!.tokenHash, candidateHash)) {
        matchedIdx = i;
      }
    }
    if (matchedIdx < 0) return null;

    const matched = store.agents[matchedIdx]!;
    const now = Date.now();
    const lastMs = matched.lastSeenAt ? Date.parse(matched.lastSeenAt) : 0;
    if (!lastMs || now - lastMs > 30_000) {
      store.agents[matchedIdx] = { ...matched, lastSeenAt: new Date(now).toISOString() };
      try {
        this.writeStore(store);
      } catch {
        // best-effort lastSeenAt update
      }
      return store.agents[matchedIdx]!;
    }
    return matched;
  }

  resolveCallerIdentity(
    rawToken: string | undefined | null,
    requireAgentToken = false,
  ): ResolvedCallerIdentity {
    const trimmed = (rawToken ?? '').trim();
    if (trimmed) {
      const agent = this.authenticateToken(trimmed);
      if (!agent) {
        return {
          agentId: 'anonymous',
          label: 'Invalid Token',
          isRegistered: false,
          isAnonymous: true,
          isDefaultLocal: false,
          agent: null,
          authError: 'Invalid or revoked KUROKO_AGENT_TOKEN.',
        };
      }
      return {
        agentId: agent.id,
        label: agent.label,
        isRegistered: true,
        isAnonymous: false,
        isDefaultLocal: false,
        agent,
      };
    }

    const registeredCount = this.readStore().agents.length;
    if (registeredCount === 0 && !requireAgentToken) {
      return {
        agentId: 'default-local',
        label: 'Local Default Agent',
        isRegistered: false,
        isAnonymous: false,
        isDefaultLocal: true,
        agent: null,
      };
    }

    return {
      agentId: 'anonymous',
      label: 'Anonymous Caller',
      isRegistered: false,
      isAnonymous: true,
      isDefaultLocal: false,
      agent: null,
    };
  }
}
