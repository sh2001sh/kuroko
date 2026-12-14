import { randomBytes } from 'node:crypto';

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired';

export interface ApprovalRequest {
  id: string;
  agentId: string;
  accountId?: string;
  sessionId?: string;
  action: string;
  target: string;
  summary: string;
  preview?: string;
  status: ApprovalStatus;
  createdAt: string;
  expiresAt: string;
  decidedAt?: string;
  decidedBy?: string;
  reason?: string;
}

interface InternalApprovalEntry {
  record: ApprovalRequest;
  expiresAtMs: number;
  timer: NodeJS.Timeout;
  waiters: Array<(decision: ApprovalRequest) => void>;
}

type ApprovalListener = (event: 'created' | 'resolved', req: ApprovalRequest) => void;

/**
 * In-memory asynchronous Human-in-the-Loop approval queue inside kuroko-daemon.
 * - High-risk write operations under `require-approval` enter this queue.
 * - Callers may block synchronously until approved/denied/expired OR opt into `--no-wait`.
 * - Only Control-Plane authenticated humans (`kuroko ui` or interactive `kuroko approve/deny`)
 *   can resolve requests.
 */
export class ApprovalQueue {
  private readonly entries = new Map<string, InternalApprovalEntry>();
  private readonly history: ApprovalRequest[] = [];
  private readonly listeners = new Set<ApprovalListener>();

  subscribe(listener: ApprovalListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(event: 'created' | 'resolved', rec: ApprovalRequest): void {
    for (const fn of this.listeners) {
      try {
        fn(event, { ...rec });
      } catch {
        // isolate listener errors
      }
    }
  }

  private finalize(id: string, status: 'approved' | 'denied' | 'expired', decidedBy?: string, reason?: string): ApprovalRequest | null {
    const entry = this.entries.get(id);
    if (!entry) return null;
    if (entry.record.status !== 'pending') return { ...entry.record };

    clearTimeout(entry.timer);
    entry.record.status = status;
    entry.record.decidedAt = new Date().toISOString();
    entry.record.decidedBy = decidedBy;
    entry.record.reason = reason;

    this.entries.delete(id);
    this.history.unshift({ ...entry.record });
    if (this.history.length > 100) {
      this.history.length = 100;
    }

    const snapshot = { ...entry.record };
    for (const resolve of entry.waiters) {
      resolve(snapshot);
    }
    entry.waiters.length = 0;
    this.emit('resolved', snapshot);
    return snapshot;
  }

  create(options: {
    agentId: string;
    accountId?: string;
    sessionId?: string;
    action: string;
    target: string;
    summary: string;
    preview?: string;
    timeoutMs?: number;
  }): ApprovalRequest {
    const id = `apr_${randomBytes(6).toString('hex')}`;
    const ttl = Math.max(50, Math.min(30 * 60_000, options.timeoutMs ?? 120_000));
    const now = Date.now();
    const record: ApprovalRequest = {
      id,
      agentId: options.agentId,
      accountId: options.accountId,
      sessionId: options.sessionId,
      action: options.action,
      target: options.target,
      summary: options.summary,
      preview: options.preview,
      status: 'pending',
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + ttl).toISOString(),
    };

    const timer = setTimeout(() => {
      this.finalize(id, 'expired', 'system', 'Approval request timed out.');
    }, ttl);
    timer.unref();

    this.entries.set(id, {
      record,
      expiresAtMs: now + ttl,
      timer,
      waiters: [],
    });
    const copy = { ...record };
    this.emit('created', copy);
    return copy;
  }

  waitForDecision(id: string): Promise<ApprovalRequest> {
    const entry = this.entries.get(id);
    if (!entry) {
      const past = this.history.find((h) => h.id === id);
      if (past) return Promise.resolve({ ...past });
      return Promise.reject(new Error(`Approval request "${id}" not found.`));
    }
    if (entry.record.status !== 'pending') {
      return Promise.resolve({ ...entry.record });
    }
    return new Promise<ApprovalRequest>((resolve) => {
      entry.timer.ref();
      entry.waiters.push(resolve);
    });
  }

  approve(id: string, decidedBy = 'human'): ApprovalRequest {
    const res = this.finalize(id, 'approved', decidedBy);
    if (!res) {
      throw new Error(`Pending approval request "${id}" not found or already resolved.`);
    }
    return res;
  }

  deny(id: string, reason = 'Denied by user.', decidedBy = 'human'): ApprovalRequest {
    const res = this.finalize(id, 'denied', decidedBy, reason);
    if (!res) {
      throw new Error(`Pending approval request "${id}" not found or already resolved.`);
    }
    return res;
  }

  get(id: string): ApprovalRequest | null {
    const active = this.entries.get(id);
    if (active) return { ...active.record };
    const past = this.history.find((h) => h.id === id);
    return past ? { ...past } : null;
  }

  list(includeHistory = false): { pending: ApprovalRequest[]; recent: ApprovalRequest[] } {
    const pending = Array.from(this.entries.values())
      .map((e) => ({ ...e.record }))
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
    return {
      pending,
      recent: includeHistory ? this.history.slice(0, 30).map((h) => ({ ...h })) : [],
    };
  }

  clearAll(): void {
    for (const id of Array.from(this.entries.keys())) {
      this.finalize(id, 'expired', 'system', 'Daemon stopped.');
    }
  }
}
