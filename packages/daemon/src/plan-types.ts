import type { BrowserEnginePreference, IpcStatus } from '@kuroko/core';
import type { EngineKind } from './engines/adapter.js';
import type { SnapshotDiffResult, WebMcpToolSummary } from './snapshot-engine.js';

export type ExecPlanStep =
  | { op: 'open'; url: string }
  | { op: 'click'; ref: string; expect?: string; host?: string }
  | { op: 'type'; ref: string; text: string; clear?: boolean; expect?: string }
  | { op: 'select'; ref: string; value: string }
  | { op: 'press'; key: string }
  | { op: 'scroll'; direction?: 'up' | 'down'; amount?: number }
  | { op: 'wait'; ms?: number; text?: string; timeoutMs?: number }
  | {
      op: 'fill_secret';
      ref: string;
      site?: string;
      field?: string;
      key?: string;
      createIfMissing?: boolean;
      expect?: string;
    }
  | { op: 'fill_totp'; ref: string; site?: string; key?: string; expect?: string }
  | {
      op: 'fill_form';
      fields: Record<
        string,
        | string
        | {
            vaultKey?: string;
            site?: string;
            field?: string;
            totp?: boolean;
            createIfMissing?: boolean;
          }
      >;
      submitRef?: string;
      submitExpect?: string;
    }
  | { op: 'upload'; ref: string; filePath: string; expect?: string }
  | { op: 'webmcp'; tool: string; args?: Record<string, unknown> }
  | { op: 'capture'; as: string; fromRef?: string; clickCopyRef?: string; expect?: string }
  | { op: 'read'; format?: 'markdown' | 'snapshot' };

export type PlanReturnMode = 'diff' | 'full' | 'markdown' | 'none';

export interface ExecStepResult {
  index: number;
  op: ExecPlanStep['op'];
  ok: boolean;
  summary: string;
  data?: Record<string, unknown>;
  error?: string;
}

export interface ExecPlanResult {
  ok: boolean;
  status: IpcStatus;
  leaseId: string;
  profile: string;
  accountId?: string;
  engine: EngineKind;
  url: string;
  title: string;
  snapId: string;
  completedSteps: number;
  totalSteps: number;
  failedStepIndex?: number;
  error?: string;
  blocker?: { kind: string; detail: string };
  oauth?: { host: string; scopes: string[] };
  stepResults: ExecStepResult[];
  delta?: SnapshotDiffResult;
  markdown?: string;
  webmcpTools?: WebMcpToolSummary[];
  redactedCount: number;
}

export interface SessionLeaseInfo {
  leaseId: string;
  ownerAgentId: string;
  profile: string;
  accountId?: string;
  engine: EngineKind;
  targetId: string;
  url: string;
  title: string;
  snapId?: string;
  distillActive: boolean;
  watchActive: boolean;
  createdAt: string;
  expiresAt: string;
}

export interface OpenLeaseOptions {
  agentId: string;
  profileName: string;
  accountId?: string;
  engine?: BrowserEnginePreference;
  url?: string;
  ttlMs?: number;
  maxConcurrentForAgent?: number;
}

const VALID_OPS = new Set<string>([
  'open',
  'click',
  'type',
  'select',
  'press',
  'scroll',
  'wait',
  'fill_secret',
  'fill_totp',
  'fill_form',
  'upload',
  'webmcp',
  'capture',
  'read',
]);

const READ_ONLY_OPS = new Set<string>(['open', 'scroll', 'wait', 'read']);

export function validateExecPlan(raw: unknown): ExecPlanStep[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error('Plan must be a non-empty JSON array of step objects.');
  }
  if (raw.length > 30) {
    throw new Error(`Plan exceeds maximum step limit (30 steps max, got ${raw.length}).`);
  }
  const steps: ExecPlanStep[] = [];
  for (let i = 0; i < raw.length; i++) {
    const item = raw[i];
    if (!item || typeof item !== 'object') {
      throw new Error(`Plan step #${i} must be an object.`);
    }
    const op = String((item as Record<string, unknown>).op ?? '').trim();
    if (!VALID_OPS.has(op)) {
      throw new Error(
        `Invalid op "${op}" at plan step #${i}. Valid ops: ${Array.from(VALID_OPS).join(', ')}.`,
      );
    }
    steps.push(item as ExecPlanStep);
  }
  return steps;
}

export function planContainsWriteStep(
  steps: ExecPlanStep[],
  readOnlyWebMcpNames?: Set<string>,
): boolean {
  for (const step of steps) {
    if (READ_ONLY_OPS.has(step.op)) continue;
    if (step.op === 'webmcp' && readOnlyWebMcpNames?.has(step.tool)) continue;
    return true;
  }
  return false;
}

export function summarizeExecPlanForApproval(steps: ExecPlanStep[]): string {
  return steps
    .map((s, i) => {
      switch (s.op) {
        case 'open':
          return `${i + 1}. open ${s.url}`;
        case 'click':
          return `${i + 1}. click ${s.ref}${s.expect ? ` ("${s.expect}")` : ''}`;
        case 'type':
          return `${i + 1}. type ${s.ref} (${s.text.length} chars)`;
        case 'fill_secret':
          return `${i + 1}. fill_secret ${s.ref} (${s.key ?? s.site ?? 'site-bound'})`;
        case 'fill_totp':
          return `${i + 1}. fill_totp ${s.ref} (${s.key ?? s.site ?? 'site-bound'})`;
        case 'fill_form':
          return `${i + 1}. fill_form (${Object.keys(s.fields ?? {}).join(', ')})${s.submitRef ? ` + submit ${s.submitRef}` : ''}`;
        case 'select':
          return `${i + 1}. select ${s.ref}="${s.value}"`;
        case 'webmcp':
          return `${i + 1}. webmcp ${s.tool}(${Object.keys(s.args ?? {}).join(', ')})`;
        case 'upload':
          return `${i + 1}. upload ${s.ref} <- ${s.filePath}`;
        case 'capture':
          return `${i + 1}. capture -> vault://${s.as}`;
        default:
          return `${i + 1}. ${s.op}`;
      }
    })
    .join('\n');
}
