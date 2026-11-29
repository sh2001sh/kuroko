import { randomUUID } from 'node:crypto';

export type IpcStatus =
  | 'READY'
  | 'OAUTH_CONSENT'
  | 'HUMAN_ACTION_REQUIRED'
  | 'BLOCKED_BY_POLICY'
  | 'POLICY_TAMPERED'
  | 'ERROR';

export interface IpcRequest {
  id: string;
  method: string;
  params: Record<string, unknown>;
}

export interface IpcResponse<T = unknown> {
  id: string;
  ok: boolean;
  status: IpcStatus;
  meta?: Record<string, unknown>;
  data?: T;
  error?: string;
}

export function createIpcRequest(method: string, params: Record<string, unknown> = {}): IpcRequest {
  return {
    id: `req_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
    method,
    params,
  };
}

export function encodeNdjson(msg: unknown): string {
  return `${JSON.stringify(msg)}\n`;
}
