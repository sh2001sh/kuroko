import { randomUUID } from 'node:crypto';

export type IpcStatus =
  | 'READY'
  | 'OAUTH_CONSENT'
  | 'HUMAN_ACTION_REQUIRED'
  | 'PENDING_APPROVAL'
  | 'BLOCKED_BY_POLICY'
  | 'POLICY_TAMPERED'
  | 'ADMIN_AUTH_REQUIRED'
  | 'AGENT_AUTH_REQUIRED'
  | 'ERROR';

export interface IpcRequest {
  id: string;
  method: string;
  params: Record<string, unknown>;
  adminToken?: string;
  agentToken?: string;
}

export interface IpcResponse<T = unknown> {
  id: string;
  ok: boolean;
  status: IpcStatus;
  meta?: Record<string, unknown>;
  data?: T;
  error?: string;
}

export function createIpcRequest(
  method: string,
  params: Record<string, unknown> = {},
  adminToken?: string,
  agentToken?: string,
): IpcRequest {
  const req: IpcRequest = {
    id: `req_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
    method,
    params,
  };
  if (adminToken) req.adminToken = adminToken;
  if (agentToken) req.agentToken = agentToken;
  return req;
}

export function encodeNdjson(msg: unknown): string {
  return `${JSON.stringify(msg)}\n`;
}
