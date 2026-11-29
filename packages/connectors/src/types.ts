import type { KurokoConfig, KurokoPaths, KurokoPolicy } from '@kuroko/core';
import type { VaultProvider } from '@kuroko/vault';

export interface ConnectorParamSpec {
  name: string;
  required: boolean;
  description: string;
}

export interface ConnectorActionSpec {
  name: string;
  risk: 'read' | 'act';
  summary: string;
  params: ConnectorParamSpec[];
}

export interface ConnectorDescriptor {
  name: string;
  version: string;
  summary: string;
  enabled: boolean;
  actions: ConnectorActionSpec[];
}

export interface ConnectorContext {
  paths: KurokoPaths;
  config: KurokoConfig;
  policy: KurokoPolicy;
  vault: VaultProvider;
}

export interface ConnectorExecutionResult {
  ok: boolean;
  untrusted?: boolean;
  data?: unknown;
  text?: string;
  error?: string;
}

export interface Connector {
  readonly descriptor: ConnectorDescriptor;
  execute(
    action: string,
    params: Record<string, unknown>,
    ctx: ConnectorContext,
  ): Promise<ConnectorExecutionResult>;
}
