export interface SecretMetadata {
  key: string;
  site?: string;
  field?: string;
  createdAt: string;
  updatedAt: string;
  length: number;
  mask: string;
}

export interface PasswordGenOptions {
  length?: number;
  symbols?: boolean;
}

export interface VaultHealth {
  ok: boolean;
  backend: string;
  detail: string;
}

export interface VaultProvider {
  listMeta(): Promise<SecretMetadata[]>;
  hasSecret(key: string): Promise<boolean>;
  setSecret(
    key: string,
    value: string,
    meta?: { site?: string; field?: string },
  ): Promise<SecretMetadata>;
  deleteSecret(key: string): Promise<boolean>;
  generateAndStoreSecret(
    key: string,
    options?: PasswordGenOptions & { site?: string; field?: string },
  ): Promise<SecretMetadata>;
  /**
   * INTERNAL ONLY: never expose directly over CLI output or external IPC.
   */
  getSecretInternal(key: string): Promise<string | null>;
  healthCheck(): Promise<VaultHealth>;
}
