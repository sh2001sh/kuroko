import type { KurokoConfig, KurokoPaths, VaultProviderType } from '@kuroko/core';
import { BitwardenCliVault } from './bitwarden-vault.js';
import { EnvelopeVault } from './envelope-vault.js';
import { OnePasswordCliVault } from './onepassword-vault.js';
import type { VaultProvider } from './types.js';

export function createVaultProvider(paths: KurokoPaths, config: KurokoConfig): VaultProvider {
  const envOverride = process.env.KUROKO_VAULT_PROVIDER as VaultProviderType | undefined;
  const effective: VaultProviderType = envOverride || config.vault.provider;

  switch (effective) {
    case 'os-keychain':
    case 'file-key':
    case 'memory':
      return new EnvelopeVault(paths, effective);
    case '1password-cli':
      return new OnePasswordCliVault(config.vault.onepassword);
    case 'bitwarden-cli':
      return new BitwardenCliVault(config.vault.bitwarden);
    default:
      throw new Error(`Unsupported vault provider: ${String(effective)}`);
  }
}
