import type { KurokoConfig, KurokoPaths } from '@kuroko/core';
import { detectBrowserExecutable, launchIsolatedBrowser } from '../browser-launcher.js';
import type { CdpClient } from '../cdp-client.js';
import type {
  EngineAdapter,
  EngineDetectionResult,
  EngineLaunchOptions,
  LaunchedEngineInstance,
} from './adapter.js';

export class ChromiumEngineAdapter implements EngineAdapter {
  readonly kind = 'chromium' as const;
  readonly supportsWatch = true;
  readonly supportsPersistentAuth = true;
  readonly supportsResourceBlocking = true;

  detect(paths: KurokoPaths, config: KurokoConfig): EngineDetectionResult {
    const found = detectBrowserExecutable(paths, config);
    if (!found) {
      return {
        engine: 'chromium',
        available: false,
        name: 'Chromium',
        detail: 'No Chromium browser found. Run "kuroko browser install" or set browser.executable.',
      };
    }
    return {
      engine: 'chromium',
      available: true,
      name: found.name,
      executablePath: found.executablePath,
      source: found.source,
      detail: `${found.name} [${found.source}] at ${found.executablePath}`,
    };
  }

  async launch(options: EngineLaunchOptions): Promise<LaunchedEngineInstance> {
    const launched = await launchIsolatedBrowser({
      paths: options.paths,
      config: options.config,
      profileName: options.profileName,
      modeOverride: options.modeOverride,
    });
    return {
      ...launched,
      engine: 'chromium',
      supportsWatch: true,
      supportsPersistentAuth: true,
      supportsResourceBlocking: true,
    };
  }

  async connect(cdp: CdpClient, instance: LaunchedEngineInstance): Promise<void> {
    if (instance.transport === 'pipe' && instance.pipeWrite && instance.pipeRead) {
      await cdp.connectPipe(instance.pipeWrite, instance.pipeRead);
      return;
    }
    await cdp.connect(instance.wsUrl);
  }
}
