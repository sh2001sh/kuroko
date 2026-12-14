import type { ChildProcess } from 'node:child_process';
import type { Readable, Writable } from 'node:stream';
import type { BrowserEnginePreference, BrowserMode, KurokoConfig, KurokoPaths } from '@kuroko/core';
import type { CdpClient } from '../cdp-client.js';

export type EngineKind = 'chromium' | 'lightpanda';

export interface EngineLaunchOptions {
  paths: KurokoPaths;
  config: KurokoConfig;
  profileName: string;
  modeOverride?: BrowserMode;
}

export interface LaunchedEngineInstance {
  engine: EngineKind;
  profileName: string;
  profileDir: string;
  executablePath: string;
  mode: BrowserMode;
  transport: 'pipe' | 'port';
  port: number;
  wsUrl: string;
  pipeWrite?: Writable;
  pipeRead?: Readable;
  child?: ChildProcess;
  pid?: number;
  supportsWatch: boolean;
  supportsPersistentAuth: boolean;
  supportsResourceBlocking: boolean;
}

export interface EngineDetectionResult {
  engine: EngineKind;
  available: boolean;
  name: string;
  executablePath?: string;
  source?: string;
  detail: string;
}

export interface EngineAdapter {
  readonly kind: EngineKind;
  readonly supportsWatch: boolean;
  readonly supportsPersistentAuth: boolean;
  readonly supportsResourceBlocking: boolean;
  detect(paths: KurokoPaths, config: KurokoConfig): EngineDetectionResult;
  launch(options: EngineLaunchOptions): Promise<LaunchedEngineInstance>;
  connect(cdp: CdpClient, instance: LaunchedEngineInstance): Promise<void>;
}

/**
 * Default URL patterns blocked in AI Lite Mode to cut page-load latency & bandwidth
 * (automatically suspended when taking screenshots or running interactive Live Watch).
 */
export const AI_LITE_BLOCKED_URL_PATTERNS: string[] = [
  '*.woff',
  '*.woff2',
  '*.ttf',
  '*.otf',
  '*.eot',
  '*.mp4',
  '*.webm',
  '*.ogg',
  '*.mp3',
  '*.wav',
  '*.m3u8',
  '*.ts',
  '*://www.google-analytics.com/*',
  '*://analytics.google.com/*',
  '*://www.googletagmanager.com/*',
  '*://connect.facebook.net/*',
  '*://static.hotjar.com/*',
  '*://cdn.segment.com/*',
  '*://api.mixpanel.com/*',
  '*://browser.sentry-cdn.com/*',
  '*://doubleclick.net/*',
  '*://*.doubleclick.net/*',
  '*://googlesyndication.com/*',
  '*://*.googlesyndication.com/*',
];

/**
 * Lightweight Stealth initialization script injected before page scripts run.
 * Keeps standard browser surfaces coherent while avoiding noisy CDP fingerprinting.
 */
export function createStealthInitScript(): string {
  return `(() => {
  try {
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined, configurable: true });
  } catch {}
  try {
    if (!window.chrome) {
      Object.defineProperty(window, 'chrome', {
        value: { runtime: {}, app: { isInstalled: false } },
        configurable: true,
      });
    }
  } catch {}
  try {
    if (!navigator.languages || navigator.languages.length === 0) {
      Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'], configurable: true });
    }
  } catch {}
})();`;
}

export function resolveDesiredEngine(options: {
  requested?: BrowserEnginePreference;
  configEngine?: BrowserEnginePreference;
  requiresAuth: boolean;
  lightpandaAvailable: boolean;
}): EngineKind {
  const pref = options.requested ?? options.configEngine ?? 'auto';
  if (pref === 'chromium') return 'chromium';
  if (pref === 'lightpanda') {
    if (options.requiresAuth) return 'chromium'; // Persistent authenticated sessions stay on Chromium
    return options.lightpandaAvailable ? 'lightpanda' : 'chromium';
  }
  // 'auto': unauthenticated stateless reads can use Lightpanda if installed; authenticated sessions always use Chromium
  if (!options.requiresAuth && options.lightpandaAvailable) {
    return 'lightpanda';
  }
  return 'chromium';
}
