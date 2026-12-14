import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import type { KurokoConfig, KurokoPaths } from '@kuroko/core';
import type { CdpClient } from '../cdp-client.js';
import type {
  EngineAdapter,
  EngineDetectionResult,
  EngineLaunchOptions,
  LaunchedEngineInstance,
} from './adapter.js';

function findInPath(binaryNames: string[]): string | null {
  const pathDirs = (process.env.PATH || process.env.Path || '').split(path.delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    for (const name of binaryNames) {
      const candidate = path.join(dir, name);
      try {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return candidate;
        }
      } catch {
        // ignore unreadable dir
      }
    }
  }
  return null;
}

async function allocateFreeLoopbackPort(): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address() as { port: number };
      const port = addr.port;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForLightpandaWsUrl(port: number, timeoutMs = 8_000): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  const fallbackWs = `ws://127.0.0.1:${port}/`;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`http://127.0.0.1:${port}/json/version`, {
        signal: AbortSignal.timeout(800),
      });
      if (resp.ok) {
        const json = (await resp.json()) as { webSocketDebuggerUrl?: string };
        return json.webSocketDebuggerUrl || fallbackWs;
      }
    } catch {
      // retry until ready
    }
    // Some Lightpanda builds accept direct WS on root without /json/version
    try {
      await new Promise<void>((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port });
        sock.once('connect', () => {
          sock.destroy();
          resolve();
        });
        sock.once('error', (err) => {
          sock.destroy();
          reject(err);
        });
      });
      return fallbackWs;
    } catch {
      // wait
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for Lightpanda CDP server on 127.0.0.1:${port}`);
}

/**
 * Zero-pixel, ultra-fast CDP engine adapter for Lightpanda (https://lightpanda.io).
 * Intended for stateless public reads and high-throughput semantic extraction.
 */
export class LightpandaEngineAdapter implements EngineAdapter {
  readonly kind = 'lightpanda' as const;
  readonly supportsWatch = false;
  readonly supportsPersistentAuth = false;
  readonly supportsResourceBlocking = false;

  detect(paths: KurokoPaths, config: KurokoConfig): EngineDetectionResult {
    const configured = config.browser.lightpanda_executable;
    if (configured && configured !== 'auto' && fs.existsSync(configured)) {
      return {
        engine: 'lightpanda',
        available: true,
        name: 'Lightpanda',
        executablePath: configured,
        source: 'configured',
        detail: `Lightpanda [configured] at ${configured}`,
      };
    }

    const binNames = process.platform === 'win32' ? ['lightpanda.exe', 'lightpanda'] : ['lightpanda'];
    for (const bin of binNames) {
      const managed = path.join(paths.browsersDir, 'lightpanda', bin);
      if (fs.existsSync(managed)) {
        return {
          engine: 'lightpanda',
          available: true,
          name: 'Lightpanda',
          executablePath: managed,
          source: 'managed',
          detail: `Lightpanda [managed] at ${managed}`,
        };
      }
    }

    const fromPath = findInPath(binNames);
    if (fromPath) {
      return {
        engine: 'lightpanda',
        available: true,
        name: 'Lightpanda',
        executablePath: fromPath,
        source: 'system',
        detail: `Lightpanda [PATH] at ${fromPath}`,
      };
    }

    return {
      engine: 'lightpanda',
      available: false,
      name: 'Lightpanda',
      detail: 'Lightpanda binary not installed (optional zero-pixel engine; falls back to Chromium Lite).',
    };
  }

  async launch(options: EngineLaunchOptions): Promise<LaunchedEngineInstance> {
    const detected = this.detect(options.paths, options.config);
    if (!detected.available || !detected.executablePath) {
      throw new Error(detected.detail);
    }

    const port = await allocateFreeLoopbackPort();
    const child = spawn(detected.executablePath, ['serve', '--host', '127.0.0.1', '--port', String(port)], {
      stdio: ['ignore', 'ignore', 'ignore'],
      windowsHide: true,
    });

    try {
      const wsUrl = await waitForLightpandaWsUrl(port, 8_000);
      return {
        engine: 'lightpanda',
        profileName: options.profileName,
        profileDir: path.join(options.paths.profilesDir, options.profileName),
        executablePath: detected.executablePath,
        mode: 'headless',
        transport: 'port',
        port,
        wsUrl,
        child,
        pid: child.pid,
        supportsWatch: false,
        supportsPersistentAuth: false,
        supportsResourceBlocking: false,
      };
    } catch (err) {
      try {
        child.kill();
      } catch {
        // ignore
      }
      throw err;
    }
  }

  async connect(cdp: CdpClient, instance: LaunchedEngineInstance): Promise<void> {
    await cdp.connect(instance.wsUrl);
  }
}
