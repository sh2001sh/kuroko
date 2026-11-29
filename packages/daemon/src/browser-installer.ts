import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { promisify } from 'node:util';
import type { KurokoPaths } from '@kuroko/core';
import { findManagedBrowser } from './browser-launcher.js';

const execFileAsync = promisify(execFile);

export const DEFAULT_CFT_METADATA_URL =
  'https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json';

export type CftChannel = 'Stable' | 'Beta' | 'Dev' | 'Canary';
export type CftPlatform = 'win64' | 'win32' | 'mac-arm64' | 'mac-x64' | 'linux64';

export interface CftReleaseInfo {
  channel: CftChannel;
  version: string;
  platform: CftPlatform;
  downloadUrl: string;
}

export interface BrowserInstallResult {
  channel: CftChannel;
  version: string;
  platform: CftPlatform;
  downloadUrl: string;
  installDir: string;
  executablePath?: string;
  dryRun: boolean;
}

export function resolveCurrentCftPlatform(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): CftPlatform {
  if (platform === 'win32') {
    return arch === 'ia32' ? 'win32' : 'win64';
  }
  if (platform === 'darwin') {
    return arch === 'arm64' ? 'mac-arm64' : 'mac-x64';
  }
  if (platform === 'linux' && arch === 'x64') {
    return 'linux64';
  }
  throw new Error(
    `Chrome for Testing does not publish official prebuilt binaries for ${platform}/${arch}. Configure browser.executable manually in config.yaml.`,
  );
}

export async function resolveChromeForTestingRelease(options: {
  channel?: CftChannel;
  platform?: CftPlatform;
  metadataUrl?: string;
} = {}): Promise<CftReleaseInfo> {
  const channel: CftChannel = options.channel ?? 'Stable';
  const platform = options.platform ?? resolveCurrentCftPlatform();
  const metadataUrl = options.metadataUrl ?? DEFAULT_CFT_METADATA_URL;

  const res = await fetch(metadataUrl);
  if (!res.ok) {
    throw new Error(`Failed to fetch Chrome for Testing release metadata (${res.status}) from ${metadataUrl}`);
  }

  const json = (await res.json()) as {
    channels?: Record<
      string,
      {
        version?: string;
        downloads?: {
          chrome?: Array<{ platform: string; url: string }>;
        };
      }
    >;
  };

  const entry = json.channels?.[channel];
  if (!entry?.version || !Array.isArray(entry.downloads?.chrome)) {
    throw new Error(`Channel "${channel}" not found in Chrome for Testing metadata.`);
  }

  const dl = entry.downloads.chrome.find((d) => d.platform === platform);
  if (!dl?.url) {
    throw new Error(`No Chrome for Testing download found for platform "${platform}" in channel "${channel}".`);
  }

  return {
    channel,
    version: entry.version,
    platform,
    downloadUrl: dl.url,
  };
}

async function extractZipArchive(zipPath: string, destDir: string): Promise<void> {
  fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });

  if (process.platform === 'win32') {
    try {
      await execFileAsync('tar.exe', ['-xf', zipPath, '-C', destDir], { windowsHide: true });
      return;
    } catch {
      const escZip = zipPath.replace(/'/g, "''");
      const escDest = destDir.replace(/'/g, "''");
      await execFileAsync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          `Expand-Archive -LiteralPath '${escZip}' -DestinationPath '${escDest}' -Force`,
        ],
        { windowsHide: true },
      );
      return;
    }
  }

  if (process.platform === 'darwin') {
    try {
      await execFileAsync('ditto', ['-xk', zipPath, destDir]);
      return;
    } catch {
      await execFileAsync('unzip', ['-oq', zipPath, '-d', destDir]);
      return;
    }
  }

  try {
    await execFileAsync('unzip', ['-oq', zipPath, '-d', destDir]);
  } catch {
    await execFileAsync('tar', ['-xf', zipPath, '-C', destDir]);
  }
}

export async function installChromeForTesting(options: {
  paths: KurokoPaths;
  channel?: CftChannel;
  platform?: CftPlatform;
  metadataUrl?: string;
  dryRun?: boolean;
  onStatus?: (msg: string) => void;
}): Promise<BrowserInstallResult> {
  const release = await resolveChromeForTestingRelease({
    channel: options.channel,
    platform: options.platform,
    metadataUrl: options.metadataUrl,
  });

  const installDir = path.join(options.paths.browsersDir, `cft-${release.version}`);

  if (options.dryRun) {
    return {
      ...release,
      installDir,
      dryRun: true,
    };
  }

  fs.mkdirSync(installDir, { recursive: true, mode: 0o700 });
  const existingExe = findManagedBrowser(installDir);
  if (existingExe) {
    return {
      ...release,
      installDir,
      executablePath: existingExe,
      dryRun: false,
    };
  }

  const zipPath = path.join(installDir, 'chrome.zip');
  options.onStatus?.(`Downloading Chrome for Testing ${release.version} (${release.platform})...`);

  const dlRes = await fetch(release.downloadUrl);
  if (!dlRes.ok || !dlRes.body) {
    throw new Error(`Failed to download Chrome for Testing archive (${dlRes.status}) from ${release.downloadUrl}`);
  }

  try {
    const nodeStream = Readable.fromWeb(dlRes.body as unknown as import('node:stream/web').ReadableStream);
    await pipeline(nodeStream, fs.createWriteStream(zipPath));

    options.onStatus?.(`Extracting archive into ${installDir}...`);
    await extractZipArchive(zipPath, installDir);
  } finally {
    if (fs.existsSync(zipPath)) {
      try {
        fs.unlinkSync(zipPath);
      } catch {
        // ignore cleanup error
      }
    }
  }

  const executablePath = findManagedBrowser(installDir);
  if (!executablePath) {
    throw new Error(`Extracted Chrome for Testing into ${installDir}, but could not locate browser executable.`);
  }

  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(executablePath, 0o755);
    } catch {
      // ignore
    }
  }

  return {
    ...release,
    installDir,
    executablePath,
    dryRun: false,
  };
}
