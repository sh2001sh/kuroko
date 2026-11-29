import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { KurokoConfig } from '@kuroko/core';

export interface HostChromeProfileInfo {
  userDataDir: string;
  profileDirName: string;
  profilePath: string;
  displayName: string;
  browser: string;
}

function getCandidateUserDataDirs(): Array<{ browser: string; dir: string }> {
  const home = os.homedir();
  if (process.platform === 'darwin') {
    const appSupport = path.join(home, 'Library', 'Application Support');
    return [
      { browser: 'Google Chrome', dir: path.join(appSupport, 'Google', 'Chrome') },
      { browser: 'Microsoft Edge', dir: path.join(appSupport, 'Microsoft Edge') },
      { browser: 'Brave', dir: path.join(appSupport, 'BraveSoftware', 'Brave-Browser') },
      { browser: 'Chromium', dir: path.join(appSupport, 'Chromium') },
    ];
  }
  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA ?? path.join(home, 'AppData', 'Local');
    return [
      { browser: 'Google Chrome', dir: path.join(localAppData, 'Google', 'Chrome', 'User Data') },
      { browser: 'Microsoft Edge', dir: path.join(localAppData, 'Microsoft', 'Edge', 'User Data') },
      {
        browser: 'Brave',
        dir: path.join(localAppData, 'BraveSoftware', 'Brave-Browser', 'User Data'),
      },
      { browser: 'Chromium', dir: path.join(localAppData, 'Chromium', 'User Data') },
    ];
  }
  const configHome = process.env.XDG_CONFIG_HOME ?? path.join(home, '.config');
  return [
    { browser: 'Google Chrome', dir: path.join(configHome, 'google-chrome') },
    { browser: 'Microsoft Edge', dir: path.join(configHome, 'microsoft-edge') },
    { browser: 'Brave', dir: path.join(configHome, 'BraveSoftware', 'Brave-Browser') },
    { browser: 'Chromium', dir: path.join(configHome, 'chromium') },
  ];
}

export function listHostBrowserProfiles(userDataDir: string, browserName = 'Chrome'): HostChromeProfileInfo[] {
  const results: HostChromeProfileInfo[] = [];
  const localStatePath = path.join(userDataDir, 'Local State');

  if (fs.existsSync(localStatePath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(localStatePath, 'utf8')) as {
        profile?: { info_cache?: Record<string, { name?: string }> };
      };
      const cache = parsed.profile?.info_cache ?? {};
      for (const [dirName, info] of Object.entries(cache)) {
        const profilePath = path.join(userDataDir, dirName);
        if (fs.existsSync(profilePath)) {
          results.push({
            userDataDir,
            profileDirName: dirName,
            profilePath,
            displayName: info?.name ?? dirName,
            browser: browserName,
          });
        }
      }
    } catch {
      // fall through to Default check
    }
  }

  if (results.length === 0) {
    const defaultDir = path.join(userDataDir, 'Default');
    if (fs.existsSync(defaultDir)) {
      results.push({
        userDataDir,
        profileDirName: 'Default',
        profilePath: defaultDir,
        displayName: 'Default',
        browser: browserName,
      });
    }
  }

  return results;
}

export function resolveHostChromeProfile(config: KurokoConfig): HostChromeProfileInfo | null {
  const configuredPath = config.host_bridge.chrome_profile_path;
  const preferredProfile = config.host_bridge.chrome_profile_name || 'Default';

  if (configuredPath && configuredPath !== 'auto') {
    const resolved = path.resolve(configuredPath);
    if (!fs.existsSync(resolved)) return null;
    // Allow pointing either directly at a profile dir (contains History/Bookmarks) or User Data dir
    if (fs.existsSync(path.join(resolved, 'History')) || fs.existsSync(path.join(resolved, 'Bookmarks'))) {
      return {
        userDataDir: path.dirname(resolved),
        profileDirName: path.basename(resolved),
        profilePath: resolved,
        displayName: path.basename(resolved),
        browser: 'Custom',
      };
    }
    const profiles = listHostBrowserProfiles(resolved, 'Custom');
    return profiles.find((p) => p.profileDirName === preferredProfile) ?? profiles[0] ?? null;
  }

  for (const cand of getCandidateUserDataDirs()) {
    if (!fs.existsSync(cand.dir)) continue;
    const profiles = listHostBrowserProfiles(cand.dir, cand.browser);
    if (profiles.length === 0) continue;
    const exact = profiles.find(
      (p) =>
        p.profileDirName.toLowerCase() === preferredProfile.toLowerCase() ||
        p.displayName.toLowerCase() === preferredProfile.toLowerCase(),
    );
    return exact ?? profiles[0] ?? null;
  }

  return null;
}
