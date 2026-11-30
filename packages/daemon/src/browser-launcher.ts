import { execFile, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { promisify } from 'node:util';
import type { BrowserMode, KurokoConfig, KurokoPaths } from '@kuroko/core';
import { getProfileDir } from '@kuroko/core';

const execFileAsync = promisify(execFile);

export interface DetectedBrowser {
  name: string;
  executablePath: string;
  source: 'configured' | 'managed' | 'system';
}

export interface LaunchedBrowser {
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
}

function getSystemBrowserCandidates(): Array<{ name: string; paths: string[] }> {
  if (process.platform === 'darwin') {
    return [
      {
        name: 'Google Chrome',
        paths: ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'],
      },
      {
        name: 'Microsoft Edge',
        paths: ['/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge'],
      },
      {
        name: 'Brave Browser',
        paths: ['/Applications/Brave Browser.app/Contents/MacOS/Brave Browser'],
      },
      {
        name: 'Chromium',
        paths: ['/Applications/Chromium.app/Contents/MacOS/Chromium'],
      },
    ];
  }

  if (process.platform === 'win32') {
    const pf = process.env.ProgramFiles ?? 'C:\\Program Files';
    const pf86 = process.env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)';
    const local = process.env.LOCALAPPDATA ?? '';
    return [
      {
        name: 'Google Chrome',
        paths: [
          path.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
          path.join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
          local ? path.join(local, 'Google', 'Chrome', 'Application', 'chrome.exe') : '',
        ].filter(Boolean),
      },
      {
        name: 'Microsoft Edge',
        paths: [
          path.join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
          path.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        ],
      },
      {
        name: 'Brave Browser',
        paths: [
          path.join(pf, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
          local ? path.join(local, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe') : '',
        ].filter(Boolean),
      },
    ];
  }

  return [
    {
      name: 'Google Chrome',
      paths: ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable'],
    },
    {
      name: 'Microsoft Edge',
      paths: ['/usr/bin/microsoft-edge', '/usr/bin/microsoft-edge-stable'],
    },
    {
      name: 'Brave Browser',
      paths: ['/usr/bin/brave-browser'],
    },
    {
      name: 'Chromium',
      paths: ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/snap/bin/chromium'],
    },
  ];
}

export function findManagedBrowser(browsersDir: string): string | null {
  if (!fs.existsSync(browsersDir)) return null;
  const targets =
    process.platform === 'win32'
      ? ['chrome.exe']
      : process.platform === 'darwin'
        ? ['Google Chrome for Testing', 'Chromium']
        : ['chrome'];

  const walk = (dir: string, depth: number): string | null => {
    if (depth > 5) return null;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isFile() && targets.includes(entry.name)) return full;
      if (entry.isDirectory()) {
        const hit = walk(full, depth + 1);
        if (hit) return hit;
      }
    }
    return null;
  };
  return walk(browsersDir, 0);
}

export function detectBrowserExecutable(
  paths: KurokoPaths,
  config: KurokoConfig,
): DetectedBrowser | null {
  const configured = config.browser.executable;
  if (configured && configured !== 'auto' && configured !== 'managed') {
    if (fs.existsSync(configured)) {
      return { name: path.basename(configured), executablePath: configured, source: 'configured' };
    }
    throw new Error(`Configured browser executable does not exist: ${configured}`);
  }

  if (configured === 'managed') {
    const managed = findManagedBrowser(paths.browsersDir);
    return managed ? { name: 'Chrome for Testing', executablePath: managed, source: 'managed' } : null;
  }

  for (const candidate of getSystemBrowserCandidates()) {
    for (const p of candidate.paths) {
      if (fs.existsSync(p)) {
        return { name: candidate.name, executablePath: p, source: 'system' };
      }
    }
  }

  const managed = findManagedBrowser(paths.browsersDir);
  if (managed) {
    return { name: 'Chrome for Testing', executablePath: managed, source: 'managed' };
  }
  return null;
}

function hexColorToSignedArgb(hex: string): number {
  const clean = hex.replace(/^#/, '');
  const r = parseInt(clean.slice(0, 2), 16) || 76;
  const g = parseInt(clean.slice(2, 4), 16) || 29;
  const b = parseInt(clean.slice(4, 6), 16) || 149;
  const unsigned = ((0xff << 24) | (r << 16) | (g << 8) | b) >>> 0;
  return unsigned | 0; // signed 32-bit int as Chrome Preferences expects
}

export function prepareIsolatedProfile(profileDir: string, themeColor: string): void {
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  const firstRunFile = path.join(profileDir, 'First Run');
  if (!fs.existsSync(firstRunFile)) {
    fs.writeFileSync(firstRunFile, '', { encoding: 'utf8' });
  }

  const defaultDir = path.join(profileDir, 'Default');
  fs.mkdirSync(defaultDir, { recursive: true, mode: 0o700 });
  const prefsPath = path.join(defaultDir, 'Preferences');

  let prefs: Record<string, unknown> = {};
  if (fs.existsSync(prefsPath)) {
    try {
      prefs = JSON.parse(fs.readFileSync(prefsPath, 'utf8')) as Record<string, unknown>;
    } catch {
      prefs = {};
    }
  }

  const argb = hexColorToSignedArgb(themeColor);
  const browserObj = (prefs.browser ?? {}) as Record<string, unknown>;
  const themeObj = (browserObj.theme ?? {}) as Record<string, unknown>;
  if (themeObj.user_color2 === undefined) {
    themeObj.user_color2 = argb;
    themeObj.color_variant2 = 1;
    browserObj.theme = themeObj;
    prefs.browser = browserObj;

    const autogen = (prefs.autogenerated ?? {}) as Record<string, unknown>;
    autogen.theme = { color: argb };
    prefs.autogenerated = autogen;

    const profileObj = (prefs.profile ?? {}) as Record<string, unknown>;
    if (!profileObj.name) {
      profileObj.name = `kuroko (${path.basename(profileDir)})`;
      prefs.profile = profileObj;
    }

    fs.writeFileSync(prefsPath, JSON.stringify(prefs, null, 2), 'utf8');
  }
}

async function waitForDevToolsActivePort(
  profileDir: string,
  timeoutMs = 15_000,
): Promise<{ port: number; wsUrl: string }> {
  const portFile = path.join(profileDir, 'DevToolsActivePort');
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (fs.existsSync(portFile)) {
      try {
        const lines = fs
          .readFileSync(portFile, 'utf8')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        const port = Number(lines[0]);
        const wsPath = lines[1];
        if (Number.isInteger(port) && port > 0 && wsPath?.startsWith('/')) {
          const res = await fetch(`http://127.0.0.1:${port}/json/version`);
          if (res.ok) {
            const info = (await res.json()) as { webSocketDebuggerUrl?: string };
            return {
              port,
              wsUrl: info.webSocketDebuggerUrl ?? `ws://127.0.0.1:${port}${wsPath}`,
            };
          }
        }
      } catch {
        // Still booting; retry shortly
      }
    }
    await new Promise((r) => setTimeout(r, 150));
  }

  throw new Error(
    `Browser failed to write DevToolsActivePort within ${timeoutMs}ms in profile ${profileDir}.`,
  );
}

function escapePsSingleQuoted(s: string): string {
  return `'${s.replace(/'/g, "''")}'`;
}

async function spawnWindowsParkedBrowser(
  executablePath: string,
  args: string[],
): Promise<number | undefined> {
  // Use Win32 CreateProcessW with STARTUPINFO.wShowWindow = SW_SHOWMINNOACTIVE (7)
  // via PowerShell -EncodedCommand (UTF-16LE base64) so quotes & newlines are never mangled.
  const argLine = args
    .map((a) => (/[\s"]/g.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a))
    .join(' ');
  const fullCmd = `"${executablePath}" ${argLine}`;

  const psScript = [
    'Add-Type -TypeDefinition @"',
    'using System;',
    'using System.Runtime.InteropServices;',
    'public static class KurokoWinLaunch {',
    '  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]',
    '  public struct STARTUPINFO {',
    '    public uint cb; public string lpReserved; public string lpDesktop; public string lpTitle;',
    '    public uint dwX; public uint dwY; public uint dwXSize; public uint dwYSize;',
    '    public uint dwXCountChars; public uint dwYCountChars; public uint dwFillAttribute;',
    '    public uint dwFlags; public short wShowWindow; public short cbReserved2;',
    '    public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;',
    '  }',
    '  [StructLayout(LayoutKind.Sequential)]',
    '  public struct PROCESS_INFORMATION {',
    '    public IntPtr hProcess; public IntPtr hThread; public uint dwProcessId; public uint dwThreadId;',
    '  }',
    '  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]',
    '  public static extern bool CreateProcessW(',
    '    string lpApplicationName, string lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,',
    '    bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,',
    '    ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);',
    '  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr hObject);',
    '  public static uint Launch(string app, string cmdLine) {',
    '    STARTUPINFO si = new STARTUPINFO();',
    '    si.cb = (uint)Marshal.SizeOf(typeof(STARTUPINFO));',
    '    si.dwFlags = 0x00000001;',
    '    si.wShowWindow = 7;',
    '    PROCESS_INFORMATION pi;',
    '    if (!CreateProcessW(app, cmdLine, IntPtr.Zero, IntPtr.Zero, false, 0x00000008, IntPtr.Zero, null, ref si, out pi)) {',
    '      throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());',
    '    }',
    '    CloseHandle(pi.hThread);',
    '    CloseHandle(pi.hProcess);',
    '    return pi.dwProcessId;',
    '  }',
    '}',
    '"@',
    `[KurokoWinLaunch]::Launch(${escapePsSingleQuoted(executablePath)}, ${escapePsSingleQuoted(fullCmd)})`,
  ].join('\r\n');

  const encoded = Buffer.from(psScript, 'utf16le').toString('base64');
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
    { windowsHide: true, timeout: 15_000 },
  );
  const parsedPid = Number(stdout.trim());
  return Number.isInteger(parsedPid) && parsedPid > 0 ? parsedPid : undefined;
}

export async function launchIsolatedBrowser(options: {
  paths: KurokoPaths;
  config: KurokoConfig;
  profileName: string;
  modeOverride?: BrowserMode;
}): Promise<LaunchedBrowser> {
  const detected = detectBrowserExecutable(options.paths, options.config);
  if (!detected) {
    throw new Error(
      'No supported Chromium browser (Chrome/Edge/Brave/Chromium) found. Set browser.executable in ~/.kuroko/config.yaml.',
    );
  }

  const profileDir = getProfileDir(options.paths, options.profileName);
  prepareIsolatedProfile(profileDir, options.config.browser.theme_color);

  // Clean stale DevToolsActivePort from any previous crashed session
  const stalePortFile = path.join(profileDir, 'DevToolsActivePort');
  if (fs.existsSync(stalePortFile)) {
    try {
      fs.unlinkSync(stalePortFile);
    } catch {
      // ignore
    }
  }

  const mode = options.modeOverride ?? options.config.browser.mode;
  const usePortTransport = (process.env.KUROKO_CDP_TRANSPORT ?? '').toLowerCase() === 'port';
  const chromeArgs = [
    usePortTransport ? '--remote-debugging-port=0' : '--remote-debugging-pipe',
    `--user-data-dir=${profileDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-timer-throttling',
    '--disable-backgrounding-occluded-windows',
    '--disable-renderer-backgrounding',
    '--disable-blink-features=AutomationControlled',
    '--disable-features=Translate',
    '--window-size=1280,900',
  ];

  if (options.config.browser.mute_audio) {
    chromeArgs.push('--mute-audio');
  }
  if (mode === 'headless') {
    chromeArgs.push('--headless=new');
  } else if (!usePortTransport) {
    chromeArgs.push('--start-minimized');
  }
  chromeArgs.push('about:blank');

  // Default hardened mode: private parent-child --remote-debugging-pipe (zero TCP port, zero DevToolsActivePort file!)
  if (!usePortTransport) {
    const child = spawn(detected.executablePath, chromeArgs, {
      stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'],
      windowsHide: mode === 'headless',
    });
    const pipeWrite = child.stdio[3] as Writable | null;
    const pipeRead = child.stdio[4] as Readable | null;
    if (!pipeWrite || !pipeRead) {
      try {
        child.kill();
      } catch {
        // ignore
      }
      throw new Error('Failed to open private CDP debugging pipe (fd 3 / fd 4) to Chromium.');
    }
    return {
      profileName: options.profileName,
      profileDir,
      executablePath: detected.executablePath,
      mode,
      transport: 'pipe',
      port: 0,
      wsUrl: 'pipe://private',
      pipeWrite,
      pipeRead,
      child,
      pid: child.pid,
    };
  }

  let pid: number | undefined;

  if (mode === 'parked' && process.platform === 'darwin' && detected.executablePath.includes('.app/Contents/MacOS/')) {
    const appPath = detected.executablePath.slice(
      0,
      detected.executablePath.indexOf('.app/Contents/MacOS/') + 4,
    );
    const child = spawn('open', ['-g', '-n', '-a', appPath, '--args', ...chromeArgs], {
      detached: true,
      stdio: 'ignore',
    });
    child.unref();
  } else if (mode === 'parked' && process.platform === 'win32') {
    pid = await spawnWindowsParkedBrowser(detected.executablePath, chromeArgs);
  } else {
    const child = spawn(detected.executablePath, chromeArgs, {
      detached: true,
      stdio: 'ignore',
      windowsHide: mode === 'headless',
    });
    child.unref();
    pid = child.pid;
  }

  const { port, wsUrl } = await waitForDevToolsActivePort(profileDir);
  return {
    profileName: options.profileName,
    profileDir,
    executablePath: detected.executablePath,
    mode,
    transport: 'port',
    port,
    wsUrl,
    pid,
  };
}
