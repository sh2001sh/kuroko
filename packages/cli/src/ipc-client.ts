import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createIpcRequest,
  encodeNdjson,
  type IpcResponse,
  type KurokoPaths,
} from '@kuroko/core';

const require = createRequire(import.meta.url);

function sendRawOnce(
  socketPath: string,
  method: string,
  params: Record<string, unknown>,
  timeoutMs = 30_000,
  adminToken?: string,
  agentToken?: string,
): Promise<IpcResponse> {
  const req = createIpcRequest(method, params, adminToken, agentToken);

  return new Promise<IpcResponse>((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    let buffer = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error(`IPC request "${method}" timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    socket.setEncoding('utf8');
    socket.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    socket.once('connect', () => {
      socket.write(encodeNdjson(req));
    });

    socket.on('data', (chunk: string) => {
      buffer += chunk;
      const nl = buffer.indexOf('\n');
      if (nl !== -1 && !settled) {
        settled = true;
        clearTimeout(timer);
        const line = buffer.slice(0, nl).trim();
        socket.end();
        try {
          resolve(JSON.parse(line) as IpcResponse);
        } catch {
          reject(new Error('Invalid JSON response from kuroko-daemon'));
        }
      }
    });

    socket.once('close', () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error('Connection to kuroko-daemon closed before response'));
      }
    });
  });
}

export async function isDaemonRunning(paths: KurokoPaths): Promise<boolean> {
  try {
    const res = await sendRawOnce(paths.socketPath, 'daemon.ping', {}, 1500);
    return res.ok;
  } catch {
    return false;
  }
}

export async function spawnDaemonProcess(paths: KurokoPaths): Promise<void> {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const bundledDaemon = path.resolve(here, './daemon-entry.js');
  const daemonEntry = fs.existsSync(bundledDaemon)
    ? bundledDaemon
    : require.resolve('@kuroko/daemon/entry');
  const child = spawn(process.execPath, [daemonEntry], {
    detached: true,
    stdio: 'ignore',
    windowsHide: true,
    env: {
      ...process.env,
      KUROKO_HOME: paths.home,
    },
  });
  child.unref();

  const deadline = Date.now() + 6_000;
  while (Date.now() < deadline) {
    if (await isDaemonRunning(paths)) {
      return;
    }
    await new Promise((r) => setTimeout(r, 120));
  }

  throw new Error(`Timed out waiting for kuroko-daemon to listen on ${paths.socketPath}`);
}

export async function callDaemon<T = Record<string, unknown>>(
  paths: KurokoPaths,
  method: string,
  params: Record<string, unknown> = {},
  options: { autoStart?: boolean; timeoutMs?: number; adminToken?: string; agentToken?: string } = {},
): Promise<IpcResponse<T>> {
  const autoStart = options.autoStart ?? true;
  const resolvedAgentToken =
    options.agentToken ??
    (process.env.KUROKO_AGENT_TOKEN && process.env.KUROKO_AGENT_TOKEN.trim()
      ? process.env.KUROKO_AGENT_TOKEN.trim()
      : undefined);
  try {
    return (await sendRawOnce(
      paths.socketPath,
      method,
      params,
      options.timeoutMs ?? 30_000,
      options.adminToken,
      resolvedAgentToken,
    )) as IpcResponse<T>;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (autoStart && (code === 'ENOENT' || code === 'ECONNREFUSED')) {
      await spawnDaemonProcess(paths);
      return (await sendRawOnce(
        paths.socketPath,
        method,
        params,
        options.timeoutMs ?? 30_000,
        options.adminToken,
        resolvedAgentToken,
      )) as IpcResponse<T>;
    }
    throw err;
  }
}
