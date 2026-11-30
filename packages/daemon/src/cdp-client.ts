import type { Readable, Writable } from 'node:stream';

export interface CdpEventPayload {
  method: string;
  params: Record<string, unknown>;
  sessionId?: string;
}

type EventListener = (params: Record<string, unknown>, sessionId?: string) => void;

/**
 * Lightweight native Chrome DevTools Protocol client supporting both:
 * 1. Private parent-child `--remote-debugging-pipe` (fd 3 / fd 4, zero TCP ports, zero DevToolsActivePort file)
 * 2. Node 22+ native WebSocket (`ws://127.0.0.1:...`) when port transport is explicitly selected.
 * Deliberately avoids unconditional `Runtime.enable` to minimize CDP anti-bot fingerprinting.
 */
export class CdpClient {
  private ws: WebSocket | null = null;
  private pipeWrite: Writable | null = null;
  private pipeRead: Readable | null = null;
  private pipeBuffer: Buffer = Buffer.alloc(0);
  private nextId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (val: Record<string, unknown>) => void; reject: (err: Error) => void; timer: NodeJS.Timeout }
  >();
  private readonly listeners = new Map<string, Set<EventListener>>();
  private closed = false;

  private handleRawMessage(raw: string): void {
    let msg: {
      id?: number;
      result?: Record<string, unknown>;
      error?: { code?: number; message?: string };
      method?: string;
      params?: Record<string, unknown>;
      sessionId?: string;
    };
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }

    if (typeof msg.id === 'number') {
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      this.pending.delete(msg.id);
      clearTimeout(entry.timer);
      if (msg.error) {
        entry.reject(new Error(`CDP error (${msg.error.code ?? 'unknown'}): ${msg.error.message ?? 'Unknown'}`));
      } else {
        entry.resolve(msg.result ?? {});
      }
      return;
    }

    if (msg.method) {
      const set = this.listeners.get(msg.method);
      if (set) {
        for (const fn of set) {
          try {
            fn(msg.params ?? {}, msg.sessionId);
          } catch {
            // isolate event listener errors
          }
        }
      }
    }
  }

  private handleTransportClosed(reason: string): void {
    if (this.closed) return;
    this.closed = true;
    this.ws = null;
    this.pipeWrite = null;
    this.pipeRead = null;
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
      this.pending.delete(id);
    }
    const closeSet = this.listeners.get('__close__');
    if (closeSet) {
      for (const fn of closeSet) {
        try {
          fn({});
        } catch {
          // ignore
        }
      }
    }
  }

  async connectPipe(pipeWrite: Writable, pipeRead: Readable, timeoutMs = 10_000): Promise<void> {
    if (this.ws || this.pipeWrite || this.pipeRead) {
      throw new Error('CdpClient is already connected');
    }
    this.closed = false;
    this.pipeWrite = pipeWrite;
    this.pipeRead = pipeRead;
    this.pipeBuffer = Buffer.alloc(0);

    pipeRead.on('data', (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      this.pipeBuffer = this.pipeBuffer.length === 0 ? buf : Buffer.concat([this.pipeBuffer, buf]);
      let nulIdx: number;
      while ((nulIdx = this.pipeBuffer.indexOf(0)) !== -1) {
        const frameBuf = this.pipeBuffer.subarray(0, nulIdx);
        this.pipeBuffer = this.pipeBuffer.subarray(nulIdx + 1);
        if (frameBuf.length > 0) {
          this.handleRawMessage(frameBuf.toString('utf8'));
        }
      }
    });

    const onEnd = () => this.handleTransportClosed('CDP debugging pipe closed unexpectedly');
    pipeRead.once('close', onEnd);
    pipeRead.once('end', onEnd);
    pipeRead.once('error', onEnd);
    pipeWrite.once('error', onEnd);

    // Probe Browser.getVersion to verify Chrome's debugging pipe is live before returning
    const deadline = Date.now() + timeoutMs;
    let lastErr: Error | null = null;
    while (Date.now() < deadline && !this.closed) {
      try {
        await this.send('Browser.getVersion', {}, undefined, Math.min(3_000, Math.max(500, deadline - Date.now())));
        return;
      } catch (err) {
        lastErr = err instanceof Error ? err : new Error(String(err));
        await new Promise((r) => setTimeout(r, 150));
      }
    }
    this.close();
    throw lastErr ?? new Error(`Timed out connecting to CDP debugging pipe after ${timeoutMs}ms`);
  }

  async connect(wsUrl: string, timeoutMs = 10_000): Promise<void> {
    if (this.ws || this.pipeWrite || this.pipeRead) {
      throw new Error('CdpClient is already connected');
    }
    this.closed = false;

    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Timed out connecting to CDP WebSocket: ${wsUrl}`));
      }, timeoutMs);

      const ws = new WebSocket(wsUrl);
      this.ws = ws;

      const onOpen = () => {
        clearTimeout(timer);
        ws.removeEventListener('error', onEarlyError);
        resolve();
      };

      const onEarlyError = () => {
        clearTimeout(timer);
        reject(new Error(`WebSocket connection failed: ${wsUrl}`));
      };

      ws.addEventListener('open', onOpen, { once: true });
      ws.addEventListener('error', onEarlyError, { once: true });

      ws.addEventListener('message', (event) => {
        const raw = typeof event.data === 'string' ? event.data : String(event.data);
        this.handleRawMessage(raw);
      });

      ws.addEventListener('close', () => {
        this.handleTransportClosed('CDP WebSocket closed unexpectedly');
      });
    });
  }

  isOpen(): boolean {
    if (this.closed) return false;
    if (this.pipeWrite && !this.pipeWrite.destroyed) return true;
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  on(event: string, listener: EventListener): () => void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
    };
  }

  send<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
    timeoutMs = 20_000,
  ): Promise<T> {
    if (!this.isOpen()) {
      return Promise.reject(new Error(`Cannot send CDP "${method}": transport not open`));
    }
    const id = this.nextId++;
    const payload: Record<string, unknown> = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP call timed out after ${timeoutMs}ms: ${method}`));
      }, timeoutMs);

      this.pending.set(id, {
        resolve: (val) => resolve(val as T),
        reject,
        timer,
      });

      try {
        const serialized = JSON.stringify(payload);
        if (this.pipeWrite) {
          this.pipeWrite.write(`${serialized}\0`);
        } else if (this.ws) {
          this.ws.send(serialized);
        }
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  isConnected(): boolean {
    return !this.closed && Boolean(this.ws || (this.pipeWrite && this.pipeRead));
  }

  close(): void {
    this.closed = true;
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
    if (this.pipeWrite) {
      try {
        this.pipeWrite.end();
        this.pipeWrite.destroy();
      } catch {
        // ignore
      }
      this.pipeWrite = null;
    }
    if (this.pipeRead) {
      try {
        this.pipeRead.destroy();
      } catch {
        // ignore
      }
      this.pipeRead = null;
    }
  }
}
