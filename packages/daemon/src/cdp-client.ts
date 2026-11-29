export interface CdpEventPayload {
  method: string;
  params: Record<string, unknown>;
  sessionId?: string;
}

type EventListener = (params: Record<string, unknown>, sessionId?: string) => void;

/**
 * Lightweight native Chrome DevTools Protocol client built on Node 22+ native WebSocket.
 * Deliberately avoids unconditional `Runtime.enable` to minimize CDP anti-bot fingerprinting.
 */
export class CdpClient {
  private ws: WebSocket | null = null;
  private nextId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (val: Record<string, unknown>) => void; reject: (err: Error) => void; timer: NodeJS.Timeout }
  >();
  private readonly listeners = new Map<string, Set<EventListener>>();
  private closed = false;

  async connect(wsUrl: string, timeoutMs = 10_000): Promise<void> {
    if (this.ws) {
      throw new Error('CdpClient is already connected');
    }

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
      });

      ws.addEventListener('close', () => {
        this.closed = true;
        this.ws = null;
        for (const [id, entry] of this.pending.entries()) {
          clearTimeout(entry.timer);
          entry.reject(new Error('CDP WebSocket closed unexpectedly'));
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
      });
    });
  }

  isOpen(): boolean {
    return !this.closed && this.ws !== null && this.ws.readyState === WebSocket.OPEN;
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
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error(`Cannot send CDP "${method}": socket not open`));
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
        this.ws!.send(JSON.stringify(payload));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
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
  }
}
