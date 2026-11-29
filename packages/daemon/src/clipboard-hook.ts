import { randomBytes } from 'node:crypto';

export interface ClipboardHookConfig {
  /** Per-session random non-enumerable property key so sites cannot fingerprint a static global */
  channelKey: string;
  scriptSource: string;
}

/**
 * Generates an in-memory clipboard interception bootstrap script installed via
 * Page.addScriptToEvaluateOnNewDocument. Captures:
 *  1. navigator.clipboard.writeText(text)
 *  2. navigator.clipboard.write([ClipboardItem])
 *  3. document.execCommand('copy') + synthetic copy event clipboardData.setData + window selection
 * Never touches the host OS clipboard and never installs detectable Runtime.addBinding globals.
 */
export function createClipboardHook(): ClipboardHookConfig {
  const channelKey = `__k_clip_${randomBytes(8).toString('hex')}`;

  const scriptSource = `(() => {
    const KEY = ${JSON.stringify(channelKey)};
    if (Object.prototype.hasOwnProperty.call(window, KEY)) return;

    const state = { seq: 0, text: '', ts: 0 };

    function record(val) {
      if (typeof val === 'string' && val.length > 0) {
        state.seq += 1;
        state.text = val;
        state.ts = Date.now();
      }
    }

    // 1. Hook Clipboard.prototype.writeText & write
    try {
      if (typeof Clipboard !== 'undefined' && Clipboard.prototype) {
        const proto = Clipboard.prototype;
        Object.defineProperty(proto, 'writeText', {
          configurable: true,
          writable: true,
          value: function writeText(text) {
            record(String(text ?? ''));
            return Promise.resolve();
          },
        });
        Object.defineProperty(proto, 'write', {
          configurable: true,
          writable: true,
          value: function write(items) {
            try {
              const list = Array.isArray(items) ? items : [];
              const tasks = list.map(async (item) => {
                if (item && typeof item.getType === 'function' && Array.isArray(item.types)) {
                  if (item.types.includes('text/plain')) {
                    const blob = await item.getType('text/plain');
                    if (blob && typeof blob.text === 'function') {
                      record(await blob.text());
                    }
                  }
                }
              });
              return Promise.all(tasks).then(() => undefined);
            } catch {
              return Promise.resolve();
            }
          },
        });
      }
    } catch {
      // ignore if restricted
    }

    // 2. Hook document.execCommand('copy') without touching OS clipboard
    try {
      const origExecCommand = Document.prototype.execCommand;
      Document.prototype.execCommand = function execCommand(commandId, showUI, value) {
        if (typeof commandId === 'string' && commandId.toLowerCase() === 'copy') {
          let captured = '';
          try {
            const store = new Map();
            const fakeClipboardData = {
              setData(type, data) {
                store.set(String(type).toLowerCase(), String(data ?? ''));
              },
              getData(type) {
                return store.get(String(type).toLowerCase()) || '';
              },
              clearData() {
                store.clear();
              },
              types: [],
            };
            const target = document.activeElement || document.body || document;
            const ev = new Event('copy', { bubbles: true, cancelable: true });
            Object.defineProperty(ev, 'clipboardData', { value: fakeClipboardData });
            target.dispatchEvent(ev);
            captured = store.get('text/plain') || store.get('text') || '';
          } catch {
            // fallback to selection below
          }

          if (!captured) {
            try {
              const sel = window.getSelection ? window.getSelection().toString() : '';
              if (sel) {
                captured = sel;
              } else {
                const el = document.activeElement;
                if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA')) {
                  const start = el.selectionStart ?? 0;
                  const end = el.selectionEnd ?? el.value.length;
                  captured = el.value.slice(start, end) || el.value || '';
                }
              }
            } catch {
              // ignore
            }
          }

          if (captured) record(captured);
          return true;
        }
        return origExecCommand.call(this, commandId, showUI, value);
      };
    } catch {
      // ignore
    }

    // Non-enumerable private reader/wiper for CDP blind capture
    Object.defineProperty(window, KEY, {
      enumerable: false,
      configurable: false,
      writable: false,
      value: {
        seq: () => state.seq,
        consume: (sinceSeq) => {
          if (state.seq <= sinceSeq || !state.text) return null;
          const out = { seq: state.seq, text: state.text, ts: state.ts };
          state.text = '';
          return out;
        },
      },
    });
  })();`;

  return { channelKey, scriptSource };
}
