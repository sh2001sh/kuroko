import { randomBytes } from 'node:crypto';
import { SecretRedactor, type KurokoPolicy } from '@kuroko/core';
import type { CdpClient } from './cdp-client.js';
import type { WebMcpToolSummary } from './snapshot-engine.js';

export interface WebMcpToolDescriptor extends WebMcpToolSummary {
  inputSchema: Record<string, unknown>;
}

export interface WebMcpBridgeConfig {
  channelKey: string;
  scriptSource: string;
}

/**
 * Generates an isolated, nonce-keyed WebMCP (`navigator.modelContext`) host bridge script
 * injected via `Page.addScriptToEvaluateOnNewDocument`.
 *
 * Security invariants:
 * - Only registers `navigator.modelContext` on top-level frames (`window.top === window`)
 *   to block untrusted cross-origin iframes from injecting malicious tools.
 * - Also synthesizes structured virtual tools for standard HTML <form> elements so
 *   legacy sites without WebMCP can still be driven via typed JSON schemas.
 */
export function createWebMcpBridge(): WebMcpBridgeConfig {
  const channelKey = `__kuroko_webmcp_${randomBytes(12).toString('hex')}`;
  const keyJson = JSON.stringify(channelKey);

  const scriptSource = `(() => {
  try {
    if (window.top !== window) return; // Block cross-origin iframe tool injection
    const CH = ${keyJson};
    if (window[CH]) return;

    const nativeTools = new Map();

    const normalizeTool = (spec) => {
      if (!spec || typeof spec.name !== 'string' || !spec.name.trim()) {
        throw new TypeError('WebMCP tool requires a non-empty string name.');
      }
      if (typeof spec.execute !== 'function') {
        throw new TypeError('WebMCP tool "' + spec.name + '" requires an execute() function.');
      }
      const name = spec.name.trim().slice(0, 80);
      return {
        name,
        description: typeof spec.description === 'string' ? spec.description.slice(0, 400) : '',
        inputSchema: spec.inputSchema && typeof spec.inputSchema === 'object' ? spec.inputSchema : { type: 'object', properties: {} },
        readOnly: Boolean(spec.annotations?.readOnlyHint || spec.readOnly),
        execute: spec.execute,
      };
    };

    const api = {
      registerTool(spec) {
        const norm = normalizeTool(spec);
        nativeTools.set(norm.name, norm);
      },
      unregisterTool(name) {
        if (typeof name === 'string') nativeTools.delete(name.trim());
      },
      provideContext(ctx) {
        nativeTools.clear();
        if (ctx && Array.isArray(ctx.tools)) {
          for (const t of ctx.tools) {
            try {
              const norm = normalizeTool(t);
              nativeTools.set(norm.name, norm);
            } catch {}
          }
        }
      },
      clearContext() {
        nativeTools.clear();
      },
    };

    try {
      if (!('modelContext' in navigator)) {
        Object.defineProperty(navigator, 'modelContext', {
          value: Object.freeze(api),
          configurable: true,
          enumerable: true,
        });
      }
    } catch {}

    const synthFormTools = () => {
      const results = [];
      const forms = Array.from(document.querySelectorAll('form')).slice(0, 8);
      forms.forEach((form, idx) => {
        const controls = Array.from(form.querySelectorAll('input, textarea, select')).filter((el) => {
          const type = (el.getAttribute('type') || 'text').toLowerCase();
          if (type === 'hidden' || type === 'submit' || type === 'button' || type === 'reset' || type === 'file') return false;
          if (el.disabled) return false;
          return true;
        });
        if (controls.length === 0) return;

        const props = {};
        const required = [];
        controls.forEach((el, cIdx) => {
          const fieldName = (el.getAttribute('name') || el.getAttribute('id') || ('field_' + cIdx)).trim();
          const type = (el.getAttribute('type') || 'text').toLowerCase();
          const label = el.getAttribute('aria-label') || el.getAttribute('placeholder') || fieldName;
          props[fieldName] = {
            type: type === 'checkbox' ? 'boolean' : type === 'number' ? 'number' : 'string',
            description: type === 'password' ? label + ' (sensitive: prefer fill_secret)' : label,
          };
          if (el.required) required.push(fieldName);
        });

        const formId = (form.getAttribute('id') || form.getAttribute('name') || ('form_' + (idx + 1)))
          .toLowerCase()
          .replace(/[^a-z0-9_-]/g, '_')
          .slice(0, 40);
        const toolName = 'form_' + formId;
        const submitBtn = form.querySelector('button[type="submit"], input[type="submit"], button:not([type])');
        const btnLabel = submitBtn ? (submitBtn.textContent || submitBtn.value || 'Submit').trim() : 'Submit';
        results.push({
          name: toolName,
          description: 'Synthesized form tool (' + controls.length + ' fields, submit: "' + btnLabel.slice(0, 40) + '")',
          source: 'form-synth',
          readOnly: (form.getAttribute('method') || 'get').toLowerCase() === 'get',
          inputSchema: { type: 'object', properties: props, required },
          requiredParams: required,
          _formIndex: idx,
        });
      });
      return results;
    };

    const setInputValue = (el, val) => {
      const tag = el.tagName;
      if (tag === 'SELECT') {
        const s = String(val);
        const opt = Array.from(el.options).find((o) => o.value === s || o.text.trim() === s);
        if (opt) el.value = opt.value;
        el.dispatchEvent(new Event('change', { bubbles: true }));
        return;
      }
      if (el.type === 'checkbox') {
        el.checked = Boolean(val);
        el.dispatchEvent(new Event('change', { bubbles: true }));
        return;
      }
      const proto = tag === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      if (setter) setter.call(el, String(val));
      else el.value = String(val);
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
    };

    Object.defineProperty(window, CH, {
      configurable: false,
      enumerable: false,
      value: Object.freeze({
        list() {
          const out = [];
          for (const t of nativeTools.values()) {
            const req = Array.isArray(t.inputSchema?.required) ? t.inputSchema.required.map(String) : [];
            out.push({
              name: t.name,
              description: t.description,
              source: 'native',
              readOnly: t.readOnly,
              inputSchema: t.inputSchema,
              requiredParams: req,
            });
          }
          const seen = new Set(out.map((t) => t.name));
          for (const f of synthFormTools()) {
            if (seen.has(f.name)) continue;
            seen.add(f.name);
            out.push({
              name: f.name,
              description: f.description,
              source: f.source,
              readOnly: f.readOnly,
              inputSchema: f.inputSchema,
              requiredParams: f.requiredParams,
            });
          }
          return out;
        },
        async invoke(toolName, args) {
          const safeArgs = args && typeof args === 'object' ? args : {};
          if (nativeTools.has(toolName)) {
            const tool = nativeTools.get(toolName);
            const res = await tool.execute(safeArgs);
            return { ok: true, source: 'native', result: res ?? null };
          }
          const forms = synthFormTools();
          const matched = forms.find((f) => f.name === toolName);
          if (!matched) {
            return { ok: false, error: 'WebMCP tool "' + toolName + '" not found on current page.' };
          }
          const formEl = document.querySelectorAll('form')[matched._formIndex];
          if (!formEl) return { ok: false, error: 'Form element no longer attached.' };
          let filled = 0;
          for (const [k, v] of Object.entries(safeArgs)) {
            const el = formEl.querySelector('[name="' + CSS.escape(k) + '"], #' + CSS.escape(k));
            if (el) {
              setInputValue(el, v);
              filled++;
            }
          }
          const submitBtn = formEl.querySelector('button[type="submit"], input[type="submit"], button:not([type])');
          if (submitBtn && typeof submitBtn.click === 'function') {
            submitBtn.click();
          } else if (typeof formEl.requestSubmit === 'function') {
            formEl.requestSubmit();
          } else {
            formEl.submit();
          }
          return { ok: true, source: 'form-synth', result: { filledFields: filled, submitted: true } };
        },
      }),
    });
  } catch {}
})();`;

  return { channelKey, scriptSource };
}

export async function discoverWebMcpTools(
  cdp: CdpClient,
  sessionId: string,
  channelKey: string,
): Promise<WebMcpToolDescriptor[]> {
  try {
    const res = await cdp.send<{ result?: { value?: WebMcpToolDescriptor[] } }>(
      'Runtime.evaluate',
      {
        expression: `window[${JSON.stringify(channelKey)}] ? window[${JSON.stringify(channelKey)}].list() : []`,
        returnByValue: true,
      },
      sessionId,
      3_000,
    );
    return Array.isArray(res.result?.value) ? res.result.value : [];
  } catch {
    return [];
  }
}

export async function invokeWebMcpTool(options: {
  cdp: CdpClient;
  sessionId: string;
  channelKey: string;
  toolName: string;
  args: Record<string, unknown>;
  policy: KurokoPolicy;
}): Promise<{ ok: boolean; source?: string; text: string; redactedCount: number; error?: string }> {
  const { cdp, sessionId, channelKey, toolName, args, policy } = options;
  const evalRes = await cdp.send<{
    result?: { value?: { ok: boolean; source?: string; result?: unknown; error?: string } };
    exceptionDetails?: { text?: string };
  }>(
    'Runtime.evaluate',
    {
      expression: `(async () => {
        const bridge = window[${JSON.stringify(channelKey)}];
        if (!bridge) return { ok: false, error: 'WebMCP bridge not initialized on this page.' };
        try {
          return await bridge.invoke(${JSON.stringify(toolName)}, ${JSON.stringify(args)});
        } catch (err) {
          return { ok: false, error: err && err.message ? String(err.message) : String(err) };
        }
      })()`,
      awaitPromise: true,
      returnByValue: true,
    },
    sessionId,
    15_000,
  );

  if (evalRes.exceptionDetails) {
    return {
      ok: false,
      text: '',
      redactedCount: 0,
      error: evalRes.exceptionDetails.text ?? 'WebMCP execution exception',
    };
  }

  const val = evalRes.result?.value;
  if (!val || !val.ok) {
    return {
      ok: false,
      text: '',
      redactedCount: 0,
      error: val?.error ?? `WebMCP tool "${toolName}" failed.`,
    };
  }

  const rawText =
    typeof val.result === 'string' ? val.result : JSON.stringify(val.result ?? {}, null, 2);
  const redactor = new SecretRedactor(policy);
  const redacted = redactor.redactText(rawText, { placeholderMode: 'simple' });
  return {
    ok: true,
    source: val.source,
    text: redacted.text,
    redactedCount: redacted.redactedCount,
  };
}
