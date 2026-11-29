const siteOriginEl = document.getElementById('site-origin');
const pairingInput = document.getElementById('pairing-code');
const includeLsCheckbox = document.getElementById('include-ls');
const handoffBtn = document.getElementById('handoff-btn');
const statusEl = document.getElementById('status');

let activeTab = null;
let activeOrigin = null;

function setStatus(message, kind = '') {
  statusEl.textContent = message;
  statusEl.className = `status ${kind}`.trim();
}

function parsePairingCode(raw) {
  const trimmed = String(raw || '').trim();
  const match = /^kuroko-handoff:127\.0\.0\.1:(\d{2,5}):([a-f0-9]{64})$/i.exec(trimmed);
  if (!match) {
    throw new Error('Invalid pairing code. Run "kuroko browser handoff" and paste the full code.');
  }
  const port = Number(match[1]);
  if (port < 1024 || port > 65535) {
    throw new Error('Invalid loopback port in pairing code.');
  }
  return { port, token: match[2] };
}

async function initPopup() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.url) {
      siteOriginEl.textContent = '(No active tab URL)';
      handoffBtn.disabled = true;
      return;
    }
    const parsed = new URL(tab.url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      siteOriginEl.textContent = `Unsupported scheme (${parsed.protocol})`;
      handoffBtn.disabled = true;
      return;
    }
    activeTab = tab;
    activeOrigin = parsed.origin;
    siteOriginEl.textContent = activeOrigin;
  } catch (err) {
    siteOriginEl.textContent = 'Unable to inspect active tab';
    handoffBtn.disabled = true;
    setStatus(err instanceof Error ? err.message : String(err), 'err');
  }
}

async function readOriginLocalStorage(tabId) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    func: () => {
      const out = {};
      try {
        for (let i = 0; i < window.localStorage.length; i++) {
          const k = window.localStorage.key(i);
          if (k !== null) {
            out[k] = window.localStorage.getItem(k) ?? '';
          }
        }
      } catch {
        // storage access restricted
      }
      return out;
    },
  });
  return results?.[0]?.result ?? {};
}

handoffBtn.addEventListener('click', async () => {
  if (!activeTab || !activeOrigin) return;
  handoffBtn.disabled = true;
  setStatus('Requesting single-site permission...');

  try {
    const { port, token } = parsePairingCode(pairingInput.value);

    // Request least-privilege permission strictly for this single active origin
    const originPattern = `${activeOrigin}/*`;
    const granted = await chrome.permissions.request({ origins: [originPattern] });
    if (!granted) {
      throw new Error(`Permission denied for ${activeOrigin}. Handoff cancelled.`);
    }

    setStatus('Extracting single-site cookies...');
    const rawCookies = await chrome.cookies.getAll({ url: activeTab.url });
    const cookies = rawCookies.map((c) => ({
      name: c.name,
      value: c.value,
      domain: c.domain,
      path: c.path,
      secure: c.secure,
      httpOnly: c.httpOnly,
      sameSite: c.sameSite,
      expirationDate: c.expirationDate,
    }));

    let localStorageData = {};
    if (includeLsCheckbox.checked && typeof activeTab.id === 'number') {
      localStorageData = await readOriginLocalStorage(activeTab.id);
    }

    setStatus('Sending encrypted-boundary handoff to local kuroko daemon...');
    const res = await fetch(`http://127.0.0.1:${port}/handoff`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Kuroko-Token': token,
      },
      body: JSON.stringify({
        url: activeTab.url,
        cookies,
        localStorage: localStorageData,
      }),
    });

    const body = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
    if (!res.ok || !body.ok) {
      throw new Error(body.error || `Handoff failed (HTTP ${res.status})`);
    }

    pairingInput.value = '';
    const r = body.result;
    setStatus(
      `Done! Handed off ${r.cookiesImported} cookie(s) and ${r.localStorageImported} localStorage key(s) for ${r.host} into kuroko profile "${body.profile}".`,
      'ok',
    );
  } catch (err) {
    setStatus(err instanceof Error ? err.message : String(err), 'err');
  } finally {
    handoffBtn.disabled = false;
  }
});

void initPopup();
