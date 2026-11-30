<p align="center">
  <img src="./assets/banner.svg" alt="kuroko — User-to-Harness Identity, Permission & Isolated Browser Middleware" width="800" />
</p>

<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/kuroko-cli"><img src="https://img.shields.io/npm/v/kuroko-cli?style=flat-square&color=111113&labelColor=27272A" alt="npm version" /></a>
  <a href="https://github.com/sh2001sh/kuroko/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/sh2001sh/kuroko/ci.yml?style=flat-square&color=16A34A&labelColor=27272A" alt="CI" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D22.0.0-111113?style=flat-square&labelColor=27272A" alt="Node 22+" />
  <img src="https://img.shields.io/badge/protocol-Zero%20MCP%20%C2%B7%20CLI%20%2B%20SKILL.md-111113?style=flat-square&labelColor=27272A" alt="Zero MCP" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-111113?style=flat-square&labelColor=27272A" alt="MIT License" /></a>
</p>

<h3 align="center">
  Give your Coding Agents hands — never your keys.
</h3>

<p align="center">
  Local-first <strong>user-to-harness identity, permission, and isolated browser middleware</strong> for<br/>
  <strong>Claude Code</strong>, <strong>OpenAI Codex</strong>, and <strong>DeepSeek Harness</strong>. Pure native CLI + <code>SKILL.md</code>. Zero MCP.
</p>

---

## Product Launch Film

<p align="center">
  <a href="https://github.com/sh2001sh/kuroko/releases/download/v0.1.0/kuroko-promo-en.mp4">
    <img src="./assets/demo.webp" alt="kuroko Launch Film Preview — Zero-Sidebar Digital Warehouse, Optical Airlock & Zero-Plaintext Agent Workflow" width="840" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/sh2001sh/kuroko/releases/download/v0.1.0/kuroko-promo-en.mp4">
    <strong>▶ Watch / Download 1080p HD Launch Film — English (kuroko-promo-en.mp4)</strong>
  </a>
  &nbsp;·&nbsp;
  <a href="https://github.com/sh2001sh/kuroko/releases/download/v0.1.0/kuroko-promo-zh.mp4">
    中文版 1080p (kuroko-promo-zh.mp4)
  </a>
</p>

---

## Why `kuroko`?

Coding Agents can architect and ship entire applications — yet they still hit a wall at every login page, 2FA prompt, and API key. Pasting secrets into chat leaks credentials into model context, while wiring up a dozen brittle MCP servers slows down every session.

`kuroko` sits cleanly between **you** and your **Coding Harness**:

```text
  Claude Code / OpenAI Codex / DeepSeek Harness
                      │
        Pure Native CLI + SKILL.md (Zero MCP)
                      ▼
  ┌──────────────────────────────────────────────┐
  │            kuroko Local Glass-Box            │
  │  · Account Bays (autonomous/read-only/paused)│
  │  · AES-256-GCM Vault + RFC 6238 TOTP 2FA     │
  │  · Snapshot Shield (auto-redacts secrets)    │
  │  · Native CDP Isolated Browser & Live Watch  │
  └──────────────────────────────────────────────┘
                      │
    GitHub · Cloudflare · Vercel · Stripe · Any Site
```

You entrust your accounts, persistent browser sessions, and explicit boundaries (`autonomous`, `read-only`, `paused`, plus an instant Global Kill-Switch) to `kuroko` once — and any Harness can operate freely inside those boundaries with **zero plaintext secrets ever entering LLM context**.

---

## Quick Start

Requires **Node.js 22+**.

```bash
# 1. Install globally from npm
npm install -g kuroko-cli

# 2. Initialize ~/.kuroko and sync SKILL.md to Claude Code, Codex & DeepSeek Harness
kuroko init
kuroko connect --sync

# 3. Open the Zero-Sidebar Digital Warehouse Console (127.0.0.1 + SSE)
kuroko ui
```

Or run from source:

```bash
pnpm install && pnpm build && pnpm test
pnpm kuroko init && pnpm kuroko ui
```

---

## Zero-Sidebar Digital Warehouse Console

No cluttered sidebars — the entire local console is designed as a tactile **Digital Warehouse** with live SSE optical physics, numbered account bays, drag-and-drop plugins, sealed secret drawers, and spring slide-over inspectors.

<p align="center">
  <img src="./assets/screenshots/warehouse-dark.png" alt="Obsidian Dark — Zero-Sidebar Warehouse with Live Optical Airlock & Numbered Account Bays" width="100%" />
  <br/>
  <sub><strong>Obsidian Dark · Full-Screen Warehouse Floor</strong> — Live SSE Optical Airlock (Harness → Glass-Box → Account Channels), Numbered Bays (<code>BAY 01..04</code>), and Floating Floor Dock.</sub>
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/warehouse-light.png" alt="Swiss Alabaster Light Theme & Live Guardrail Recoil" width="100%" />
      <br/>
      <sub><strong>Swiss Alabaster Light · Live Guardrail Recoil</strong> — Read-only write attempt blocked in real time by the Airlock guardrail.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/racks-plugins-vault.png" alt="Native Plugin Shelf, Context Cartridges & Sealed Secret Drawers" width="100%" />
      <br/>
      <sub><strong>Lower Warehouse Racks</strong> — 8 Native Zero-Plaintext Plugins, Hot-Pluggable Context Cartridges &amp; AES-256-GCM Secret Drawers.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/drawer-account.png" alt="Pull-Out Account Bay Drawer" width="100%" />
      <br/>
      <sub><strong>Account Bay Drawer</strong> — Manage any preset or custom site: isolated login session, permission level, masked secrets &amp; 2FA.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/watch-popover.png" alt="Live Watch Multi-Target Popover" width="100%" />
      <br/>
      <sub><strong>Live Watch Target Picker</strong> — Jump into any running isolated browser or wake an account bay; clicking Done auto-verifies the session.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/drawer-harness.png" alt="Coding Harness Dock (Pure CLI + SKILL.md)" width="100%" />
      <br/>
      <sub><strong>Harness Dock (Zero MCP)</strong> — 1-click <code>SKILL.md</code> sync to Claude Code, Codex &amp; DeepSeek Harness plus live <code>kuroko capabilities</code> manifest.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/drawer-settings-en.png" alt="Guardrails, Runtime Health & Policy Lock Settings Drawer" width="100%" />
      <br/>
      <sub><strong>Guardrails &amp; Runtime Health</strong> — 7-point <code>kuroko doctor</code> telemetry, SHA-256 Policy Lock, YOLO toggle &amp; temporary allowlist.</sub>
    </td>
  </tr>
</table>

---

## Core Capabilities

- **Unified Account Bays & Per-Account Guardrails** — Register GitHub, Cloudflare, Vercel, Resend, Stripe, OpenAI, Linear, Slack, or **any arbitrary internal/public website**. Each bay isolates cookies/storage into `~/.kuroko/profiles/acct-<id>` with explicit `autonomous`, `read-only`, or `paused` permissions plus a Global Kill-Switch (`kuroko pause` / `kuroko resume`).
- **Zero-Plaintext Secret & 2FA Lifecycle** — Envelope-encrypted `AES-256-GCM` + OS Keychain (`@napi-rs/keyring`), headless `file-key`, **1Password CLI (`op`)**, and **Bitwarden CLI (`bw`)**. Supports blind password + RFC 6238 TOTP login (`kuroko account auto-login`), blind capture of newly created `[REDACTED_SECRET]` DOM/clipboard tokens (`vault-capture`) and downloaded files (`vault-capture-download`), and scoped env injection (`kuroko run --with KEY -- <cmd>`).
- **Dual-Engine Plugin System (`kuroko plugin`)** — 8 pre-bundled declarative `.yaml` zero-plaintext API proxies (`kuroko plugin install <id>`) plus language-agnostic **`kuroko-exec-v1`** JSON stdin/stdout executable plugins (`kuroko plugin create --type exec`).
- **Pure CDP Isolated Browser & Live Watch** — Zero Playwright dependency, Shadow DOM & same-origin iframe penetration (`@f1:e1`), ARIA Snapshot Shield secret redaction, OAuth/CAPTCHA detection, interactive CDP Screencast **Live Watch** (auto-marks sessions verified on Done), and an optional single-site MV3 Chrome extension (`extensions/session-handoff`).
- **Hot-Pluggable Context Cartridges (`kuroko ctx`)** — Mount non-secret user preferences, 6 bundled site navigation guides, and read-only WAL-safe host Chrome/Edge/Brave/Firefox history & bookmarks with optional TTL.

---

## Security & Threat Model (`v0.2.0`)

`kuroko` enforces four core runtime security boundaries inside the daemon and CLI:

- **Domain-Bound Blind Fill (`browser-fill-secret` / `browser-fill-totp`)** — Before injecting any password or TOTP code via CDP, `kuroko` inspects the live frame URL (`Page.getFrameTree`), rejects TOCTOU origin drift since the snapshot, refuses cross-domain / phishing-suffix / unbound secrets, and requires HTTPS (unless explicitly allowlisted in `policy.yaml`).
- **Control-Plane vs. Data-Plane IPC Separation** — Privileged mutations (`mode yolo`, `resume`, `policy unlock`, `allow`, `account add/set-perm/remove`, `vault delete`) require a 256-bit constant-time `adminToken` stored only in daemon memory / OS Keychain (never written to disk). Non-TTY Agent subprocesses are rejected with `ADMIN_AUTH_REQUIRED`, while authenticated `kuroko ui` and interactive human terminals remain seamless.
- **Zero-Port Private CDP (`--remote-debugging-pipe`)** — Isolated Chromium instances communicate over private inherited parent-child pipes (fd 3/4) with zero open TCP debugging ports and no `DevToolsActivePort` file on disk.
- **Hardened Local Execution (`kuroko run` / `act env-write`)** — Both commands enforce the Global Kill-Switch (`pause`), Policy Lock SHA-256 tamper verification, per-account permissions, command denylist/allowlist (`run_denied_commands` / `run_allowed_commands`), and streaming redaction of raw, `base64` (including `\n`/`\r\n`), `base64url`, `hex`, and reversed secret variants.

> **Honest Threat-Model Boundary**: `kuroko` protects credentials from entering LLM contexts, tool outputs, prompt-injection blind-fills, local CDP port sniffing, and accidental Agent self-escalation. However, if a hostile Agent runs arbitrary shell commands under the **same OS user** without a sandbox, it still shares OS-user privileges with your local machine. Prefer **`os-keychain`**, **`1password-cli`**, or **`bitwarden-cli`** over `file-key`, and isolate untrusted Agents inside containers or a dedicated OS user for high-value production credentials.

---

## Essential CLI Reference

| Command | Purpose |
| --- | --- |
| `kuroko capabilities` | Show all user-authorized accounts, permission levels, ready API plugins & mounted contexts |
| `kuroko connect --sync` | Sync `SKILL.md` into Claude Code, OpenAI Codex, DeepSeek Harness & `~/.agents` |
| `kuroko ui` | Launch ephemeral local Zero-Sidebar Warehouse Console (`127.0.0.1` + SSE) |
| `kuroko account add <id>` / `open <id>` / `auto-login <id>` | Manage account bays, open persistent sessions, or blind-fill credentials & 2FA |
| `kuroko pause` / `kuroko resume` | Global Kill-Switch — immediately halt or restore all Agent access |
| `kuroko plugin store` / `install <id>` / `create` | Browse & install 8 native YAML API proxies or scaffold `kuroko-exec-v1` plugins |
| `kuroko get api <plugin> <action>` / `act api ...` | Execute zero-plaintext read or write API calls with Vault-injected auth |
| `kuroko act vault-capture --from <ref> --as <KEY>` | Blind-capture a redacted secret from DOM/clipboard straight into encrypted Vault |
| `kuroko run --with <KEY> -- <cmd>` | Run local commands with secret env injection and streaming output redaction |
| `kuroko policy lock` / `kuroko doctor` | Lock `policy.yaml` SHA-256 into OS Keychain and run 7-point runtime diagnostics |

---

## Workspace Architecture

Monorepo (`pnpm` workspaces, Node.js 22+ TypeScript ESM):

- `packages/core` — Security microkernel: URL & `.gitignore` policy engine, Snapshot Shield & streaming secret redactor, untrusted content boundary wrapper, Account & Context managers, structured `audit.jsonl`, NDJSON IPC.
- `packages/vault` — `VaultProvider` adapters (`os-keychain`, `file-key`, `1password-cli`, `bitwarden-cli`), RFC 6238 TOTP generator, SHA-256 Policy Lock tamper guard.
- `packages/host-bridge` — Read-only host Chromium & Firefox WAL-safe `History` and `Bookmarks` bridge with URL parameter scrubbing.
- `packages/connectors` — Domain-scoped `mail-otp` (IMAP `EXAMINE` / Gmail PKCE / Outlook PKCE / local-dir), declarative `.yaml` API proxies, and `kuroko-exec-v1` executable plugin runtime.
- `packages/daemon` — Local `0600` Unix socket / Windows Named Pipe daemon, pure CDP browser manager, Screencast Live Watch server, Session Handoff receiver, capabilities & Harness sync service, and local Web Console.
- `packages/cli` — Thin native `kuroko` CLI (`kuroko-cli` on npm).
- `skills/SKILL.md` — Native Agent operating protocol.
- `recipes/` — 8 bundled native API plugins (`recipes/plugins/`) and 6 site guides (`recipes/*.md`).
- `extensions/session-handoff` — Optional MV3 Chrome companion extension for single-site cookie handoff.

---

## License

MIT © 2026 [kuroko contributors](./LICENSE)

## Community & Links / 友情链接

- [LINUX DO](https://linux.do) - 新的理想型社区 (Where possible begins)
