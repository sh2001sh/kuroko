<p align="center">
  <img src="./assets/banner.svg" alt="kuroko — User-to-Harness Identity, Permission & Isolated Browser Middleware" width="760" />
</p>

# `kuroko`

Local-first **user-to-harness identity, permission, and isolated browser middleware** for Coding Harnesses (**Claude Code**, **OpenAI Codex**, **DeepSeek Harness**, and Universal Agent Skills).

Zero MCP servers. Pure native CLI + `SKILL.md`. Entrust your accounts, persistent logged-in browser sessions, 2FA seeds, and API keys to `kuroko` once — with explicit per-account guardrails (`autonomous`, `read-only`, `paused`) and a global Kill-Switch — so your Coding Agents can work freely inside your boundaries **without ever seeing a single plaintext secret**.

---

## Install & Quick Start

Requires **Node.js 22+**.

```bash
# Install globally from npm
npm install -g kuroko-cli

# Initialize ~/.kuroko and sync SKILL.md to Claude Code / Codex / DeepSeek Harness / ~/.agents
kuroko init
kuroko connect --sync

# Launch the local Zero-Sidebar Warehouse Console (127.0.0.1 + SSE live optical airlock)
kuroko ui
```

Or run from source in this monorepo:

```bash
pnpm install
pnpm build
pnpm test
pnpm kuroko init
pnpm kuroko ui
```

---

## Core Capabilities

- **Unified Account Bays & Per-Account Guardrails (`kuroko account`, `kuroko capabilities`)**:
  - Store any platform account (GitHub, Cloudflare, Vercel, Resend, Stripe, OpenAI, Linear, Slack, or **any custom internal/public website**).
  - Each bay encapsulates an isolated Chromium profile (`acct-<id>`), persistent login session, encrypted password/API key/2FA TOTP, and explicit permission level (`autonomous`, `read-only`, `paused`).
  - Instant Global Kill-Switch (`kuroko pause` / `kuroko resume`) halts all Agent access across API plugins and isolated browsers.
- **Zero-Plaintext Secret & 2FA Lifecycle (`kuroko vault`, `kuroko run`)**:
  - Envelope-encrypted OS Keychain (`@napi-rs/keyring` + `AES-256-GCM` AAD in `~/.kuroko/vault.enc.json`), headless `file-key`, **1Password CLI (`op`)**, and **Bitwarden CLI (`bw`)**.
  - Blind-fill passwords & RFC 6238 TOTP codes (`kuroko account auto-login`), blind-capture newly created `[REDACTED_SECRET]` tokens (`kuroko act vault-capture`) and downloaded credential files (`vault-capture-download`), or inject secrets into local commands (`kuroko run --with KEY -- <cmd>`).
- **Zero-Plaintext Plugin System (`kuroko plugin`)**:
  - Supports both declarative `.yaml` outbound API proxies (8 native pre-bundled plugins ready to install with `kuroko plugin install <id>`) and language-agnostic **`kuroko-exec-v1`** JSON stdin/stdout executable plugins (`kuroko plugin create --type exec`).
- **Isolated Browser & Live Watch (`kuroko browser`)**:
  - Native CDP WebSocket client (zero Playwright dependency), ARIA Snapshot Shield with automatic secret redaction, Shadow DOM & same-origin iframe penetration, OAuth/CAPTCHA detection, interactive CDP Screencast **Live Watch** (auto-verifies account sessions on Done), and single-site session handoff extension (`extensions/session-handoff`).
- **Hot-Pluggable Context Cartridges (`kuroko ctx`)**:
  - Mount/unmount non-secret personal profile packs, 6 bundled site guides (`recipes/sites/*.md`), and read-only host Chrome/Edge/Brave/Firefox history & bookmarks bridges with optional TTL.
- **Zero-Sidebar Architectural Warehouse Console (`kuroko ui`)**:
  - Ephemeral `127.0.0.1` Glass-Box console with live SSE Optical Airlock visualization, numbered account bays, plugin shelf, context cartridges, sealed secret drawers, and spring slide-over drawers.

---

## Workspace Architecture

Monorepo (`pnpm` workspaces, Node.js 22+ TypeScript ESM):

- `packages/core` — Security microkernel: URL & `.gitignore` policy engine, Snapshot Shield & streaming secret redactor, untrusted content boundary wrapper, account & context managers, structured `audit.jsonl`, NDJSON IPC types.
- `packages/vault` — `VaultProvider` implementations (`os-keychain`, `file-key`, `1password-cli`, `bitwarden-cli`), RFC 6238 TOTP generator, and SHA-256 Policy Lock tamper guard.
- `packages/host-bridge` — Read-only host Chromium & Firefox WAL-safe `History` and `Bookmarks` bridge with URL parameter scrubbing and policy filtering.
- `packages/connectors` — Progressive discovery (`catalog` / `spec`), domain-scoped `mail-otp` (IMAP `EXAMINE` / Gmail PKCE OAuth / Outlook PKCE OAuth / local-dir) + blind `mail-open-link`, declarative `.yaml` proxies, and `kuroko-exec-v1` plugins.
- `packages/daemon` — Local IPC daemon (`0600` Unix socket / Windows Named Pipe), CDP browser manager, Screencast Live Watch server, Session Handoff receiver, capabilities & harness sync service, and local Web Console.
- `packages/cli` — Native `kuroko` CLI (`init`, `connect`, `capabilities`, `account`, `pause`/`resume`, `plugin`, `ctx`, `vault`, `mail`, `get`, `browser`, `act`, `run`, `ui`, `audit`, `doctor`).
- `skills/SKILL.md` — Native Agent operating protocol for Claude Code, Codex, and DeepSeek Harness.
- `recipes/` — 8 bundled native API plugins (`recipes/plugins/`) and 6 site navigation guides (`recipes/sites/`).
- `extensions/session-handoff` — Optional least-privilege MV3 Chrome companion extension for single-site one-time session handoff.

---

## License

MIT © 2026 kuroko contributors
