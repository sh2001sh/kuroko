<p align="center">
  <img src="./assets/banner.svg" alt="kuroko v1.0 — Authenticated AI-Native Browser Runtime, Zero-Plaintext Vault & Multi-Agent Control Plane" width="800" />
</p>

<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/kuroko-cli"><img src="https://img.shields.io/npm/v/kuroko-cli?style=flat-square&color=111113&labelColor=27272A" alt="npm version" /></a>
  <a href="https://github.com/sh2001sh/kuroko/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/sh2001sh/kuroko/ci.yml?style=flat-square&color=16A34A&labelColor=27272A" alt="CI" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D22.0.0-111113?style=flat-square&labelColor=27272A" alt="Node 22+" />
  <img src="https://img.shields.io/badge/v1.0-AI--Native%20Browser%20Runtime-111113?style=flat-square&labelColor=27272A" alt="AI-Native Browser Runtime" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-111113?style=flat-square&labelColor=27272A" alt="MIT License" /></a>
</p>

<h3 align="center">
  Authenticated AI-Native Browser Runtime — Give your Coding Agents hands, never your keys.
</h3>

<p align="center">
  Local-first <strong>Application-for-AI browser runtime</strong>, zero-plaintext secret vault, and multi-agent control plane for<br/>
  <strong>Claude Code</strong>, <strong>OpenAI Codex</strong>, and <strong>DeepSeek Harness</strong>. 6 AI-Native CLI primitives + <code>SKILL.md</code>. Zero MCP.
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

## Why `kuroko v1.0` (Application for AI)?

Traditional browsers are built for human eyeballs, while generic AI browsers lack authenticated account isolation, zero-plaintext credential handling, and multi-agent governance. `kuroko v1.0` keeps its sealed vault & persistent account bays and rebuilds the browser engine into an **Authenticated AI-Native Browser Runtime**:

```text
    Claude Code / OpenAI Codex / DeepSeek Harness / Multi-Agent Fleet
                                   │
     6 AI-Native Primitives (session · exec · read · webmcp · distill · watch)
                                   ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │            kuroko v1.0 Local Glass-Box & AI Control Tower        │
  │  · Hashed Agent Tokens + 4-Tier Agent×Account Matrix + Approvals │
  │  · Per-Tab Session Leases (concurrent multi-agent tab isolation) │
  │  · Dual-Engine: Chromium AI Lite (private Pipe) & Lightpanda     │
  │  · Atomic Declarative Batch Exec (--plan) + Semantic Diff + MD   │
  │  · WebMCP Bridge (navigator.modelContext + form synth) & Distill │
  │  · AES-256-GCM Vault + Domain-Bound Blind Fill + RFC 6238 TOTP   │
  └──────────────────────────────────────────────────────────────────┘
                                   │
         GitHub · Cloudflare · Vercel · Stripe · Any Public/Internal Site
```

---

## Quick Start

Requires **Node.js 22+**.

```bash
# 1. Install globally from npm
npm install -g kuroko-cli

# 2. Initialize ~/.kuroko and sync SKILL.md to Claude Code, Codex & DeepSeek Harness
kuroko init
kuroko connect --sync

# 3. Open the Zero-Sidebar Digital Warehouse & AI Control Tower (127.0.0.1 + SSE)
kuroko ui
```

Or run from source:

```bash
pnpm install && pnpm build && pnpm test
pnpm kuroko init && pnpm kuroko ui
```

---

## What's New in `v1.0`

- **6 AI-Native Browser Primitives (No More Single-Click Turn Loops)**
  - `kuroko read <url>` — One-shot Readability Markdown extraction with automatic secret redaction (auto-routes unauthenticated public pages to zero-pixel Lightpanda when installed, or Chromium AI Lite).
  - `kuroko session <open|list|snap|read|close>` — **Per-Tab Session Leases**: each Agent acquires an isolated `sess_<id>` with its own `snap_id`, incremental `--diff` / `--compact` snapshots, and ownership enforcement so multiple Agents safely share an account profile in parallel without clobbering each other's state.
  - `kuroko exec <sess_id> --plan '[...]'` — **Atomic Declarative Batch Execution**: chain `open`, `type`, `select`, `click`, `fill_secret`, `fill_totp`, `fill_form`, `upload`, `webmcp`, `capture`, and `read` in a single round-trip returning compact semantic Delta (`+`/`~`/`-`), with immediate short-circuit on CAPTCHA, OAuth consent, or policy violation.
  - `kuroko webmcp <list|call>` — Native top-frame `navigator.modelContext` host bridge (blocks cross-origin iframe injection) plus automatic HTML `<form>` tool synthesis and output secret redaction.
  - `kuroko distill <start|stop|list|read|approve>` — **Web-to-API Distiller & Deterministic Macros**: capture same-origin JSON XHR/Fetch schemas into zero-plaintext YAML API drafts requiring human approval (`kuroko ui` or CLI) before promotion into live `kuroko get/act api` plugins, or record deterministic step Macros replayed via `kuroko exec --macro`.
  - `kuroko watch <sess_id>` / `wait-human <sess_id>` — On-demand per-Tab visual Screencast handoff (auto-suspends AI Lite blocking while watching) with automatic CAPTCHA/2FA clearance resume.
- **Dual-Engine Headless Runtime (`EngineAdapter`)** — Hardened Chromium over private `--remote-debugging-pipe` with Stealth & AI Lite resource blocking, plus optional zero-pixel **Lightpanda** CDP adapter for fast stateless reads.
- **Multi-Agent Governance & AI Control Tower** — Hashed `KUROKO_AGENT_TOKEN` (`krk_ag_*`, SHA-256 stored; adaptive zero-friction single-user mode when 0 agents exist), 4-tier `Agent × Account` permission matrix (`autonomous` / `require-approval` / `read-only` / `paused`), per-agent kill-switch (auto-revokes active Tab Leases), and an asynchronous Human-in-the-Loop **Approval Queue** pushed live over SSE into `kuroko ui`.
- **Zero-Plaintext Vault, Plugins & Context Cartridges** — `AES-256-GCM` + OS Keychain, `file-key`, **1Password CLI (`op`)**, **Bitwarden CLI (`bw`)**, strict origin-bound blind fill, 8 bundled `.yaml` API proxies + `kuroko-exec-v1` plugins, `kuroko run --with KEY`, and read-only host Chrome/Firefox bridges.

---

## Zero-Sidebar Digital Warehouse & AI Control Tower

No cluttered sidebars — the entire local console is designed as a tactile **Digital Warehouse** with live SSE optical physics, numbered account bays, drag-and-drop plugins, sealed secret drawers, and a slide-over **AI Control Tower** drawer (Live Approval Inbox, Active Tab Leases, Multi-Agent Permission Matrix, and Distill Review Queue).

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
      <sub><strong>Swiss Alabaster Light · Live Guardrail Recoil</strong> — Unauthorized writes trigger real-time Airlock recoil and agent-attributed audit logs.</sub>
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
      <sub><strong>Account Bay Drawer</strong> — Manage any preset or custom site: isolated login session, 4-tier permission level, masked secrets &amp; 2FA.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/watch-popover.png" alt="Live Watch Multi-Target Popover" width="100%" />
      <br/>
      <sub><strong>Live Watch Target Picker</strong> — Jump into any active Tab Lease or wake an account bay; clicking Done auto-verifies the session.</sub>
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
      <sub><strong>Guardrails &amp; Runtime Health</strong> — <code>kuroko doctor</code> telemetry (Chromium/Lightpanda/Agents), SHA-256 Policy Lock &amp; temporary allowlist.</sub>
    </td>
  </tr>
</table>

---

## Essential v1.0 CLI Reference

| Command | Purpose |
| --- | --- |
| `kuroko capabilities` | Show resolved agent identity, effective account permissions, engines, active leases & plugins |
| `kuroko read <url> [--account <id>]` | One-shot secret-redacted Markdown extraction (`--engine auto\|chromium\|lightpanda`) |
| `kuroko session open [url] [--account <id>]` | Acquire a Per-Tab Session Lease (`list` / `snap --diff` / `read` / `close`) |
| `kuroko exec <sess_id> --plan '[...]'` | Execute multi-step browser plans atomically (`fill_form`/`fill_secret`/`fill_totp`/`capture`/`--macro`) |
| `kuroko webmcp list <sess_id>` / `call ...` | Discover & invoke native `navigator.modelContext` tools or synthesized HTML `<form>` tools |
| `kuroko distill start/stop/approve ...` | Distill same-origin JSON XHR into zero-plaintext YAML API plugins or deterministic Macros |
| `kuroko watch <sess_id>` / `wait-human` | On-demand per-Tab visual Screencast handoff & automatic CAPTCHA/2FA clearance resume |
| `kuroko agent create/grant/pause/revoke` | Issue hashed Agent tokens, manage `Agent × Account` permissions & per-agent kill-switches |
| `kuroko approvals` / `approve` / `deny` | Inspect and resolve pending HITL approval requests from `require-approval` writes |
| `kuroko ui` / `kuroko connect --sync` | Launch Digital Warehouse & AI Control Tower or sync `SKILL.md` to all Harnesses |
| `kuroko get api` / `act api` / `run --with` | Zero-plaintext API proxy calls & streaming-redacted local secret env injection |

---

## Workspace Architecture

Monorepo (`pnpm` workspaces, Node.js 22+ TypeScript ESM):

- `packages/core` — Security microkernel: URL/SSRF & `.gitignore` policy engine, Snapshot Shield & streaming secret redactor, `AgentManager` (hashed tokens & 4-tier permission matrix), Account & Context managers, structured `audit.jsonl`, NDJSON IPC.
- `packages/vault` — `VaultProvider` adapters (`os-keychain`, `file-key`, `1password-cli`, `bitwarden-cli`), RFC 6238 TOTP generator, SHA-256 Policy Lock tamper guard.
- `packages/host-bridge` — Read-only host Chromium & Firefox WAL-safe `History` and `Bookmarks` bridge with URL parameter scrubbing.
- `packages/connectors` — Domain-scoped `mail-otp` (IMAP `EXAMINE` / Gmail PKCE / Outlook PKCE / local-dir), declarative `.yaml` API proxies, and `kuroko-exec-v1` executable plugin runtime.
- `packages/daemon` — Local `0600` IPC daemon, dual-engine adapters (Chromium AI Lite & Lightpanda), Per-Tab Lease pool, declarative batch `exec` engine, semantic Diff & Markdown reader, WebMCP host bridge, Web-to-API/Macro distiller, async `ApprovalQueue`, and Digital Warehouse + AI Control Tower UI.
- `packages/cli` — Thin native `kuroko` CLI (`kuroko-cli` on npm).
- `skills/SKILL.md` — Native `v1.0` Agent operating protocol.
- `recipes/` — 8 bundled native API plugins (`recipes/plugins/`) and 6 site guides (`recipes/*.md`).
- `extensions/session-handoff` — Optional MV3 Chrome companion extension for single-site cookie handoff.

---

## License

MIT © 2026 [kuroko contributors](./LICENSE)

## Community & Links / 友情链接

- [LINUX DO](https://linux.do) - 新的理想型社区 (Where possible begins)
