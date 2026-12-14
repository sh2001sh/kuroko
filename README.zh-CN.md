<p align="center">
  <img src="./assets/banner.svg" alt="kuroko v1.0 — Authenticated AI-Native Browser Runtime, Zero-Plaintext Vault & Multi-Agent Control Plane" width="800" />
</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp; <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/kuroko-cli"><img src="https://img.shields.io/npm/v/kuroko-cli?style=flat-square&color=111113&labelColor=27272A" alt="npm version" /></a>
  <a href="https://github.com/sh2001sh/kuroko/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/sh2001sh/kuroko/ci.yml?style=flat-square&color=16A34A&labelColor=27272A" alt="CI" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D22.0.0-111113?style=flat-square&labelColor=27272A" alt="Node 22+" />
  <img src="https://img.shields.io/badge/v1.0-AI--Native%20Browser%20Runtime-111113?style=flat-square&labelColor=27272A" alt="AI-Native Browser Runtime" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-111113?style=flat-square&labelColor=27272A" alt="MIT License" /></a>
</p>

<h3 align="center">
  专为 AI 而生的带鉴权浏览器运行时 — 把「动手能力」交给 Agent，把「明文密钥」永远留在本地仓库。
</h3>

<p align="center">
  面向 <strong>Claude Code</strong>、<strong>OpenAI Codex</strong> 与 <strong>DeepSeek Harness</strong> 的 <strong>Application for AI</strong> 浏览器运行时、零明文凭据柜与多 Agent 治理控制平面。<br/>
  <strong>零 MCP</strong> · 6 大 AI 原生 CLI 原语 + <code>SKILL.md</code> · 全程零明文泄漏。
</p>

---

## 产品宣传片

<p align="center">
  <a href="https://github.com/sh2001sh/kuroko/releases/download/v0.1.0/kuroko-promo-zh.mp4">
    <img src="./assets/demo-zh.webp" alt="kuroko 中文产品发布宣传片预览 — 无侧边栏数字仓库、光学气闸与零明文 Agent 工作流" width="840" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/sh2001sh/kuroko/releases/download/v0.1.0/kuroko-promo-zh.mp4">
    <strong>▶ 观看 / 下载 1080p 高清带配乐完整宣传片 — 中文版 (kuroko-promo-zh.mp4)</strong>
  </a>
  &nbsp;·&nbsp;
  <a href="https://github.com/sh2001sh/kuroko/releases/download/v0.1.0/kuroko-promo-en.mp4">
    English 1080p (kuroko-promo-en.mp4)
  </a>
</p>

---

## 为什么是 `kuroko v1.0`（Application for AI）？

传统浏览器是给人类眼睛设计的，而现有的通用 AI 浏览器缺乏企业级凭据隔离与多 Agent 治理。`kuroko v1.0` 保留零明文密封凭据柜与持久账号隔离底座，并将内置浏览器彻底重构为 **Authenticated AI-Native Browser Runtime**：

```text
   Claude Code / OpenAI Codex / DeepSeek Harness / 多 Agent 协同
                                 │
          6 大 AI 原生原语（session · exec · read · webmcp · distill · watch）
                                 ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │               kuroko v1.0 本地玻璃盒 & AI 控制塔                  │
  │  · 多 Agent 身份令牌 + Agent×Account 四档矩阵 + 异步审批收件箱     │
  │  · Per-Tab 会话租约（多 Agent 并发复用同一账号，互不覆盖快照）     │
  │  · 双引擎适配：Chromium AI Lite（私密 Pipe + Stealth）& Lightpanda │
  │  · 声明式原子批执行（exec --plan）+ 增量语义 Diff + Markdown 直读  │
  │  · WebMCP 桥接（navigator.modelContext + 表单合成）+ Web-to-API 蒸馏│
  │  · AES-256-GCM 密封凭据柜 + 域名绑定盲填 + RFC 6238 动态 2FA       │
  └──────────────────────────────────────────────────────────────────┘
                                 │
         GitHub · Cloudflare · Vercel · Stripe · 任意公网/内网站点
```

---

## 30 秒快速上手

环境要求：**Node.js 22+**。

```bash
# 1. 从 npm 全局安装
npm install -g kuroko-cli

# 2. 初始化 ~/.kuroko，并一键把 SKILL.md 同步到 Claude Code / Codex / DeepSeek Harness
kuroko init
kuroko connect --sync

# 3. 启动本地无侧边栏数字仓库控制台 & AI 控制塔（127.0.0.1 + 实时 SSE）
kuroko ui
```

或从源码本地运行：

```bash
pnpm install && pnpm build && pnpm test
pnpm kuroko init && pnpm kuroko ui
```

---

## v1.0 核心能力一览

- **6 大 AI 原生浏览器原语（告别单步点击循环）**
  - `kuroko read <url>` — 一步抽取去噪 Markdown 并自动脱敏（未登录公开页自动路由至零像素 Lightpanda 或 Chromium AI Lite）。
  - `kuroko session <open|list|snap|read|close>` — **Per-Tab 会话租约**：每个 Agent 持有独立 `sess_<id>` 与独立 `snap_id`，支持 `--diff` 增量语义 Diff、`--compact` 精简交互视图，多个 Agent 可并发共用同一账号互不干扰。
  - `kuroko exec <sess_id> --plan '[...]'` — **声明式原子批执行**：单轮调用串联 `open`/`type`/`select`/`click`/`fill_secret`/`fill_totp`/`fill_form`/`upload`/`webmcp`/`capture`/`read`，仅返回紧凑 Delta；遇到验证码/OAuth/策略拦截立即短路。
  - `kuroko webmcp <list|call>` — 原生支持 `navigator.modelContext`（强制顶层 Frame 隔离防跨源 iframe 注入），并对传统网页 `<form>` 自动合成结构化虚拟工具，输出自动脱敏。
  - `kuroko distill <start|stop|list|read|approve>` — **Web-to-API 蒸馏与确定性 Macro**：录制同源 JSON XHR/Fetch 流量生成零明文 YAML API 草稿，经人类在 `kuroko ui` 或 CLI 审核批准后直接转为零浏览器开销的原生 API 插件；同时支持录制确定性步骤 Macro 并通过 `exec --macro` 零漂移重放。
  - `kuroko watch <sess_id>` / `wait-human <sess_id>` — 按需为单个租约 Tab 启动交互式实时观战（观战期间自动临时放行图片/字体完整渲染），人工解完验证码后自动恢复后台。
- **双引擎无头架构（`EngineAdapter`）** — 默认使用通过私密 `--remote-debugging-pipe` 通信、内置反检测与 AI Lite 资源拦截的强化 Chromium；并支持可选的零像素 **Lightpanda** 适配器加速公开页面读取。
- **多 Agent 治理与 AI 控制塔** — 支持签发哈希化 `KUROKO_AGENT_TOKEN`（`krk_ag_*`，仅存 SHA-256），零 Agent 注册时自适应免配置单人体验；注册后自动启用 **Agent × Account 四档权限矩阵**（`autonomous` / `require-approval` / `read-only` / `paused`）、**单 Agent 熔断**（自动吊销其活跃 Tab 租约）与 **异步人工审批队列**（`kuroko ui` 实时 SSE 审批收件箱 + `kuroko approve/deny`）。
- **全链路零明文凭据柜与双引擎插件** — 支持系统钥匙串 + `AES-256-GCM`、`file-key`、**1Password CLI (`op`)** 与 **Bitwarden CLI (`bw`)**；严格域名绑定盲填密码与动态 2FA、页面/剪贴板/下载文件盲捕获、8 款预置 `.yaml` API 插件 + 任意语言 `kuroko-exec-v1` 插件、本地 `kuroko run --with KEY` 流式脱敏执行，以及可插拔上下文卡带与宿主机 Chrome/Firefox 只读记忆桥接。

---

## 无侧边栏数字仓库控制台 & AI 控制塔

彻底移除传统左侧菜单栏，将整块屏幕构建为一座具备真实物理动效的**实体数字仓库**：顶部悬浮命令轨 + `⌘K` 全仓过滤，主画布纵向铺展「装卸光闸 → 编号账号货架 → 零明文插件库 → 上下文卡带与密封凭据柜」，底部悬浮导航坞一键拉出 **AI 控制塔**（实时审批收件箱 / 活跃 Tab 租约 / 多 Agent 权限矩阵 / Distill 蒸馏审核）及各专题抽屉。

<p align="center">
  <img src="./assets/screenshots/warehouse-dark.png" alt="黑曜石深色 — 无侧边栏数字仓库全景与光学气闸实时脉冲" width="100%" />
  <br/>
  <sub><strong>黑曜石深色 · 全屏仓库平面</strong> — 左侧 Harness 码头经中央玻璃光闸连向在线账号通道，下方 <code>BAY 01..04</code> 编号货箱支持四档放权与一键「弹窗登录」。</sub>
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/warehouse-light.png" alt="瑞士冷白浅色与只读护栏实时阻断回弹" width="100%" />
      <br/>
      <sub><strong>瑞士冷白浅色 · 护栏实时拦截回弹</strong> — 越权写操作触发中央光闸红色弹性阻断回弹并写入带 <code>agentId</code> 的审计流水。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/racks-plugins-vault.png" alt="零明文插件货架、上下文卡带与密封加密凭据柜" width="100%" />
      <br/>
      <sub><strong>下层实体货架</strong> — 8 款原生零明文 API 插件、可插拔背景与浏览器记忆卡带、AES-256-GCM 密封加密凭据柜。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/drawer-account.png" alt="右侧拉出式账号货箱详情抽屉" width="100%" />
      <br/>
      <sub><strong>账号货箱抽屉</strong> — 支持任意自定义网站入库，统一管理隔离浏览器登录态、放权档位、掩码凭据与边界备注。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/watch-popover.png" alt="右上角实时观战多目标选择器" width="100%" />
      <br/>
      <sub><strong>实时观战多目标选择器</strong> — 置顶显示活跃隔离浏览器或按需唤醒任意货位，观战窗口点「完成」自动标记会话有效。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/drawer-harness.png" alt="Coding Harness 纯 CLI + SKILL 接入码头" width="100%" />
      <br/>
      <sub><strong>Coding Harness 接入码头（零 MCP）</strong> — 一键同步 <code>SKILL.md</code> 至 Claude Code、Codex、DeepSeek Harness 并实时预览 <code>kuroko capabilities</code> 货单。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/drawer-settings-en.png" alt="系统护栏、环境体检与运行设置抽屉" width="100%" />
      <br/>
      <sub><strong>系统护栏与环境体检</strong> — <code>kuroko doctor</code> 运行体检（含 Chromium/Lightpanda/多 Agent 状态）、SHA-256 策略防篡改锁与临时放行白名单。</sub>
    </td>
  </tr>
</table>

---

## v1.0 常用原生命令速查

| 命令 | 说明 |
| --- | --- |
| `kuroko capabilities` | Agent 首步调用：查看身份、有效账号权限、可用引擎、活跃租约、API 插件与上下文 |
| `kuroko read <url> [--account <id>]` | 一步抽取去噪脱敏 Markdown（支持 `--engine auto\|chromium\|lightpanda`） |
| `kuroko session open [url] [--account <id>]` | 为当前 Agent 申请独立 Per-Tab 会话租约（`list` / `snap --diff` / `read` / `close`） |
| `kuroko exec <sess_id> --plan '[...]'` | 原子执行多步浏览器计划（支持 `fill_form`/`fill_secret`/`fill_totp`/`capture`/`webmcp`/`--macro`） |
| `kuroko webmcp list <sess_id>` / `call ...` | 发现并调用页面原生 `navigator.modelContext` 工具或自动合成的 `<form>` 工具 |
| `kuroko distill start/stop/approve ...` | 录制同源 JSON XHR 蒸馏为零明文 YAML API 插件，或录制确定性 Macro |
| `kuroko watch <sess_id>` / `wait-human` | 按需为单个租约 Tab 启动交互式实时观战并自动等待人工解完验证码/2FA |
| `kuroko agent create/grant/pause/revoke` | 多 Agent 令牌签发、Agent×Account 权限矩阵授权、单 Agent 熔断与吊销 |
| `kuroko approvals` / `approve` / `deny` | 查看并审批处于 `require-approval` 异步队列中的高风险 Agent 写操作 |
| `kuroko ui` / `kuroko connect --sync` | 启动本地数字仓库 & AI 控制塔界面，或一键同步 `SKILL.md` 至所有 Harness |
| `kuroko get api` / `act api` / `run --with` | 零明文只读/写 API 代理调用，以及带流式脱敏的本地命令密文注入 |

---

## 仓库结构

基于 `pnpm` Workspaces + Node.js 22+ TypeScript ESM：

- `packages/core` — 安全微内核：URL/SSRF 与 `.gitignore` 策略引擎、快照脱敏盾、多 Agent 令牌与四档权限矩阵（`AgentManager`）、账号与上下文管理器、结构化审计日志 `audit.jsonl`。
- `packages/vault` — 加密凭据后端（`os-keychain` / `file-key` / `1password-cli` / `bitwarden-cli`）、RFC 6238 动态 TOTP 生成与策略防篡改锁。
- `packages/host-bridge` — 宿主机 Chromium 与 Firefox 只读历史/书签安全桥接与敏感参数清洗。
- `packages/connectors` — 域名限定邮箱 OTP 提取（IMAP `EXAMINE` / Gmail PKCE / Outlook PKCE / 本地目录）、声明式 `.yaml` 代理与 `kuroko-exec-v1` 可执行插件引擎。
- `packages/daemon` — 本地 `0600` IPC 守护进程、双引擎适配器（Chromium AI Lite & Lightpanda）、Per-Tab 会话租约池、声明式批执行器、语义 Diff & Markdown 提取、WebMCP 桥接、Web-to-API/Macro 蒸馏器、异步审批队列与数字仓库 AI 控制塔。
- `packages/cli` — 轻量原生 `kuroko` CLI（npm 包名 `kuroko-cli`）。
- `skills/SKILL.md` — 面向各大 Coding Harness 的 `v1.0` 标准操作协议。
- `recipes/` — 8 款原生 API 插件清单（`recipes/plugins/`）与 6 套站点指南（`recipes/*.md`）。
- `extensions/session-handoff` — 可选最小权限 MV3 Chrome 单站登录态移交扩展。

---

## 开源协议

MIT © 2026 [kuroko contributors](./LICENSE)

## Community & Links / 友情链接

- [LINUX DO](https://linux.do) - 新的理想型社区 (Where possible begins)
