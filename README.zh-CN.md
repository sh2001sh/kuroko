<p align="center">
  <img src="./assets/banner.svg" alt="kuroko — 面向 Coding Harness 的本地身份、权限与隔离浏览器中间层" width="800" />
</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp; <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/kuroko-cli"><img src="https://img.shields.io/npm/v/kuroko-cli?style=flat-square&color=111113&labelColor=27272A" alt="npm version" /></a>
  <a href="https://github.com/sh2001sh/kuroko/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/sh2001sh/kuroko/ci.yml?style=flat-square&color=16A34A&labelColor=27272A" alt="CI" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D22.0.0-111113?style=flat-square&labelColor=27272A" alt="Node 22+" />
  <img src="https://img.shields.io/badge/protocol-Zero%20MCP%20%C2%B7%20CLI%20%2B%20SKILL.md-111113?style=flat-square&labelColor=27272A" alt="Zero MCP" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-111113?style=flat-square&labelColor=27272A" alt="MIT License" /></a>
</p>

<h3 align="center">
  把「动手能力」交给 Agent，把「明文密钥」永远留在本地仓库。
</h3>

<p align="center">
  面向 <strong>Claude Code</strong>、<strong>OpenAI Codex</strong> 与 <strong>DeepSeek Harness</strong> 的本地优先<strong>用户↔Agent 身份、放权与隔离浏览器中间层</strong>。<br/>
  <strong>零 MCP</strong> · 纯原生 CLI + <code>SKILL.md</code> · 全程零明文泄漏。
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

## 为什么做 `kuroko`？

今天的 Coding Agent 已经能写完一整个项目，但依然会被每一个登录页、2FA 验证码和 API Key 卡住。把密钥直接贴进聊天框存在严重的泄露风险，而维护十几个松散的 MCP Server 又极其繁琐。

`kuroko` 定位为**用户与 Coding Harness 之间的统一授权仓库**：

```text
   Claude Code / OpenAI Codex / DeepSeek Harness
                         │
            纯原生 CLI + SKILL.md（零 MCP）
                         ▼
  ┌────────────────────────────────────────────────┐
  │             kuroko 本地玻璃盒光闸               │
  │  · 账号货位分级放权（自由发挥 / 仅只读 / 已封存）│
  │  · AES-256-GCM 密封凭据柜 + RFC 6238 动态 2FA  │
  │  · ARIA 快照脱敏盾（敏感密钥自动打码盲捕获）     │
  │  · 原生 CDP 隔离浏览器 + 交互式实时观战          │
  └────────────────────────────────────────────────┘
                         │
     GitHub · Cloudflare · Vercel · Stripe · 任意网站
```

你只需把常用平台账号（支持预设平台与**任意自定义公网/内网站点**）、持久登录态、API Key 或 2FA 交由 `kuroko` 加密保管，并逐一设定放权档位（`自由发挥` / `仅只读` / `已封存`，加一键全局熔断总闸）；Agent 即可在你划定的边界内自由干活，**全程零明文进入模型上下文**。

---

## 30 秒快速上手

环境要求：**Node.js 22+**。

```bash
# 1. 从 npm 全局安装
npm install -g kuroko-cli

# 2. 初始化 ~/.kuroko，并一键把 SKILL.md 同步到 Claude Code / Codex / DeepSeek Harness
kuroko init
kuroko connect --sync

# 3. 启动本地无侧边栏数字仓库控制台（127.0.0.1 + 实时 SSE 光学气闸）
kuroko ui
```

或从源码本地运行：

```bash
pnpm install && pnpm build && pnpm test
pnpm kuroko init && pnpm kuroko ui
```

---

## 无侧边栏数字仓库控制台（前端界面预览）

彻底移除传统左侧菜单栏，将整块屏幕构建为一座具备真实物理动效的**实体数字仓库**：顶部悬浮命令轨 + `⌘K` 全仓过滤，主画布纵向铺展「装卸光闸 → 编号账号货架 → 零明文插件库 → 上下文卡带与密封凭据柜」，底部悬浮导航坞按需拉出右侧弹簧抽屉。

<p align="center">
  <img src="./assets/screenshots/warehouse-dark.png" alt="黑曜石深色 — 无侧边栏数字仓库全景与光学气闸实时脉冲" width="100%" />
  <br/>
  <sub><strong>黑曜石深色 · 全屏仓库平面</strong> — 左侧 Harness 码头经中央玻璃光闸连向在线账号通道，下方 <code>BAY 01..04</code> 编号货箱支持一键三档放权与「弹窗登录」。</sub>
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./assets/screenshots/warehouse-light.png" alt="瑞士冷白浅色与只读护栏实时阻断回弹" width="100%" />
      <br/>
      <sub><strong>瑞士冷白浅色 · 护栏实时拦截回弹</strong> — 越权写操作触发中央光闸红色弹性阻断回弹并写入审计流水。</sub>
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
      <sub><strong>系统护栏与环境体检</strong> — 7 项 <code>kuroko doctor</code> 体检、SHA-256 策略防篡改锁、YOLO 开关与临时放行白名单。</sub>
    </td>
  </tr>
</table>

---

## 核心能力一览

- **统一账号货架与细粒度放权** — 内置 GitHub、Cloudflare、Vercel、Resend、Stripe、OpenAI、Linear、Slack 模板，也支持**任意自定义公网/内网网站**。每个货位拥有独立 Chrome 数据目录（`~/.kuroko/profiles/acct-<id>`），手动登录一次即永久保留登录态；支持按账号切换 `自由发挥` / `仅只读` / `已封存` 与全局熔断总闸（`kuroko pause` / `resume`）。
- **全链路零明文凭据与 2FA 生命周期** — 支持操作系统钥匙串 + `AES-256-GCM` 信封加密、无头 `file-key`、**1Password CLI (`op`)** 与 **Bitwarden CLI (`bw`)**。支持零明文盲填密码与动态 2FA（`kuroko account auto-login`）、盲捕获页面/剪贴板新生成的 `[REDACTED_SECRET]` 密钥（`vault-capture`）及下载的凭据文件（`vault-capture-download`），以及本地命令密文注入（`kuroko run --with KEY -- <cmd>`）。
- **双引擎零明文插件体系（`kuroko plugin`）** — 内置 8 款声明式 `.yaml` API 代理插件（`kuroko plugin install <id>` 一键上架），同时支持任意语言的 **`kuroko-exec-v1`** JSON stdin/stdout 可执行插件（`kuroko plugin create --type exec`）。
- **纯原生 CDP 隔离浏览器与实时观战** — 零 Playwright 依赖，穿透 Shadow DOM 与同源 iframe（`@f1:e1`），ARIA 快照自动脱敏、OAuth/验证码拦截识别、交互式 CDP 投屏**实时观战**（登录完点「完成」自动点亮 `会话有效` 徽章），另附可选单站 Cookie 移交扩展（`extensions/session-handoff`）。
- **可插拔上下文卡带（`kuroko ctx`）** — 按需挂载非敏感个人偏好、6 套内置站点操作指南，以及只读 WAL 安全的宿主机 Chrome / Edge / Brave / Firefox 历史与书签桥接（支持临时 TTL 自动卸载）。

---

## 安全模型与防护边界（`v0.2.0`）

`kuroko` 在守护进程与 CLI 中强制执行四层核心安全边界：

- **盲填强域名绑定（`browser-fill-secret` / `browser-fill-totp`）** — 注入密码或 2FA 前，守护进程实时校验目标 frame 的真实 URL（`Page.getFrameTree`），阻断快照后的跨源漂移（TOCTOU），拒绝未绑定 `site`、跨域名或仿冒后缀（如 `evil-github.com`）的盲填请求，默认仅允许 HTTPS（除非在白名单中显式放行）。
- **控制面与数据面 IPC 分离** — 修改安全边界的特权操作（`mode yolo`、`resume`、`policy unlock`、`allow`、`account add/set-perm/remove`、`vault delete`）必须携带 256 位常量时间校验的 `adminToken`（仅存于守护进程内存与系统钥匙串，绝不落盘）。无 TTY 的 Agent 子进程调用会被直接拦截（`ADMIN_AUTH_REQUIRED`），仅已认证的 `kuroko ui` 与交互式人工终端可执行。
- **零端口私有 CDP 通道（`--remote-debugging-pipe`）** — 隔离 Chromium 默认通过父子进程匿名管道（fd 3/4）通信，本机不监听任何 CDP TCP 调试端口，也不在 Profile 目录写入 `DevToolsActivePort` 文件，杜绝本机其他进程直连窃取 Cookie。
- **受控本地注入（`kuroko run` / `act env-write`）** — 严格遵守全局熔断开关（`pause`）、策略防篡改锁（`POLICY_TAMPERED`）与按账号权限策略，支持命令黑/白名单（`run_denied_commands` / `run_allowed_commands`），并对子进程输出中的原文、`base64`（含 `\n`/`\r\n`）、`base64url`、`hex` 与反转变形执行流式脱敏。

> **坦诚的威胁模型说明**：`kuroko` 的核心目标是防止账号凭据、Cookie 与 API Key 泄漏进大模型上下文、日志、提示词注入钓鱼表单或被失控 Agent 自行提权。但如果一个不受信任的 Agent 在**同一操作系统用户**下拥有无沙箱的任意 Shell 执行权限，操作系统层的同用户边界依然存在。生产或高价值账号场景请优先使用 **`os-keychain`** / **`1password-cli`** / **`bitwarden-cli`**（避免 `file-key`），并将不可信 Agent 放入容器或独立系统用户中隔离运行。

---

## 常用原生命令速查

| 命令 | 说明 |
| --- | --- |
| `kuroko capabilities` | Agent 首步调用：查看当前已授权账号、放权档位、可用插件与已挂载上下文 |
| `kuroko connect --sync` | 一键同步 `SKILL.md` 到 Claude Code、OpenAI Codex、DeepSeek Harness 与 `~/.agents` |
| `kuroko ui` | 启动本地无侧边栏数字仓库控制台（`127.0.0.1` + 实时 SSE） |
| `kuroko account add <id>` / `open <id>` / `auto-login <id>` | 新增账号货位、打开持久登录会话或零明文盲填账号密码与 2FA |
| `kuroko pause` / `kuroko resume` | 全局熔断总闸：瞬间暂停或恢复全部 Agent 访问权限 |
| `kuroko plugin store` / `install <id>` / `create` | 浏览/安装 8 款原生 YAML 插件或生成 `kuroko-exec-v1` 插件脚手架 |
| `kuroko get api <plugin> <action>` / `act api ...` | 发起零明文只读查询或写操作（密钥在本地守护进程中自动注入） |
| `kuroko act vault-capture --from <ref> --as <KEY>` | 从页面/剪贴板盲捕获打码密钥并直接加密存入凭据柜 |
| `kuroko run --with <KEY> -- <cmd>` | 为本地子进程安全注入环境变量并对 stdout/stderr 流式脱敏 |
| `kuroko policy lock` / `kuroko doctor` | 将 `policy.yaml` SHA-256 锁定进系统钥匙串并执行 7 项体检 |

---

## 仓库结构

基于 `pnpm` Workspaces + Node.js 22+ TypeScript ESM：

- `packages/core` — 安全微内核：URL/SSRF 与 `.gitignore` 策略引擎、快照脱敏盾、外部不可信内容隔离边界、账号与上下文管理器、结构化审计日志 `audit.jsonl`。
- `packages/vault` — 加密凭据后端（`os-keychain` / `file-key` / `1password-cli` / `bitwarden-cli`）、RFC 6238 动态 TOTP 生成与策略防篡改锁。
- `packages/host-bridge` — 宿主机 Chromium 与 Firefox 只读历史/书签安全桥接与敏感参数清洗。
- `packages/connectors` — 域名限定邮箱 OTP 提取（IMAP `EXAMINE` / Gmail PKCE / Outlook PKCE / 本地目录）、声明式 `.yaml` 代理与 `kuroko-exec-v1` 可执行插件引擎。
- `packages/daemon` — 本地 `0600` IPC 守护进程、纯 CDP 浏览器管理、实时观战服务、单站移交服务、Harness 同步服务与数字仓库 Web 控制台。
- `packages/cli` — 轻量原生 `kuroko` CLI（npm 包名 `kuroko-cli`）。
- `skills/SKILL.md` — 面向各大 Coding Harness 的标准操作协议。
- `recipes/` — 8 款原生 API 插件清单（`recipes/plugins/`）与 6 套站点指南（`recipes/*.md`）。
- `extensions/session-handoff` — 可选最小权限 MV3 Chrome 单站登录态移交扩展。

---

## 开源协议

MIT © 2026 [kuroko contributors](./LICENSE)

## Community & Links / 友情链接

- [LINUX DO](https://linux.do) - 新的理想型社区 (Where possible begins)
