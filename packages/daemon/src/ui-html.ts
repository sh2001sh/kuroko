/**
 * Self-contained Local Glass-Box Console for `kuroko ui`.
 * Architecture: Zero-Sidebar Full-Screen Architectural Warehouse (Braun × Teenage Engineering × Apple Pro × Linear).
 * The entire system is presented as ONE cohesive tactile physical warehouse:
 *   - Floating glass Top Command Rail (with ⌘K instant spatial search & physical controls)
 *   - Loading Dock & Optical Airlock (live SSE-driven photon comets, rotational inertia, magnetic parallax, breaker)
 *   - Numbered Account Bays (BAY 01..N: open conductive / read-only glass / physically sealed diagonal-hatched crates)
 *   - Modular Lower Warehouse Racks (Native Plugin Store, Context Cartridges, Sealed AES-256-GCM Secret Drawers)
 *   - Spring Slide-Over Inspection Drawers (Harness Dock, Plugin Import, Live Audit Stream, Settings & Health)
 *   - Floating Bottom Floor Dock (zero left sidebar!)
 */
export function buildDashboardHtml(token: string): string {
  const faviconSvg = encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" fill="none">' +
      '<rect x="8" y="8" width="240" height="240" rx="58" fill="#0B0B0D"/>' +
      '<path d="M58 70 C58 60.06 66.06 52 76 52 H122 C122 114 98 164 58 202 V70 Z" fill="#FFFFFF"/>' +
      '<path d="M198 186 C198 195.94 189.94 204 180 204 H134 C134 142 158 92 198 54 V186 Z" fill="#8A8A94"/>' +
      '</svg>',
  );

  return `<!doctype html>
<html lang="zh-CN" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>kuroko · Glass-Box Local Console</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,${faviconSvg}" />
<style>
  /* ===== Quiet Alabaster Warehouse Light (Swiss Industrial / Braun) ===== */
  :root, [data-theme="light"] {
    color-scheme: light;
    --bg: #f3f3f5;
    --bg-floor-dot: rgba(9, 9, 11, 0.08);
    --bg-glass: rgba(255, 255, 255, 0.78);
    --bg-card: #ffffff;
    --bg-bay-recess: #ececf0;
    --bg-subtle: #f6f6f8;
    --bg-hover: rgba(9, 9, 11, 0.045);
    --bg-active: rgba(9, 9, 11, 0.08);
    --bg-input: #f8f8fa;
    --border: rgba(9, 9, 11, 0.085);
    --border-strong: rgba(9, 9, 11, 0.16);
    --hairline: rgba(9, 9, 11, 0.065);
    --hatch: repeating-linear-gradient(-45deg, transparent, transparent 7px, rgba(9, 9, 11, 0.032) 7px, rgba(9, 9, 11, 0.032) 14px);
    --text: #09090b;
    --text-secondary: #52525b;
    --text-tertiary: #8c8c96;
    --btn-primary-bg: #111113;
    --btn-primary-hover: #27272a;
    --btn-primary-text: #ffffff;
    --green: #16a34a;
    --green-soft: rgba(22, 163, 74, 0.11);
    --amber: #b45309;
    --amber-soft: rgba(217, 119, 6, 0.12);
    --red: #dc2626;
    --red-soft: rgba(220, 38, 38, 0.10);
    --switch-on: #18181b;
    --switch-off: #d4d4d8;
    --switch-knob: #ffffff;
    --bar-track: rgba(9, 9, 11, 0.07);
    --bar-fill: #18181b;
    --chart-read: #18181b;
    --chart-write: #71717a;
    --chart-blocked: #dc2626;
    --shadow-card: 0 1px 2px rgba(0, 0, 0, 0.03), 0 6px 20px rgba(0, 0, 0, 0.025);
    --shadow-float: 0 12px 36px rgba(0, 0, 0, 0.09), 0 0 0 1px rgba(9, 9, 11, 0.07);
    --shadow-seg: 0 1px 3px rgba(0, 0, 0, 0.09);
    --shadow-drawer: -18px 0 64px rgba(0, 0, 0, 0.14), 0 0 0 1px rgba(9, 9, 11, 0.07);
    --modal-backdrop: rgba(9, 9, 11, 0.30);
    --code-bg: #f4f4f6;
  }

  /* ===== Deep Obsidian Warehouse Dark (Teenage Engineering × Linear Pro) ===== */
  [data-theme="dark"] {
    color-scheme: dark;
    --bg: #08080a;
    --bg-floor-dot: rgba(255, 255, 255, 0.075);
    --bg-glass: rgba(17, 17, 21, 0.78);
    --bg-card: #111115;
    --bg-bay-recess: #0c0c0f;
    --bg-subtle: #17171c;
    --bg-hover: rgba(255, 255, 255, 0.048);
    --bg-active: rgba(255, 255, 255, 0.09);
    --bg-input: #15151a;
    --border: rgba(255, 255, 255, 0.085);
    --border-strong: rgba(255, 255, 255, 0.16);
    --hairline: rgba(255, 255, 255, 0.065);
    --hatch: repeating-linear-gradient(-45deg, transparent, transparent 7px, rgba(255, 255, 255, 0.028) 7px, rgba(255, 255, 255, 0.028) 14px);
    --text: #fafafa;
    --text-secondary: #a1a1aa;
    --text-tertiary: #6e6e78;
    --btn-primary-bg: #fafafa;
    --btn-primary-hover: #e4e4e7;
    --btn-primary-text: #09090b;
    --green: #34d399;
    --green-soft: rgba(52, 211, 153, 0.14);
    --amber: #fbbf24;
    --amber-soft: rgba(251, 191, 36, 0.14);
    --red: #f87171;
    --red-soft: rgba(248, 113, 113, 0.14);
    --switch-on: #fafafa;
    --switch-off: #2c2c34;
    --switch-knob: #09090b;
    --bar-track: rgba(255, 255, 255, 0.08);
    --bar-fill: #e4e4e7;
    --chart-read: #e4e4e7;
    --chart-write: #71717a;
    --chart-blocked: #f87171;
    --shadow-card: inset 0 1px 0 rgba(255, 255, 255, 0.04), 0 8px 28px rgba(0, 0, 0, 0.34);
    --shadow-float: 0 16px 48px rgba(0, 0, 0, 0.58), 0 0 0 1px rgba(255, 255, 255, 0.09);
    --shadow-seg: 0 1px 3px rgba(0, 0, 0, 0.45);
    --shadow-drawer: -24px 0 80px rgba(0, 0, 0, 0.72), 0 0 0 1px rgba(255, 255, 255, 0.09);
    --modal-backdrop: rgba(0, 0, 0, 0.62);
    --code-bg: #0c0c0f;
  }

  :root {
    --sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Inter", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
    --mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace;
    --radius-card: 16px;
    --radius-sm: 9px;
    --spring-snappy: cubic-bezier(0.22, 1.26, 0.36, 1);
    --spring-fluid: cubic-bezier(0.32, 0.72, 0, 1);
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation-duration: 0.01ms !important; transition-duration: 0.01ms !important; }
  }

  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  body {
    margin: 0; min-height: 100vh;
    background-color: var(--bg);
    background-image: radial-gradient(var(--bg-floor-dot) 1px, transparent 1px);
    background-size: 22px 22px;
    color: var(--text);
    font-family: var(--sans); font-size: 13.5px; line-height: 1.5;
    -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale;
    overflow-x: hidden;
  }
  code, pre, .mono { font-family: var(--mono); }
  .num { font-variant-numeric: tabular-nums; }

  /* ===== Floating Top Command Rail (Zero Sidebar!) ===== */
  .top-rail {
    position: sticky; top: 0; z-index: 50;
    backdrop-filter: blur(20px) saturate(160%);
    -webkit-backdrop-filter: blur(20px) saturate(160%);
    background: var(--bg-glass);
    border-bottom: 1px solid var(--border);
  }
  .top-rail-inner {
    max-width: 1360px; margin: 0 auto; padding: 10px 28px;
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
  }
  .rail-brand { display: flex; align-items: center; gap: 11px; flex-shrink: 0; }
  .brand-icon { width: 30px; height: 30px; flex-shrink: 0; }
  .brand-name { font-size: 15.5px; font-weight: 700; letter-spacing: -0.035em; line-height: 1.1; }
  .brand-tag {
    font-family: var(--mono); font-size: 10px; font-weight: 600; letter-spacing: 0.08em;
    color: var(--text-tertiary); text-transform: uppercase; margin-top: 2px;
    display: flex; align-items: center; gap: 6px;
  }
  .live-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--green); flex-shrink: 0; box-shadow: 0 0 0 2.5px var(--green-soft); }
  body.is-paused .live-dot { background: var(--red); box-shadow: 0 0 0 2.5px var(--red-soft); }

  /* Center Spatial Search Pill (⌘K) */
  .rail-search {
    position: relative; flex: 1; max-width: 380px; min-width: 180px;
  }
  .rail-search svg {
    position: absolute; left: 12px; top: 50%; transform: translateY(-50%);
    width: 14px; height: 14px; color: var(--text-tertiary); pointer-events: none;
  }
  .rail-search input {
    width: 100%; background: var(--bg-subtle); color: var(--text);
    border: 1px solid var(--border); border-radius: 10px;
    padding: 7px 46px 7px 34px; font-family: inherit; font-size: 12.5px; outline: none;
    transition: border-color 0.16s ease, background 0.16s ease, box-shadow 0.16s ease;
  }
  .rail-search input:focus { border-color: var(--text); background: var(--bg-card); box-shadow: 0 0 0 3px var(--bg-hover); }
  .rail-kbd {
    position: absolute; right: 9px; top: 50%; transform: translateY(-50%);
    font-family: var(--mono); font-size: 10px; color: var(--text-tertiary);
    padding: 1px 5px; border-radius: 5px; border: 1px solid var(--border); background: var(--bg-card);
    pointer-events: none;
  }

  .rail-controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; flex-shrink: 0; }

  /* ===== Fluid Segmented Control ===== */
  .segmented {
    position: relative; display: inline-flex; align-items: center; gap: 2px;
    background: var(--bg-subtle); border: 1px solid var(--border);
    padding: 3px; border-radius: 9px;
  }
  .seg-thumb {
    position: absolute; top: 3px; bottom: 3px; left: 0; border-radius: 6px;
    background: var(--bg-card); box-shadow: var(--shadow-seg);
    pointer-events: none; z-index: 0;
    transition: transform 0.34s var(--spring-fluid), width 0.34s var(--spring-fluid), background 0.22s ease;
  }
  .seg-thumb.is-yolo { background: var(--red); box-shadow: 0 2px 10px var(--red-soft); }
  .seg {
    position: relative; z-index: 1; border: none; background: transparent;
    color: var(--text-secondary); padding: 4px 10px; border-radius: 6px;
    font-family: inherit; font-size: 12px; font-weight: 500; cursor: pointer;
    transition: color 0.18s ease, transform 0.18s var(--spring-snappy); white-space: nowrap;
  }
  .seg:hover { color: var(--text); }
  .seg:active { transform: scale(0.95); }
  .seg.active { color: var(--text); font-weight: 600; }
  .seg.yolo-on { color: #ffffff; font-weight: 600; }

  /* ===== Tactile Precision Buttons ===== */
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    border-radius: 9px; border: 1px solid var(--border-strong); background: var(--bg-card);
    color: var(--text); padding: 6.5px 12px; font-family: inherit; font-size: 12.5px; font-weight: 500;
    cursor: pointer; white-space: nowrap;
    transition: background 0.15s ease, border-color 0.15s ease, transform 0.24s var(--spring-snappy);
  }
  .btn:hover { background: var(--bg-subtle); transform: translateY(-0.5px); }
  .btn:active { transform: scale(0.96) translateY(0.5px); }
  .btn.primary { background: var(--btn-primary-bg); border-color: transparent; color: var(--btn-primary-text); font-weight: 600; }
  .btn.primary:hover { background: var(--btn-primary-hover); }
  .btn.ghost { background: transparent; border-color: transparent; color: var(--text-secondary); }
  .btn.ghost:hover { background: var(--bg-hover); color: var(--text); }
  .btn.danger { background: transparent; border-color: var(--border); color: var(--red); }
  .btn.danger:hover { background: var(--red-soft); border-color: transparent; }
  .btn.kill-paused { background: var(--red); border-color: transparent; color: #ffffff; font-weight: 600; }
  .btn.sm { padding: 4px 9px; font-size: 11.5px; border-radius: 7px; }
  .btn.icon-only { padding: 6.5px 8px; }
  .btn svg { width: 14px; height: 14px; }

  /* ===== Live Watch Target Picker Popover ===== */
  .watch-wrap { position: relative; display: inline-flex; align-items: center; }
  .watch-badge {
    display: inline-flex; align-items: center; justify-content: center;
    font-family: var(--mono); font-size: 10px; font-weight: 700; min-width: 16px; height: 16px;
    padding: 0 5px; border-radius: 999px; background: rgba(128, 128, 128, 0.24); line-height: 1;
  }
  .watch-caret { width: 11px !important; height: 11px !important; opacity: 0.72; transition: transform 0.22s var(--spring-snappy); }
  .watch-wrap.open .watch-caret { transform: rotate(180deg); }
  .watch-popover {
    position: absolute; top: calc(100% + 9px); right: 0; width: 326px; max-height: 440px; overflow-y: auto; z-index: 90;
    background: color-mix(in srgb, var(--bg-card) 96%, transparent); backdrop-filter: blur(24px) saturate(150%); -webkit-backdrop-filter: blur(24px) saturate(150%);
    border: 1px solid var(--border-strong); border-radius: 14px; box-shadow: var(--shadow-float); padding: 6px;
    opacity: 0; pointer-events: none; transform: translateY(-6px) scale(0.97); transform-origin: top right;
    transition: opacity 0.18s ease, transform 0.28s var(--spring-snappy);
  }
  .watch-wrap.open .watch-popover { opacity: 1; pointer-events: auto; transform: translateY(0) scale(1); }
  .wp-head {
    padding: 7px 10px 7px; display: flex; align-items: center; justify-content: space-between; gap: 8px;
    border-bottom: 1px solid var(--hairline); margin-bottom: 4px;
  }
  .wp-title { font-size: 12px; font-weight: 650; color: var(--text); }
  .wp-meta { font-family: var(--mono); font-size: 10px; color: var(--text-tertiary); }
  .wp-group {
    font-family: var(--mono); font-size: 9.5px; font-weight: 650; letter-spacing: 0.08em; text-transform: uppercase;
    color: var(--text-tertiary); padding: 7px 10px 3px;
  }
  .wp-item {
    width: 100%; border: none; background: transparent; color: var(--text); border-radius: 9px;
    padding: 7.5px 10px; display: flex; align-items: center; gap: 10px; cursor: pointer;
    text-align: left; font-family: inherit; transition: background 0.14s ease, transform 0.16s var(--spring-snappy);
  }
  .wp-item:hover { background: var(--bg-hover); }
  .wp-item:active { transform: scale(0.985); }
  .wp-icon {
    width: 28px; height: 28px; border-radius: 7px; flex-shrink: 0;
    background: var(--bg-subtle); border: 1px solid var(--border); display: grid; place-items: center; color: var(--text);
  }
  .wp-icon svg { width: 14px; height: 14px; }
  .wp-body { min-width: 0; flex: 1; }
  .wp-name { font-size: 12.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; display: flex; align-items: center; gap: 6px; }
  .wp-sub { font-family: var(--mono); font-size: 10.5px; color: var(--text-tertiary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin-top: 1px; }

  /* ===== Full-Screen Warehouse Floor ===== */
  .warehouse-floor {
    max-width: 1360px; margin: 0 auto; padding: 22px 28px 116px;
    display: flex; flex-direction: column; gap: 26px;
  }
  section[id^="zone-"] { scroll-margin-top: 76px; }

  /* ===== Section Floor Markers (Swiss Warehouse Typography) ===== */
  .zone-header {
    display: flex; align-items: flex-end; justify-content: space-between; gap: 16px;
    margin-bottom: 12px; flex-wrap: wrap;
  }
  .zone-title-wrap { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
  .zone-code {
    font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: 0.10em;
    color: var(--text-tertiary); padding: 2px 7px; border-radius: 5px;
    background: var(--bg-card); border: 1px solid var(--border);
  }
  .zone-title { font-size: 17px; font-weight: 650; letter-spacing: -0.025em; margin: 0; }
  .zone-sub { font-size: 12.5px; color: var(--text-tertiary); }
  .zone-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

  /* ===== ZONE 01: LOADING DOCK & OPTICAL AIRLOCK ===== */
  .dock-shell {
    background: var(--bg-card); border: 1px solid var(--border);
    border-radius: 20px; box-shadow: var(--shadow-card); overflow: hidden;
  }
  .dock-bar {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 11px 20px; border-bottom: 1px solid var(--hairline); flex-wrap: wrap;
  }
  .dock-bar-left { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
  .dock-beacon {
    display: inline-flex; align-items: center; gap: 7px;
    font-family: var(--mono); font-size: 11px; font-weight: 700; letter-spacing: 0.08em;
    text-transform: uppercase;
  }
  .dock-kpis {
    display: flex; align-items: center; gap: 14px;
    font-family: var(--mono); font-size: 11.5px; color: var(--text-secondary);
  }
  .dock-kpis strong { color: var(--text); font-weight: 700; }

  .sb-stage {
    position: relative; padding: 26px 26px 24px;
    background: var(--bg-bay-recess);
    background-image: radial-gradient(var(--border-strong) 1px, transparent 1px);
    background-size: 18px 18px;
    min-height: 292px;
    display: grid; grid-template-columns: 256px minmax(220px, 1fr) 316px;
    align-items: center; gap: 24px;
  }
  @media (max-width: 1020px) {
    .sb-stage { grid-template-columns: 1fr; padding: 18px; }
    .sb-svg { display: none; }
  }
  .sb-svg { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; z-index: 1; overflow: visible; }
  .sb-col { position: relative; z-index: 2; display: flex; flex-direction: column; gap: 8px; min-width: 0; align-self: start; }
  .sb-col-label {
    height: 18px; line-height: 18px;
    font-family: var(--mono); font-size: 10px; font-weight: 600; letter-spacing: 0.09em;
    color: var(--text-tertiary); text-transform: uppercase; padding: 0 4px;
    display: flex; align-items: center; justify-content: space-between;
  }

  .sb-harness {
    position: relative; display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 9px 13px; border-radius: 11px; background: var(--bg-card); border: 1px solid var(--border);
    box-shadow: var(--shadow-card); cursor: pointer;
    transition: border-color 0.18s ease, transform 0.22s var(--spring-snappy), box-shadow 0.18s ease;
  }
  .sb-harness:hover { border-color: var(--border-strong); transform: translateX(2px); }
  .sb-harness.is-idle { opacity: 0.56; }
  .sb-harness.is-firing { border-color: var(--text); transform: translateX(4px); box-shadow: 0 0 0 3px var(--bg-active); }
  .sb-h-main { display: flex; align-items: center; gap: 9px; min-width: 0; }
  .sb-led { width: 6px; height: 6px; border-radius: 50%; background: var(--text-tertiary); flex-shrink: 0; }
  .sb-led.on { background: var(--green); box-shadow: 0 0 0 2.5px var(--green-soft); }
  .sb-led.amber { background: var(--amber); box-shadow: 0 0 0 2.5px var(--amber-soft); }
  .sb-led.red { background: var(--red); box-shadow: 0 0 0 2.5px var(--red-soft); }
  .sb-h-name { font-size: 12.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .sb-h-sub { font-size: 10.5px; color: var(--text-tertiary); font-family: var(--mono); }
  .sb-jack {
    width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0;
    background: var(--bg-card); border: 2px solid var(--border-strong); transition: all 0.2s ease;
  }
  .sb-jack.live { border-color: var(--text); background: var(--text); }
  .sb-jack.ro { border-color: var(--text-secondary); background: var(--bg-card); }

  /* Center Glass-Box Airlock */
  .sb-core-wrap { position: relative; z-index: 2; display: flex; flex-direction: column; align-items: center; gap: 12px; }
  .sb-airlock { position: relative; width: 172px; height: 172px; display: grid; place-items: center; will-change: transform; }
  .sb-airlock.recoil { animation: sbBlockRecoil 0.44s cubic-bezier(0.36, 0.07, 0.19, 0.97); }
  @keyframes sbBlockRecoil {
    0% { transform: translateX(0); } 18% { transform: translateX(-8px); } 42% { transform: translateX(5px); }
    68% { transform: translateX(-2.5px); } 86% { transform: translateX(1px); } 100% { transform: translateX(0); }
  }
  .sb-ring-outer { position: absolute; inset: 0; border-radius: 50%; border: 1px dashed var(--border-strong); will-change: transform; }
  body.is-paused .sb-ring-outer { border-color: var(--red-soft); }
  .sb-ring-inner {
    position: absolute; inset: 14px; border-radius: 50%;
    background: var(--bg-card); border: 1.5px solid var(--border-strong);
    box-shadow: 0 10px 34px rgba(0, 0, 0, 0.08);
    transition: border-color 0.24s ease, box-shadow 0.26s ease, transform 0.34s var(--spring-snappy);
  }
  .sb-airlock.flash-ok .sb-ring-inner { border-color: var(--text); box-shadow: 0 0 0 8px var(--bg-active); transform: scale(1.035); }
  .sb-airlock.flash-shield .sb-ring-inner { border-color: var(--green); box-shadow: 0 0 0 11px var(--green-soft); transform: scale(1.05); }
  .sb-airlock.flash-block .sb-ring-inner { border-color: var(--red); box-shadow: 0 0 0 11px var(--red-soft); transform: scale(0.955); }
  body.is-paused .sb-ring-inner { border-color: var(--red); box-shadow: 0 0 0 6px var(--red-soft); }
  .sb-port {
    position: absolute; top: 50%; width: 11px; height: 11px; border-radius: 50%;
    background: var(--text); border: 2.5px solid var(--bg-card); transform: translateY(-50%); z-index: 4;
  }
  .sb-port.left { left: 8px; }
  .sb-port.right { right: 8px; }
  body.is-paused .sb-port { background: var(--red); }
  .sb-core-content { position: relative; z-index: 3; display: flex; flex-direction: column; align-items: center; gap: 5px; }
  .sb-core-logo { width: 40px; height: 40px; }
  .sb-core-title { font-family: var(--mono); font-size: 9.5px; font-weight: 700; letter-spacing: 0.1em; color: var(--text); }
  .sb-core-state {
    font-family: var(--mono); font-size: 9px; font-weight: 600; letter-spacing: 0.05em;
    padding: 2px 7px; border-radius: 999px; background: var(--bg-subtle); color: var(--text-secondary);
    border: 1px solid var(--border); white-space: nowrap;
  }
  .sb-airlock.flash-shield .sb-core-state { background: var(--green-soft); color: var(--green); border-color: transparent; }
  .sb-airlock.flash-block .sb-core-state { background: var(--red-soft); color: var(--red); border-color: transparent; }
  body.is-paused .sb-core-state { background: var(--red-soft); color: var(--red); border-color: transparent; }

  .sb-breaker {
    display: inline-flex; align-items: center; gap: 8px; padding: 5px 12px; border-radius: 999px;
    background: var(--bg-card); border: 1px solid var(--border-strong); cursor: pointer;
    font-family: var(--mono); font-size: 11px; font-weight: 600; color: var(--text);
    transition: all 0.2s var(--spring-snappy);
  }
  .sb-breaker:hover { background: var(--bg-hover); }
  .sb-breaker:active { transform: scale(0.95); }
  .sb-breaker.paused { background: var(--red); border-color: transparent; color: #ffffff; }

  /* Right Switchboard Mini-Bay Terminals */
  .sb-slot { padding: 2px; border-radius: 12px; background: var(--bg-hover); border: 1px dashed var(--border); }
  .sb-cartridge {
    display: flex; align-items: center; gap: 9px; padding: 8px 11px; border-radius: 10px;
    background: var(--bg-card); border: 1px solid var(--border); box-shadow: var(--shadow-card);
    transition: transform 0.38s var(--spring-snappy), opacity 0.22s ease, border-color 0.18s ease, box-shadow 0.2s ease;
    will-change: transform;
  }
  .sb-cartridge.perm-paused { transform: translateX(14px); opacity: 0.48; border-style: dashed; background-image: var(--hatch); }
  .sb-cartridge.is-hit { border-color: var(--text); box-shadow: 0 0 0 3px var(--bg-active); animation: sbCartKick 0.36s var(--spring-snappy); }
  .sb-cartridge.is-hit-block { border-color: var(--red); box-shadow: 0 0 0 3px var(--red-soft); animation: sbBlockRecoil 0.38s ease; }
  .sb-cartridge.just-seated { animation: sbCartSeat 0.32s var(--spring-snappy); }
  .sb-cartridge.power-dim { opacity: 0.4; }
  @keyframes sbCartKick { 0% { transform: translateX(0); } 30% { transform: translateX(5px); } 70% { transform: translateX(-1.5px); } 100% { transform: translateX(0); } }
  @keyframes sbCartSeat { 0% { transform: translateX(12px); } 55% { transform: translateX(-2.5px); } 100% { transform: translateX(0); } }
  .sb-cart-mark {
    width: 26px; height: 26px; border-radius: 7px; flex-shrink: 0;
    background: var(--bg-subtle); border: 1px solid var(--border); display: grid; place-items: center; color: var(--text);
  }
  .sb-cart-mark svg { width: 13px; height: 13px; }
  .sb-cart-body { min-width: 0; flex: 1; cursor: pointer; }
  .sb-cart-title { font-size: 12.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .sb-cart-sub { font-size: 10.5px; color: var(--text-tertiary); font-family: var(--mono); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .sb-perm-chip {
    border: 1px solid var(--border-strong); background: var(--bg-subtle); color: var(--text-secondary);
    border-radius: 6px; padding: 3px 7px; font-family: var(--sans); font-size: 11px; font-weight: 600;
    cursor: pointer; flex-shrink: 0; transition: all 0.16s var(--spring-snappy);
  }
  .sb-perm-chip:active { transform: scale(0.92); }
  .sb-perm-chip.auto { background: var(--btn-primary-bg); color: var(--btn-primary-text); border-color: transparent; }
  .sb-perm-chip.ro { background: var(--bg-card); color: var(--text); border-color: var(--border-strong); }
  .sb-perm-chip.paused { background: var(--red-soft); color: var(--red); border-color: transparent; }

  .sb-cable { fill: none; stroke-linecap: round; transition: stroke 0.2s ease, opacity 0.2s ease; }
  .sb-cable.active { stroke: var(--text); stroke-opacity: 0.42; stroke-width: 1.75; }
  .sb-cable.flow { stroke: var(--text); stroke-opacity: 0.22; stroke-width: 1.75; stroke-dasharray: 5 11; animation: sbFlow 1.8s linear infinite; }
  .sb-cable.ro { stroke: var(--text-secondary); stroke-opacity: 0.45; stroke-width: 1.5; stroke-dasharray: 4 4; }
  .sb-cable.broken { stroke: var(--border-strong); stroke-opacity: 0.35; stroke-width: 1.25; stroke-dasharray: 2 6; }
  body.is-paused .sb-cable.flow { animation-play-state: paused; opacity: 0.12; }
  @keyframes sbFlow { from { stroke-dashoffset: 32; } to { stroke-dashoffset: 0; } }

  .sb-tape {
    display: flex; align-items: center; gap: 12px; padding: 9px 20px;
    border-top: 1px solid var(--hairline); background: var(--bg-card);
    font-family: var(--mono); font-size: 11.5px; color: var(--text-secondary);
  }
  .sb-tape-badge {
    font-size: 10px; font-weight: 700; letter-spacing: 0.06em; padding: 2px 6px;
    border-radius: 4px; background: var(--bg-subtle); color: var(--text); border: 1px solid var(--border); flex-shrink: 0;
  }
  .sb-tape-text { flex: 1; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .sb-tape-text.slide-up { animation: tapeSlideUp 0.26s var(--spring-fluid); }
  @keyframes tapeSlideUp { from { opacity: 0.35; transform: translateY(5px); } to { opacity: 1; transform: translateY(0); } }

  /* ===== ZONE 02: NUMBERED ACCOUNT BAYS (实体仓库货位网格) ===== */
  .bay-grid {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px;
  }
  @media (max-width: 1180px) { .bay-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
  @media (max-width: 840px) { .bay-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 560px) { .bay-grid { grid-template-columns: 1fr; } }

  .bay-recess {
    padding: 4px; border-radius: 18px;
    background: var(--bg-bay-recess); border: 1px solid var(--border);
  }
  .bay-crate {
    height: 100%; background: var(--bg-card); border-radius: 14px;
    border: 1px solid var(--border); padding: 16px;
    display: flex; flex-direction: column; gap: 12px; cursor: pointer;
    position: relative; overflow: hidden;
    transition: transform 0.34s var(--spring-snappy), border-color 0.18s ease, box-shadow 0.22s ease, opacity 0.22s ease;
    will-change: transform;
  }
  .bay-crate:hover { transform: translateY(-3px); border-color: var(--border-strong); box-shadow: var(--shadow-card); }
  .bay-crate.is-sealed {
    background-image: var(--hatch); opacity: 0.64; border-style: dashed;
    transform: translateY(2px) scale(0.985);
  }
  .bay-crate.is-sealed:hover { opacity: 0.88; transform: translateY(0) scale(0.99); }
  .bay-busbar {
    position: absolute; top: 0; left: 16px; right: 16px; height: 2px; border-radius: 0 0 2px 2px;
    background: var(--text); opacity: 0.7; transition: opacity 0.2s ease, background 0.2s ease;
  }
  .bay-crate.is-ro .bay-busbar { background: var(--text-tertiary); opacity: 0.45; }
  .bay-crate.is-sealed .bay-busbar { background: var(--red); opacity: 0.45; }
  .bay-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .bay-num { font-family: var(--mono); font-size: 10px; font-weight: 700; letter-spacing: 0.08em; color: var(--text-tertiary); }
  .bay-head { display: flex; align-items: center; gap: 11px; }
  .bay-mark {
    width: 38px; height: 38px; border-radius: 10px; flex-shrink: 0;
    background: var(--bg-subtle); border: 1px solid var(--border);
    display: grid; place-items: center; color: var(--text);
  }
  .bay-mark svg { width: 18px; height: 18px; }
  .bay-name { font-size: 14.5px; font-weight: 650; letter-spacing: -0.02em; line-height: 1.2; }
  .bay-domain { font-family: var(--mono); font-size: 11px; color: var(--text-tertiary); margin-top: 2px; }
  .bay-pills { display: flex; flex-wrap: wrap; gap: 5px; }
  .bay-foot {
    margin-top: auto; padding-top: 11px; border-top: 1px solid var(--hairline);
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
  }
  .bay-add {
    min-height: 178px; border: 1.5px dashed var(--border-strong); border-radius: 16px;
    background: transparent; display: flex; flex-direction: column; align-items: center; justify-content: center;
    gap: 8px; padding: 16px; color: var(--text-tertiary); cursor: pointer; font-family: inherit;
    transition: border-color 0.18s ease, background 0.18s ease, color 0.18s ease, transform 0.24s var(--spring-snappy);
  }
  .bay-add.is-wide { grid-column: 1 / -1; min-height: 52px; flex-direction: row; gap: 10px; padding: 0 18px; border-radius: 13px; }
  .bay-add svg { width: 18px; height: 18px; flex-shrink: 0; opacity: 0.78; }
  .bay-add:hover { border-color: var(--text); background: var(--bg-card); color: var(--text); transform: translateY(-2px); }

  /* ===== ZONE 03: LOWER MODULAR WAREHOUSE RACKS ===== */
  .rack-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }
  .rack-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
  .rack-grid-3 > *, .rack-grid-2 > * { min-width: 0; }
  @media (max-width: 1120px) { .rack-grid-3 { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 760px) { .rack-grid-3, .rack-grid-2 { grid-template-columns: 1fr; } }

  .card {
    background: var(--bg-card); border-radius: var(--radius-card);
    border: 1px solid var(--border); box-shadow: var(--shadow-card); overflow: hidden;
  }
  .card-pad { padding: 16px 18px; }
  .rack-head {
    padding: 13px 16px; border-bottom: 1px solid var(--hairline);
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
  }
  .rack-title { font-size: 13px; font-weight: 650; display: inline-flex; align-items: center; gap: 8px; }
  .rack-meta { font-family: var(--mono); font-size: 11px; color: var(--text-tertiary); }

  .row {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 11px 16px; position: relative;
  }
  .row + .row::before { content: ""; position: absolute; top: 0; left: 16px; right: 16px; height: 1px; background: var(--hairline); }
  .row-main { display: flex; align-items: center; gap: 11px; min-width: 0; flex: 1; }
  .row-glyph {
    width: 30px; height: 30px; border-radius: 8px; flex-shrink: 0;
    background: var(--bg-subtle); border: 1px solid var(--border);
    display: grid; place-items: center; color: var(--text-secondary);
  }
  .row-glyph svg { width: 14px; height: 14px; }
  .row-body { min-width: 0; flex: 1; }
  .row-title { font-size: 13px; font-weight: 550; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .row-sub { font-size: 11.5px; color: var(--text-tertiary); margin-top: 1px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .row-end { display: flex; align-items: center; gap: 7px; flex-shrink: 0; }

  /* Store Mini-Crates inside Plugins Rack */
  .plugin-rack-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
  @media (max-width: 1120px) { .plugin-rack-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 600px) { .plugin-rack-grid { grid-template-columns: 1fr; } }
  .store-card {
    background: var(--bg-card); border-radius: 14px; border: 1px solid var(--border);
    box-shadow: var(--shadow-card); padding: 15px; display: flex; flex-direction: column; gap: 11px;
    transition: border-color 0.18s ease, transform 0.28s var(--spring-snappy);
  }
  .store-card:hover { border-color: var(--border-strong); transform: translateY(-2px); }
  .store-top { display: flex; align-items: flex-start; gap: 10px; }
  .store-mark {
    width: 34px; height: 34px; border-radius: 9px; flex-shrink: 0;
    background: var(--bg-subtle); border: 1px solid var(--border); display: grid; place-items: center; color: var(--text);
  }
  .store-mark svg { width: 16px; height: 16px; }
  .store-title { font-size: 13.5px; font-weight: 600; letter-spacing: -0.015em; }
  .store-desc { font-size: 11.5px; color: var(--text-secondary); margin-top: 2px; line-height: 1.45; }
  .store-foot { margin-top: auto; padding-top: 10px; border-top: 1px solid var(--hairline); display: flex; align-items: center; justify-content: space-between; gap: 6px; }

  /* ===== Tags, Status Dots & iOS Squishy Switch ===== */
  .tag {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 7px; border-radius: 6px; font-size: 10.5px; font-weight: 500;
    background: var(--bg-subtle); color: var(--text-secondary); border: 1px solid var(--border); white-space: nowrap;
  }
  .tag.ok { background: var(--green-soft); color: var(--green); border-color: transparent; }
  .tag.amber { background: var(--amber-soft); color: var(--amber); border-color: transparent; }
  .tag.red { background: var(--red-soft); color: var(--red); border-color: transparent; }
  .tag.clickable { cursor: pointer; }
  .tag.clickable:hover { opacity: 0.8; }

  .status-dot { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 500; color: var(--text-secondary); white-space: nowrap; }
  .status-dot::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--text-tertiary); }
  .status-dot.ok { color: var(--text); }
  .status-dot.ok::before { background: var(--green); }
  .status-dot.warn { color: var(--red); }
  .status-dot.warn::before { background: var(--red); }

  .ios-switch { position: relative; display: inline-block; width: 38px; height: 22px; flex-shrink: 0; cursor: pointer; }
  .ios-switch input { opacity: 0; width: 0; height: 0; position: absolute; }
  .ios-slider { position: absolute; inset: 0; border-radius: 999px; background: var(--switch-off); transition: background 0.24s var(--spring-fluid); }
  .ios-slider::before {
    content: ""; position: absolute; left: 2.5px; top: 2.5px; width: 17px; height: 17px; border-radius: 999px;
    background: #ffffff; box-shadow: 0 1px 3px rgba(0, 0, 0, 0.24);
    transition: transform 0.34s var(--spring-snappy), width 0.15s ease, background 0.2s ease;
  }
  .ios-switch:active .ios-slider::before { width: 21px; }
  .ios-switch input:checked + .ios-slider { background: var(--switch-on); }
  .ios-switch input:checked + .ios-slider::before { transform: translateX(16px); background: var(--switch-knob); }
  .ios-switch:active input:checked + .ios-slider::before { transform: translateX(12px); width: 21px; }

  /* ===== Floating Bottom Warehouse Dock (Zero Left Sidebar!) ===== */
  .bottom-dock {
    position: fixed; bottom: 18px; left: 50%; transform: translateX(-50%); z-index: 60;
    display: inline-flex; align-items: center; gap: 4px;
    padding: 5px; border-radius: 16px;
    background: var(--bg-glass);
    backdrop-filter: blur(22px) saturate(180%);
    -webkit-backdrop-filter: blur(22px) saturate(180%);
    box-shadow: var(--shadow-float);
  }
  .dock-btn {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 7px 12px; border-radius: 11px; border: none; background: transparent;
    color: var(--text-secondary); font-family: inherit; font-size: 12.5px; font-weight: 500;
    cursor: pointer; white-space: nowrap;
    transition: background 0.16s ease, color 0.16s ease, transform 0.24s var(--spring-snappy);
  }
  .dock-btn:hover { background: var(--bg-hover); color: var(--text); transform: translateY(-2px); }
  .dock-btn:active { transform: scale(0.95); }
  .dock-btn.active { background: var(--btn-primary-bg); color: var(--btn-primary-text); font-weight: 600; }
  .dock-btn svg { width: 14px; height: 14px; }
  .dock-sep { width: 1px; height: 18px; background: var(--border); margin: 0 3px; }
  .dock-badge {
    font-family: var(--mono); font-size: 10px; padding: 0 5px; border-radius: 999px;
    background: var(--bg-hover); color: var(--text-tertiary);
  }
  .dock-btn.active .dock-badge { background: rgba(128,128,128,0.22); color: inherit; }

  /* ===== Tactile Slide-Over Warehouse Drawers (Physical Pull-Out!) ===== */
  .drawer-backdrop {
    position: fixed; inset: 0; z-index: 80;
    background: var(--modal-backdrop);
    backdrop-filter: blur(8px); -webkit-backdrop-filter: blur(8px);
    opacity: 0; pointer-events: none; transition: opacity 0.24s ease;
    display: flex; justify-content: flex-end;
  }
  .drawer-backdrop.open { opacity: 1; pointer-events: auto; }
  .drawer-panel {
    width: 100%; max-width: 580px; height: 100%; background: var(--bg-card);
    box-shadow: var(--shadow-drawer); display: flex; flex-direction: column;
    transform: translateX(100%);
    transition: transform 0.38s var(--spring-fluid);
    will-change: transform;
  }
  .drawer-panel.wide { max-width: 720px; }
  .drawer-backdrop.open .drawer-panel { transform: translateX(0); }
  .drawer-head {
    padding: 18px 22px; border-bottom: 1px solid var(--hairline);
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-shrink: 0;
  }
  .drawer-title { font-size: 16px; font-weight: 650; letter-spacing: -0.02em; display: flex; align-items: center; gap: 9px; }
  .drawer-body { padding: 20px 22px; overflow-y: auto; flex: 1; display: flex; flex-direction: column; gap: 16px; }
  .drawer-body > *, .modal-body > * { flex-shrink: 0; }
  .drawer-foot {
    padding: 14px 22px; border-top: 1px solid var(--hairline);
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-shrink: 0;
  }

  /* ===== Modal Sheet (Quick Secret / 2FA / Context Edit) ===== */
  .modal-backdrop {
    position: fixed; inset: 0; background: var(--modal-backdrop);
    backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px);
    display: flex; align-items: center; justify-content: center; z-index: 95; padding: 20px;
    opacity: 0; pointer-events: none; transition: opacity 0.22s ease;
  }
  .modal-backdrop.open { opacity: 1; pointer-events: auto; }
  .modal-sheet {
    width: 100%; max-width: 500px; background: var(--bg-card); border-radius: 16px;
    box-shadow: var(--shadow-float); overflow: hidden;
    transform: translateY(16px) scale(0.955); transition: transform 0.36s var(--spring-snappy);
  }
  .modal-backdrop.open .modal-sheet { transform: translateY(0) scale(1); }
  .modal-head { padding: 16px 20px; border-bottom: 1px solid var(--hairline); display: flex; align-items: center; justify-content: space-between; }
  .modal-title { font-size: 15px; font-weight: 650; letter-spacing: -0.02em; }
  .modal-body { padding: 18px 20px; display: flex; flex-direction: column; gap: 13px; max-height: 74vh; overflow-y: auto; }
  .modal-foot { padding: 13px 20px; border-top: 1px solid var(--hairline); display: flex; justify-content: flex-end; gap: 8px; }

  /* ===== Forms, Charts & Helpers ===== */
  .field { display: flex; flex-direction: column; gap: 5px; }
  .field label { font-size: 12px; font-weight: 500; color: var(--text-secondary); }
  input[type="text"], input[type="password"], input[type="number"], input[type="url"], select, textarea {
    width: 100%; background: var(--bg-input); color: var(--text);
    border: 1px solid var(--border-strong); border-radius: var(--radius-sm);
    padding: 8px 11px; font-family: inherit; font-size: 13px; outline: none;
    transition: border-color 0.14s ease;
  }
  input:focus, select:focus, textarea:focus { border-color: var(--text); }
  textarea { font-family: var(--mono); font-size: 12px; min-height: 108px; resize: vertical; line-height: 1.55; }
  select { width: auto; cursor: pointer; }
  .code-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: var(--radius-sm);
    padding: 10px 12px; font-family: var(--mono); font-size: 11.5px; color: var(--text-secondary); word-break: break-all;
  }
  .dropzone {
    border: 1.5px dashed var(--border-strong); border-radius: 12px; padding: 22px 16px;
    text-align: center; background: var(--bg-subtle); cursor: pointer; transition: all 0.16s ease;
  }
  .dropzone.dragover { border-color: var(--text); background: var(--bg-active); }
  .chart-svg { width: 100%; height: 146px; display: block; }
  .bar-row { display: grid; grid-template-columns: 136px 1fr 30px; align-items: center; gap: 10px; margin: 8px 0; font-size: 12px; }
  .bar-label { font-family: var(--mono); color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .bar-track { height: 5px; border-radius: 999px; background: var(--bar-track); overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; background: var(--bar-fill); }
  .bar-val { text-align: right; font-family: var(--mono); color: var(--text-tertiary); font-size: 11px; }
  .empty { padding: 24px 16px; text-align: center; color: var(--text-tertiary); font-size: 12.5px; }
  .hidden-by-search { display: none !important; }
  .perm-seg {
    display: inline-flex; align-items: center; gap: 2px;
    background: var(--bg-subtle); border: 1px solid var(--border); padding: 2px; border-radius: 8px;
  }
  .perm-btn {
    border: none; background: transparent; color: var(--text-tertiary);
    padding: 3px 8px; border-radius: 6px; font-family: inherit; font-size: 11px; font-weight: 500; cursor: pointer;
    transition: all 0.15s var(--spring-snappy);
  }
  .perm-btn:active { transform: scale(0.93); }
  .perm-btn.on-auto { background: var(--btn-primary-bg); color: var(--btn-primary-text); font-weight: 600; }
  .perm-btn.on-read { background: var(--bg-card); color: var(--text); font-weight: 600; box-shadow: var(--shadow-seg); }
  .perm-btn.on-pause { background: var(--red-soft); color: var(--red); font-weight: 600; }
  .preset-bar { display: flex; flex-wrap: wrap; gap: 6px; }
  .preset-chip {
    display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--bg-card); color: var(--text);
    font-family: inherit; font-size: 12px; font-weight: 500; cursor: pointer;
    transition: all 0.2s var(--spring-snappy);
  }
  .preset-chip:hover { border-color: var(--border-strong); transform: translateY(-1px); }
  .preset-chip:active { transform: scale(0.95); }
  .preset-chip svg { width: 13px; height: 13px; color: var(--text-secondary); }
  .toast {
    position: fixed; bottom: 82px; left: 50%; transform: translateX(-50%);
    background: var(--text); color: var(--bg);
    padding: 9px 18px; border-radius: 999px; font-size: 12.5px; font-weight: 550;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28); display: none; z-index: 120;
    animation: toastSpring 0.34s var(--spring-snappy) both;
  }
  .toast.error { background: var(--red); color: #ffffff; }
  @keyframes toastSpring { from { opacity: 0; transform: translate(-50%, 14px) scale(0.93); } to { opacity: 1; transform: translate(-50%, 0) scale(1); } }
</style>
</head>
<body>

<!-- ===== FLOATING TOP COMMAND RAIL (ZERO SIDEBAR) ===== -->
<header class="top-rail">
  <div class="top-rail-inner">
    <div class="rail-brand">
      <svg class="brand-icon" viewBox="0 0 256 256" fill="none" aria-hidden="true">
        <defs>
          <linearGradient id="ui-drape" x1="136" y1="68" x2="198" y2="202" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#A1A1AA" />
            <stop offset="100%" stop-color="#52525B" />
          </linearGradient>
        </defs>
        <rect x="8" y="8" width="240" height="240" rx="58" fill="#0B0B0D" stroke="rgba(255,255,255,0.16)" stroke-width="5" />
        <path d="M58 70 C58 60.06 66.06 52 76 52 H122 C122 114 98 164 58 202 V70 Z" fill="#FFFFFF" />
        <path d="M198 186 C198 195.94 189.94 204 180 204 H134 C134 142 158 92 198 54 V186 Z" fill="url(#ui-drape)" />
      </svg>
      <div>
        <div class="brand-name">kuroko</div>
        <div class="brand-tag"><span class="live-dot" id="sse-dot"></span><span id="rail-status">WAREHOUSE · SSE</span></div>
      </div>
    </div>

    <div class="rail-search">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="11" cy="11" r="8"/><path d="M21 21l-4.35-4.35"/></svg>
      <input type="text" id="warehouse-search" data-i18n-placeholder="searchPlaceholder" placeholder="过滤仓库货位、插件、上下文或凭据…" />
      <span class="rail-kbd">⌘K</span>
    </div>

    <div class="rail-controls">
      <div class="segmented" role="group" aria-label="Permission Mode">
        <button class="seg active" id="mode-standard" type="button" data-i18n="modeStandard">标准护栏</button>
        <button class="seg" id="mode-yolo" type="button" data-i18n="modeYolo">YOLO 放行</button>
      </div>
      <div class="segmented" role="group" aria-label="Language">
        <button class="seg" id="lang-zh" type="button">中文</button>
        <button class="seg" id="lang-en" type="button">EN</button>
      </div>
      <div class="segmented" role="group" aria-label="Theme">
        <button class="seg" id="theme-light" type="button" data-i18n="themeLight">浅色</button>
        <button class="seg" id="theme-dark" type="button" data-i18n="themeDark">深色</button>
      </div>
      <button class="btn sm" id="btn-killswitch" type="button" data-i18n="btnPauseShort">总闸：放权</button>
      <div class="watch-wrap" id="watch-wrap">
        <button class="btn primary sm" id="btn-quick-watch" type="button" aria-haspopup="menu" aria-expanded="false">
          <span class="sb-led on" id="watch-live-led" style="display:none;width:5px;height:5px;"></span>
          <span data-i18n="openWatch">实时观战</span>
          <span class="watch-badge" id="watch-running-count" style="display:none;">0</span>
          <svg class="watch-caret" id="watch-caret" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="display:none;"><polyline points="6 9 12 15 18 9"/></svg>
        </button>
        <div class="watch-popover" id="watch-popover" role="menu"></div>
      </div>
    </div>
  </div>
</header>

<!-- ===== FULL-SCREEN ARCHITECTURAL WAREHOUSE FLOOR ===== -->
<main class="warehouse-floor">

  <!-- ZONE 01: LOADING DOCK & OPTICAL AIRLOCK -->
  <section id="zone-dock">
    <div class="dock-shell" id="sb-card">
      <div class="dock-bar">
        <div class="dock-bar-left">
          <span class="dock-beacon"><span class="live-dot"></span><span data-i18n="dockTitle">ZONE 01 · 装卸光闸</span></span>
          <div class="dock-kpis">
            <span><span data-i18n="kpiBays">活跃货位</span> <strong class="num" id="kpi-bays">0</strong></span>
            <span>·</span>
            <span><span data-i18n="kpiActions">审计</span> <strong class="num" id="kpi-actions">0</strong></span>
            <span>·</span>
            <span><span data-i18n="kpiRedacted">脱敏</span> <strong class="num" id="kpi-redacted">0</strong></span>
            <span>·</span>
            <span><span data-i18n="kpiBlocked">拦截</span> <strong class="num" id="kpi-blocked">0</strong></span>
            <span>·</span>
            <span><span data-i18n="kpiVault">密封凭据</span> <strong class="num" id="kpi-vault">0</strong></span>
          </div>
        </div>
        <div style="display:flex;align-items:center;gap:8px;">
          <button class="btn sm" id="btn-sb-demo" type="button" data-i18n="sbDemoBtn">演示信号流</button>
          <button class="btn sm" id="btn-open-harness-drawer" type="button" data-i18n="btnHarnessDrawer">接入码头</button>
        </div>
      </div>

      <div class="sb-stage" id="sb-stage">
        <svg class="sb-svg" id="sb-svg"></svg>

        <!-- Left Bay: Coding Harness Docks -->
        <div class="sb-col">
          <div class="sb-col-label">
            <span data-i18n="sbColHarness">Coding Harness 码头</span>
            <span id="sb-harness-count">0/0</span>
          </div>
          <div id="sb-harness-col" style="display:flex;flex-direction:column;gap:8px;"></div>
        </div>

        <!-- Center Bay: Zero-Plaintext Optical Airlock -->
        <div class="sb-core-wrap">
          <div class="sb-airlock" id="sb-airlock">
            <div class="sb-ring-outer" id="sb-ring-outer"></div>
            <div class="sb-ring-inner" id="sb-ring-inner"></div>
            <span class="sb-port left" id="sb-port-left"></span>
            <span class="sb-port right" id="sb-port-right"></span>
            <div class="sb-core-content" id="sb-core-content">
              <svg class="sb-core-logo" viewBox="0 0 256 256" fill="none" aria-hidden="true">
                <rect x="8" y="8" width="240" height="240" rx="58" fill="#0B0B0D" stroke="rgba(255,255,255,0.18)" stroke-width="5" />
                <path d="M58 70 C58 60.06 66.06 52 76 52 H122 C122 114 98 164 58 202 V70 Z" fill="#FFFFFF" />
                <path d="M198 186 C198 195.94 189.94 204 180 204 H134 C134 142 158 92 198 54 V186 Z" fill="#8A8A94" />
              </svg>
              <div class="sb-core-title">GLASS-BOX</div>
              <div class="sb-core-state" id="sb-core-state">ZERO-PLAINTEXT</div>
            </div>
          </div>
          <button class="sb-breaker" id="sb-breaker-btn" type="button">
            <span class="sb-led on" id="sb-breaker-led"></span>
            <span id="sb-breaker-label" data-i18n="sbBreakerOn">总闸：放权运行中</span>
          </button>
        </div>

        <!-- Right Bay: Live Outbound Cartridges -->
        <div class="sb-col">
          <div class="sb-col-label">
            <span data-i18n="sbColAccounts">在线账号通道</span>
            <span id="sb-acct-count">0/0</span>
          </div>
          <div id="sb-accounts-col" style="display:flex;flex-direction:column;gap:8px;"></div>
        </div>
      </div>

      <div class="sb-tape">
        <span class="sb-tape-badge" id="sb-tape-badge">LIVE</span>
        <span class="sb-tape-text" id="sb-tape-text" data-i18n="sbTapeIdle">仓库已就绪 · 点击「演示信号流」查看真实光学脉冲，或点击下方任意货箱拉出抽屉</span>
        <span class="mono" style="font-size:11px;color:var(--text-tertiary);" id="daemon-meta">—</span>
      </div>
    </div>
  </section>

  <!-- ZONE 02: ACCOUNT STORAGE BAYS (主货架 · 编号实体货箱) -->
  <section id="zone-bays">
    <div class="zone-header">
      <div class="zone-title-wrap">
        <span class="zone-code">ZONE 02</span>
        <h2 class="zone-title" data-i18n="zoneBaysTitle">账号货架</h2>
        <span class="zone-sub" data-i18n="zoneBaysSub">每个货位封装独立登录态、凭据、2FA 与放权开关；点击货箱拉出详情抽屉</span>
      </div>
      <div class="zone-actions">
        <div class="preset-bar" id="acct-presets-bar"></div>
        <button class="btn primary sm" id="btn-acct-add" type="button" data-i18n="btnAcctAdd">+ 存入账号</button>
      </div>
    </div>
    <div class="bay-grid" id="bay-grid"></div>
  </section>

  <!-- ZONE 03: PLUGIN RACK (插件原生货架 + 直接导入抽屉) -->
  <section id="zone-plugins">
    <div class="zone-header">
      <div class="zone-title-wrap">
        <span class="zone-code">ZONE 03</span>
        <h2 class="zone-title" data-i18n="zonePluginsTitle">零明文插件库</h2>
        <span class="zone-sub" data-i18n="zonePluginsSub">支持声明式 YAML 代理与 kuroko-exec-v1 可执行插件，一键上架或从本地/链接导入</span>
      </div>
      <div class="zone-actions">
        <div class="segmented">
          <button class="seg active" data-psub="store" type="button" data-i18n="psubStore">原生货架</button>
          <button class="seg" data-psub="installed" type="button" data-i18n="psubInstalled">已上架</button>
        </div>
        <button class="btn sm" id="btn-open-import-drawer" type="button" data-i18n="btnImportPlugin">导入插件</button>
      </div>
    </div>
    <div id="psub-store"><div class="plugin-rack-grid" id="native-store-grid"></div></div>
    <div id="psub-installed" style="display:none;"><div class="card" id="connectors-list"></div></div>
  </section>

  <!-- ZONE 04: CONTEXT CARTRIDGE RACK & SEALED SECRET DRAWERS (上下文卡带 + 加密凭据柜) -->
  <section id="zone-racks">
    <div class="zone-header">
      <div class="zone-title-wrap">
        <span class="zone-code">ZONE 04</span>
        <h2 class="zone-title" data-i18n="zoneRacksTitle">上下文卡带与密封凭据柜</h2>
        <span class="zone-sub" data-i18n="zoneRacksSub">左侧按需插拔非敏感背景与浏览器记忆；右侧 AES-256-GCM 加密存放全部密钥与 TOTP</span>
      </div>
      <div class="zone-actions">
        <select id="ctx-ttl-select" style="padding:5px 10px;font-size:12px;">
          <option value="" data-i18n="ttlPermanent">挂载：永久</option>
          <option value="15m" data-i18n="ttl15m">挂载：15m</option>
          <option value="1h" data-i18n="ttl1h">挂载：1h</option>
          <option value="4h" data-i18n="ttl4h">挂载：4h</option>
        </select>
        <button class="btn sm" id="btn-ctx-new" type="button" data-i18n="btnNewPack">+ 卡带</button>
        <button class="btn sm" id="btn-open-totp-modal" type="button" data-i18n="btnOpenTotp">+ 2FA</button>
        <button class="btn primary sm" id="btn-open-vault-modal" type="button" data-i18n="btnOpenAddVault">+ 存入密钥</button>
      </div>
    </div>

    <div class="rack-grid-3">
      <!-- Rack A: Personal & Host Browser Contexts -->
      <div class="card">
        <div class="rack-head">
          <span class="rack-title" data-i18n="rackCtxTitle">背景与浏览器记忆</span>
          <span class="rack-meta" id="rack-ctx-meta">0</span>
        </div>
        <div id="ctx-combined-list"></div>
      </div>

      <!-- Rack B: Site Recipes Library (6 Bundled) -->
      <div class="card">
        <div class="rack-head">
          <span class="rack-title" data-i18n="rackRecipeTitle">站点操作指南卡带</span>
          <span class="rack-meta mono">sites/*.md</span>
        </div>
        <div id="ctx-bundled-list"></div>
      </div>

      <!-- Rack C: Sealed AES-256-GCM Secret Drawers -->
      <div class="card">
        <div class="rack-head">
          <span class="rack-title" data-i18n="rackVaultTitle">密封加密凭据柜</span>
          <span class="tag mono" id="vault-backend-badge">vault</span>
        </div>
        <div id="vault-list"></div>
      </div>
    </div>
  </section>

</main>

<!-- ===== FLOATING BOTTOM WAREHOUSE DOCK ===== -->
<nav class="bottom-dock" aria-label="Warehouse Floor Dock">
  <button class="dock-btn active" data-dock-scroll="zone-dock" type="button">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/></svg>
    <span data-i18n="dockAirlock">光闸</span>
  </button>
  <button class="dock-btn" data-dock-scroll="zone-bays" type="button">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
    <span data-i18n="dockBays">货架</span>
    <span class="dock-badge" id="dock-bays-count">0</span>
  </button>
  <button class="dock-btn" data-dock-scroll="zone-plugins" type="button">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>
    <span data-i18n="dockPlugins">插件</span>
  </button>
  <button class="dock-btn" data-dock-scroll="zone-racks" type="button">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
    <span data-i18n="dockVault">卡带与凭据</span>
  </button>
  <span class="dock-sep"></span>
  <button class="dock-btn" data-open-drawer="drawer-tower" type="button">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
    <span>AI 控制塔</span>
    <span class="dock-badge" id="dock-tower-badge">0</span>
  </button>
  <button class="dock-btn" data-open-drawer="drawer-harness" type="button">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
    <span data-i18n="dockHarness">接入</span>
  </button>
  <button class="dock-btn" data-open-drawer="drawer-audit" type="button">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
    <span data-i18n="dockAudit">流水</span>
    <span class="dock-badge" id="dock-audit-count">0</span>
  </button>
  <button class="dock-btn" data-open-drawer="drawer-settings" type="button">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>
    <span data-i18n="dockSettings">护栏与设置</span>
  </button>
</nav>

<!-- ===== DRAWER 0: AI CONTROL TOWER (Approvals, Sessions, Agents & Matrix, Distill Review) ===== -->
<div class="drawer-backdrop" id="drawer-tower">
  <div class="drawer-panel wide">
    <div class="drawer-head">
      <div class="drawer-title">AI 控制塔 · Control Tower</div>
      <div style="display:flex;gap:8px;align-items:center;">
        <button class="btn sm" id="btn-tower-refresh" type="button">刷新</button>
        <button class="btn ghost sm" type="button" data-close-drawer="drawer-tower">✕</button>
      </div>
    </div>
    <div class="drawer-body">
      <div class="segmented" id="tower-tabs" style="align-self:flex-start;">
        <button class="seg active" data-tower-tab="approvals" type="button">审批队列 (<span id="tower-cnt-approvals">0</span>)</button>
        <button class="seg" data-tower-tab="sessions" type="button">活跃租约 (<span id="tower-cnt-sessions">0</span>)</button>
        <button class="seg" data-tower-tab="agents" type="button">Agent 权限矩阵 (<span id="tower-cnt-agents">0</span>)</button>
        <button class="seg" data-tower-tab="distill" type="button">能力蒸馏审核 (<span id="tower-cnt-distill">0</span>)</button>
      </div>

      <!-- Tab 1: Approval Inbox -->
      <div id="tower-pane-approvals" style="display:flex;flex-direction:column;gap:12px;">
        <div id="tower-approvals-pending" style="display:flex;flex-direction:column;gap:10px;"></div>
        <div class="card card-pad">
          <div style="font-size:12px;font-weight:600;color:var(--text-secondary);margin-bottom:8px;">最近审批记录</div>
          <div id="tower-approvals-history" style="display:flex;flex-direction:column;gap:6px;"></div>
        </div>
      </div>

      <!-- Tab 2: Active Agent Sessions & Tab Leases -->
      <div id="tower-pane-sessions" style="display:none;flex-direction:column;gap:10px;">
        <div id="tower-sessions-list" style="display:flex;flex-direction:column;gap:10px;"></div>
      </div>

      <!-- Tab 3: Agents & Agent x Account Permission Matrix -->
      <div id="tower-pane-agents" style="display:none;flex-direction:column;gap:12px;">
        <div class="card card-pad" style="display:flex;flex-direction:column;gap:10px;">
          <div style="font-size:13px;font-weight:600;">签发新 Agent Token（KUROKO_AGENT_TOKEN）</div>
          <div class="rack-grid-3">
            <input type="text" id="tower-agent-id" placeholder="agent id (如 research-bot)" />
            <input type="text" id="tower-agent-label" placeholder="显示名称 (可选)" />
            <select id="tower-agent-default-perm">
              <option value="read-only">默认：仅只读</option>
              <option value="require-approval">默认：写操作需审批</option>
              <option value="autonomous">默认：完全放权</option>
              <option value="paused">默认：已封存</option>
            </select>
          </div>
          <div style="display:flex;justify-content:flex-end;">
            <button class="btn primary sm" id="btn-tower-agent-create" type="button">+ 创建并签发 Token</button>
          </div>
          <div id="tower-agent-token-box" class="code-box" style="display:none;user-select:all;"></div>
        </div>
        <div id="tower-agents-list" style="display:flex;flex-direction:column;gap:10px;"></div>
      </div>

      <!-- Tab 4: Distill Review Queue -->
      <div id="tower-pane-distill" style="display:none;flex-direction:column;gap:12px;">
        <div id="tower-distill-drafts" style="display:flex;flex-direction:column;gap:10px;"></div>
        <div class="card card-pad">
          <div style="font-size:12px;font-weight:600;color:var(--text-secondary);margin-bottom:8px;">已保存确定性 Macro</div>
          <div id="tower-distill-macros" style="display:flex;flex-direction:column;gap:6px;"></div>
        </div>
      </div>
    </div>
  </div>
</div>

<!-- ===== DRAWER 1: ACCOUNT BAY INSPECTOR & EDITOR ===== -->
<div class="drawer-backdrop" id="drawer-account">
  <div class="drawer-panel">
    <div class="drawer-head">
      <div class="drawer-title" id="drawer-acct-title">账号货位详情</div>
      <button class="btn ghost sm" type="button" data-close-drawer="drawer-account">✕</button>
    </div>
    <div class="drawer-body">
      <div id="drawer-acct-session-bar" class="card card-pad" style="display:none;background:var(--bg-subtle);">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
          <div>
            <div style="font-weight:600;font-size:13px;" data-i18n="acctSessionTitle">隔离浏览器登录态</div>
            <div class="mono" style="font-size:11px;color:var(--text-tertiary);margin-top:2px;" id="drawer-acct-session-meta">—</div>
          </div>
          <div style="display:flex;gap:6px;">
            <button class="btn sm primary" id="btn-drawer-login" type="button" data-i18n="btnLoginSession">弹窗登录</button>
            <button class="btn sm" id="btn-drawer-mark" type="button" data-i18n="btnMarkLogged">标记已登录</button>
          </div>
        </div>
      </div>

      <div class="rack-grid-2">
        <div class="field">
          <label data-i18n="lblAcctId">货位 ID</label>
          <input type="text" id="acct-id" placeholder="github / cloudflare" />
        </div>
        <div class="field">
          <label data-i18n="lblAcctLabel">显示名称</label>
          <input type="text" id="acct-label" placeholder="GitHub" />
        </div>
      </div>
      <div class="rack-grid-2">
        <div class="field">
          <label data-i18n="lblAcctDomain">主域名</label>
          <input type="text" id="acct-domain" placeholder="github.com" />
        </div>
        <div class="field">
          <label data-i18n="lblAcctPerm">放权档位</label>
          <select id="acct-perm" style="width:100%;">
            <option value="autonomous" data-i18n="permAutonomous">自由发挥（允许登录与操作）</option>
            <option value="read-only" data-i18n="permReadOnly">仅只读（仅查询，禁止变更）</option>
            <option value="paused" data-i18n="permPaused">封存暂停（对 Agent 不可见）</option>
          </select>
        </div>
      </div>
      <div class="rack-grid-2">
        <div class="field">
          <label data-i18n="lblAcctUser">登录账号 / 邮箱</label>
          <input type="text" id="acct-user" placeholder="dev@example.com" />
        </div>
        <div class="field">
          <label data-i18n="lblAcctLoginUrl">登录页 URL（可选）</label>
          <input type="url" id="acct-login-url" placeholder="https://github.com/login" />
        </div>
      </div>
      <div class="field">
        <label data-i18n="lblAcctPassword">登录密码（掩码录入，加密进凭据柜）</label>
        <input type="password" id="acct-password" autocomplete="new-password" placeholder="留空保持不变" />
      </div>
      <div class="rack-grid-2">
        <div class="field">
          <label data-i18n="lblAcctApiKey">API Key / Token（自动关联插件）</label>
          <input type="password" id="acct-apikey" autocomplete="new-password" placeholder="••••••••••••" />
        </div>
        <div class="field">
          <label data-i18n="lblAcctTotp">2FA TOTP 种子</label>
          <input type="password" id="acct-totp" autocomplete="new-password" placeholder="Base32 / otpauth://" />
        </div>
      </div>
      <div class="field">
        <label data-i18n="lblAcctNotes">给 Agent 的操作边界备注</label>
        <input type="text" id="acct-notes" placeholder="Prefer staging workspace; never delete production zones." />
      </div>
    </div>
    <div class="drawer-foot">
      <button class="btn danger sm" id="btn-drawer-acct-del" type="button" style="display:none;" data-i18n="btnDelete">移除货位</button>
      <div style="display:flex;gap:8px;margin-left:auto;">
        <button class="btn" type="button" data-close-drawer="drawer-account" data-i18n="btnCancel">取消</button>
        <button class="btn primary" id="btn-acct-save" type="button" data-i18n="btnAcctSave">存入仓库并放权</button>
      </div>
    </div>
  </div>
</div>

<!-- ===== DRAWER 2: HARNESS CONNECT & LIVE CAPABILITIES ===== -->
<div class="drawer-backdrop" id="drawer-harness">
  <div class="drawer-panel wide">
    <div class="drawer-head">
      <div class="drawer-title" data-i18n="harnessDrawerTitle">接入 Coding Harness（纯 CLI + SKILL）</div>
      <div style="display:flex;gap:8px;">
        <button class="btn primary sm" id="btn-sync-skill" type="button" data-i18n="btnSyncSkill">一键同步 Skill</button>
        <button class="btn ghost sm" type="button" data-close-drawer="drawer-harness">✕</button>
      </div>
    </div>
    <div class="drawer-body">
      <div class="card" id="harness-list"></div>
      <div>
        <div style="font-size:12.5px;font-weight:600;margin-bottom:8px;display:flex;justify-content:space-between;">
          <span data-i18n="capsPreviewTitle">Agent 实时可见仓库货单</span>
          <span class="mono" style="color:var(--text-tertiary);font-size:11px;">kuroko capabilities</span>
        </div>
        <div id="capabilities-preview"></div>
      </div>
      <div>
        <div style="font-size:12.5px;font-weight:600;margin-bottom:8px;" data-i18n="harnessCliTitle">核心原生命令</div>
        <div class="code-box" style="line-height:1.75;">kuroko capabilities<br/>kuroko account open cloudflare<br/>kuroko account auto-login github<br/>kuroko plugin install github-api<br/>kuroko pause &amp;&amp; kuroko resume</div>
      </div>
    </div>
  </div>
</div>

<!-- ===== DRAWER 3: DIRECT PLUGIN IMPORT ===== -->
<div class="drawer-backdrop" id="drawer-import">
  <div class="drawer-panel wide">
    <div class="drawer-head">
      <div class="drawer-title" data-i18n="importDrawerTitle">导入或编写插件清单</div>
      <button class="btn ghost sm" type="button" data-close-drawer="drawer-import">✕</button>
    </div>
    <div class="drawer-body">
      <div class="dropzone" id="plugin-dropzone">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" style="color:var(--text-secondary);margin-bottom:6px;"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
        <div style="font-weight:600;font-size:13px;" data-i18n="dropTitle">拖放 .yaml / .yml 插件文件到此处</div>
        <div style="font-size:11.5px;color:var(--text-tertiary);margin:4px 0 10px;" data-i18n="dropSub">自动校验并热加载，无需重启</div>
        <button class="btn sm" id="btn-pick-file" type="button" data-i18n="btnPickFile">选择文件</button>
        <input type="file" id="plugin-file-input" accept=".yaml,.yml" style="display:none;" />
      </div>

      <div class="card card-pad">
        <div class="field">
          <label data-i18n="lblImportUrl">从 HTTPS 链接导入（防 SSRF + 64KB 校验）</label>
          <div style="display:flex;gap:8px;">
            <input type="url" id="plugin-import-url" placeholder="https://raw.githubusercontent.com/.../api.yaml" style="flex:1;" />
            <button class="btn primary sm" id="btn-import-url" type="button" data-i18n="btnImportUrl">拉取安装</button>
          </div>
        </div>
      </div>

      <div class="card card-pad">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
          <span style="font-size:12.5px;font-weight:600;" data-i18n="impEditorTitle">在线编辑 YAML 清单</span>
          <button class="btn sm" id="btn-plugin-tpl" type="button" data-i18n="btnLoadTemplate">载入模板</button>
        </div>
        <div class="field" style="margin-bottom:10px;">
          <label data-i18n="lblPluginFile">文件名</label>
          <input type="text" id="plugin-edit-file" placeholder="custom-api.yaml" />
        </div>
        <div class="field" style="margin-bottom:12px;">
          <textarea id="plugin-edit-yaml" style="min-height:220px;"></textarea>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;">
          <span class="mono" style="font-size:11px;color:var(--text-tertiary);">CLI: kuroko plugin create &lt;name&gt; --type exec</span>
          <button class="btn primary sm" id="btn-plugin-save" type="button" data-i18n="btnSaveReload">保存并热加载</button>
        </div>
      </div>
    </div>
  </div>
</div>

<!-- ===== DRAWER 4: LIVE AUDIT STREAM & ANALYTICS ===== -->
<div class="drawer-backdrop" id="drawer-audit">
  <div class="drawer-panel wide">
    <div class="drawer-head">
      <div class="drawer-title" data-i18n="auditDrawerTitle">仓库进出流水与审计分析</div>
      <button class="btn ghost sm" type="button" data-close-drawer="drawer-audit">✕</button>
    </div>
    <div class="drawer-body">
      <div class="card card-pad">
        <div style="display:flex;justify-content:space-between;margin-bottom:8px;">
          <span style="font-size:12.5px;font-weight:600;" data-i18n="activityTimeline">活动时间线</span>
          <span style="font-size:11.5px;color:var(--text-tertiary);" data-i18n="timelineLegend">只读 · 变更 · 拦截</span>
        </div>
        <svg class="chart-svg" id="timeline-chart" viewBox="0 0 520 155"></svg>
      </div>
      <div class="rack-grid-2">
        <div class="card card-pad">
          <div style="font-size:12.5px;font-weight:600;margin-bottom:8px;" data-i18n="topHosts">访问域名排行</div>
          <div id="audit-top-hosts"></div>
        </div>
        <div class="card card-pad">
          <div style="font-size:12.5px;font-weight:600;margin-bottom:8px;" data-i18n="riskDist">风险级别分布</div>
          <div id="audit-risk-bars"></div>
        </div>
      </div>
      <div class="card">
        <div style="padding:12px 14px;border-bottom:1px solid var(--hairline);display:flex;gap:8px;flex-wrap:wrap;">
          <input type="text" id="audit-q" data-i18n-placeholder="auditSearchPlaceholder" placeholder="搜索操作、域名或凭据…" style="flex:1;min-width:160px;" />
          <select id="audit-risk">
            <option value="" data-i18n="allRisks">全部风险</option>
            <option value="read">read</option><option value="write">write</option><option value="exec">exec</option><option value="local">local</option>
          </select>
          <select id="audit-status">
            <option value="" data-i18n="allStatuses">全部状态</option>
            <option value="ok">ok</option><option value="blocked">blocked</option><option value="oauth_consent">oauth_consent</option><option value="human_required">human_required</option>
          </select>
          <button class="btn primary sm" id="btn-audit-filter" type="button" data-i18n="applyFilter">筛选</button>
        </div>
        <div id="audit-list"></div>
      </div>
    </div>
  </div>
</div>

<!-- ===== DRAWER 5: SETTINGS, GUARDRAILS & HEALTH ===== -->
<div class="drawer-backdrop" id="drawer-settings">
  <div class="drawer-panel wide">
    <div class="drawer-head">
      <div class="drawer-title" data-i18n="settingsDrawerTitle">系统护栏、体检与运行设置</div>
      <div style="display:flex;gap:8px;">
        <button class="btn danger sm" id="btn-shutdown" type="button" data-i18n="closeServer">关闭控制台</button>
        <button class="btn ghost sm" type="button" data-close-drawer="drawer-settings">✕</button>
      </div>
    </div>
    <div class="drawer-body">
      <div class="card">
        <div class="rack-head">
          <span class="rack-title" data-i18n="systemHealth">运行环境体检</span>
          <span class="rack-meta mono">kuroko doctor</span>
        </div>
        <div id="health-list"></div>
      </div>

      <div class="card">
        <div class="rack-head">
          <span class="rack-title" data-i18n="isolatedBrowsers">活跃隔离浏览器</span>
          <button class="btn sm" id="btn-handoff-code" type="button" data-i18n="newHandoffCode">单站移交码</button>
        </div>
        <div id="browsers-list"></div>
        <div id="handoff-box" style="display:none;margin:0 16px 14px;" class="code-box"></div>
      </div>

      <div class="card">
        <div class="rack-head">
          <span class="rack-title" data-i18n="runtimeConfig">运行偏好</span>
          <button class="btn primary sm" id="btn-save-config" type="button" data-i18n="saveConfig">保存配置</button>
        </div>
        <div class="row"><div class="row-body"><div class="row-title" data-i18n="lblBrowserMode">隔离浏览器模式</div></div><select id="cfg-mode"><option value="parked">parked</option><option value="headless">headless</option></select></div>
        <div class="row"><div class="row-body"><div class="row-title" data-i18n="lblVaultProvider">凭据加密后端</div></div><select id="cfg-vault"><option value="os-keychain">os-keychain</option><option value="file-key">file-key</option><option value="1password-cli">1password-cli</option><option value="bitwarden-cli">bitwarden-cli</option></select></div>
        <div class="row"><div class="row-body"><div class="row-title" data-i18n="lblProfile">默认 Profile / 休眠 / 历史天数</div></div><div style="display:flex;gap:6px;width:250px;"><input type="text" id="cfg-profile" placeholder="sandbox" /><input type="text" id="cfg-idle" placeholder="15m" style="width:68px;" /><input type="number" id="cfg-history-days" min="1" max="365" style="width:64px;" /></div></div>
        <div class="row"><div class="row-body"><div class="row-title" data-i18n="tglMute">后台浏览器静音</div></div><label class="ios-switch"><input type="checkbox" id="cfg-mute" /><span class="ios-slider"></span></label></div>
        <div class="row"><div class="row-body"><div class="row-title" data-i18n="tglAutoFocus">遇验证码 / 2FA 自动前置窗口</div></div><label class="ios-switch"><input type="checkbox" id="cfg-autofocus" /><span class="ios-slider"></span></label></div>
        <div class="row"><div class="row-body"><div class="row-title" data-i18n="tglYoloBypass">YOLO 模式直接放行策略拦截</div></div><label class="ios-switch"><input type="checkbox" id="cfg-yolo-bypass" /><span class="ios-slider"></span></label></div>
      </div>

      <div class="card">
        <div class="rack-head">
          <span class="rack-title"><span data-i18n="securityPolicy">静态安全护栏</span> <span class="tag mono" id="policy-lock-badge">UNLOCKED</span></span>
          <div style="display:flex;gap:6px;">
            <button class="btn sm" id="btn-policy-lock" type="button" data-i18n="btnLockPolicy">锁定策略</button>
            <button class="btn primary sm" id="btn-save-policy" type="button" data-i18n="savePolicy">保存策略</button>
          </div>
        </div>
        <div class="row"><div class="row-body"><div class="row-title" data-i18n="tglPrivateNet">拦截回环与内网 SSRF</div></div><label class="ios-switch"><input type="checkbox" id="pol-private" /><span class="ios-slider"></span></label></div>
        <div class="row"><div class="row-body"><div class="row-title" data-i18n="tglGitignore">写入 .env 前强制检查 .gitignore</div></div><label class="ios-switch"><input type="checkbox" id="pol-gitignore" /><span class="ios-slider"></span></label></div>
        <div class="row"><div class="row-body"><div class="row-title" data-i18n="tglRedact">开启快照密钥自动打码</div></div><label class="ios-switch"><input type="checkbox" id="pol-redact" /><span class="ios-slider"></span></label></div>
        <div class="card-pad" style="border-top:1px solid var(--hairline);display:flex;flex-direction:column;gap:10px;">
          <div class="field"><label data-i18n="lblBlockPatterns">拦截域名模式（每行一条）</label><textarea id="pol-block" style="min-height:84px;"></textarea></div>
          <div class="field"><label data-i18n="lblOauthPatterns">OAuth 授权拦截模式</label><textarea id="pol-oauth" style="min-height:68px;"></textarea></div>
          <div class="field"><label data-i18n="lblAllowHosts">永久放行本地主机</label><textarea id="pol-allow" style="min-height:54px;"></textarea></div>
        </div>
      </div>

      <div class="card">
        <div class="rack-head">
          <span class="rack-title" data-i18n="ephemeralAllowsTitle">会话级临时放行白名单</span>
          <span class="rack-meta mono">kuroko allow</span>
        </div>
        <div style="padding:12px 16px;display:flex;gap:8px;border-bottom:1px solid var(--hairline);">
          <input type="text" id="allow-host-input" placeholder="127.0.0.1:3000" style="flex:1;" />
          <select id="allow-ttl-select"><option value="15m">15m</option><option value="1h">1h</option><option value="4h">4h</option></select>
          <button class="btn primary sm" id="btn-allow-add" type="button" data-i18n="btnAllowAdd">放行</button>
        </div>
        <div id="ephemeral-allows-list"></div>
      </div>
    </div>
  </div>
</div>

<!-- ===== MODAL 1: ADD / ROTATE SECRET ===== -->
<div class="modal-backdrop" id="modal-vault">
  <div class="modal-sheet">
    <div class="modal-head">
      <div class="modal-title" id="modal-vault-title" data-i18n="vaultAddTitle">存入加密凭据</div>
      <button class="btn ghost sm" type="button" data-close-modal="modal-vault">✕</button>
    </div>
    <div class="modal-body">
      <div class="field"><label data-i18n="lblSecretKey">凭据名称</label><input type="text" id="vault-add-key" placeholder="GITHUB_TOKEN / RESEND_API_KEY" /></div>
      <div class="field"><label data-i18n="lblSecretVal">密钥值（密码掩码输入，提交后即刻加密）</label><input type="password" id="vault-add-val" autocomplete="new-password" placeholder="••••••••••••" /></div>
      <div class="rack-grid-2">
        <div class="field"><label data-i18n="lblSecretSite">关联域名</label><input type="text" id="vault-add-site" placeholder="github.com" /></div>
        <div class="field"><label data-i18n="lblSecretField">字段类型</label><input type="text" id="vault-add-field" placeholder="api_key / password" /></div>
      </div>
    </div>
    <div class="modal-foot">
      <button class="btn" type="button" data-close-modal="modal-vault" data-i18n="btnCancel">取消</button>
      <button class="btn primary" id="btn-vault-save" type="button" data-i18n="btnVaultSave">加密入柜</button>
    </div>
  </div>
</div>

<!-- ===== MODAL 2: BIND TOTP 2FA ===== -->
<div class="modal-backdrop" id="modal-totp">
  <div class="modal-sheet">
    <div class="modal-head">
      <div class="modal-title" data-i18n="totpAddTitle">绑定 2FA (TOTP) 种子</div>
      <button class="btn ghost sm" type="button" data-close-modal="modal-totp">✕</button>
    </div>
    <div class="modal-body">
      <div class="field"><label data-i18n="lblTotpSite">站点域名</label><input type="text" id="totp-add-site" placeholder="github.com" /></div>
      <div class="field"><label data-i18n="lblTotpSecret">Base32 密钥或 otpauth:// URI</label><input type="password" id="totp-add-secret" autocomplete="new-password" placeholder="JBSWY3DPEHPK3PXP" /></div>
    </div>
    <div class="modal-foot">
      <button class="btn" type="button" data-close-modal="modal-totp" data-i18n="btnCancel">取消</button>
      <button class="btn primary" id="btn-totp-save" type="button" data-i18n="btnTotpSave">加密绑定</button>
    </div>
  </div>
</div>

<!-- ===== MODAL 3: CONTEXT PACK EDITOR ===== -->
<div class="modal-backdrop" id="modal-ctx">
  <div class="modal-sheet" style="max-width:580px;">
    <div class="modal-head">
      <div class="modal-title" id="modal-ctx-title" data-i18n="ctxModalTitle">编辑上下文卡带</div>
      <button class="btn ghost sm" type="button" data-close-modal="modal-ctx">✕</button>
    </div>
    <div class="modal-body">
      <div class="field"><label data-i18n="lblPackName">名称（如 profile 或 sites/cloudflare）</label><input type="text" id="ctx-edit-name" placeholder="sites/my-console" /></div>
      <div class="field"><label data-i18n="lblPackBody">Markdown 内容（严禁写入明文密钥）</label><textarea id="ctx-edit-content" style="min-height:220px;"></textarea></div>
    </div>
    <div class="modal-foot">
      <button class="btn" type="button" data-close-modal="modal-ctx" data-i18n="btnCancel">取消</button>
      <button class="btn primary" id="btn-ctx-save" type="button" data-i18n="btnCtxSave">保存并插槽挂载</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
(() => {
  const TOKEN = ${JSON.stringify(token)};

  const PLUGIN_LOGOS = {
    'resend-api': '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16v12H4z"/><path d="M4 7l8 6 8-6"/></svg>',
    'github-api': '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.58 2 12.23c0 4.52 2.87 8.35 6.84 9.7.5.1.68-.22.68-.48 0-.24-.01-1.02-.01-1.85-2.78.62-3.37-1.21-3.37-1.21-.46-1.18-1.11-1.5-1.11-1.5-.91-.64.07-.62.07-.62 1 .07 1.53 1.06 1.53 1.06.9 1.56 2.35 1.11 2.92.85.09-.66.35-1.11.63-1.37-2.22-.26-4.55-1.14-4.55-5.07 0-1.12.39-2.03 1.03-2.75-.1-.26-.45-1.3.1-2.71 0 0 .84-.27 2.75 1.05a9.35 9.35 0 0 1 5 0c1.91-1.32 2.75-1.05 2.75-1.05.55 1.41.2 2.45.1 2.71.64.72 1.03 1.63 1.03 2.75 0 3.94-2.34 4.81-4.57 5.06.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.82 0 .27.18.59.69.49A10.22 10.22 0 0 0 22 12.23C22 6.58 17.52 2 12 2z"/></svg>',
    'cloudflare-api': '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17.5 18H7a4.5 4.5 0 0 1-.4-8.98A6 6 0 0 1 18.2 10a3.5 3.5 0 0 1-.7 8z"/></svg>',
    'stripe-api': '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16.5 7.5c-.8-.9-2.2-1.5-4.1-1.5-2.6 0-4.4 1.3-4.4 3.2 0 4.1 8.5 2.3 8.5 6.4 0 2-1.8 3.4-4.7 3.4-2.1 0-3.7-.7-4.8-1.8"/></svg>',
    'openai-api': '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M12 3v6M12 15v6M4.2 7.5l5.2 3M14.6 13.5l5.2 3M19.8 7.5l-5.2 3M9.4 13.5l-5.2 3"/></svg>',
    'vercel-api': '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 4L21 19.5H3L12 4z"/></svg>',
    'linear-api': '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="8.5"/><path d="M6.2 14.8l3 3M5.3 11.4l7.3 7.3M7.2 8.2l8.6 8.6"/></svg>',
    'slack-api': '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><line x1="9" y1="4" x2="9" y2="20"/><line x1="15" y1="4" x2="15" y2="20"/><line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/></svg>',
  };
  const ICONS = {
    doc: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
    globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18z"/></svg>',
    book: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>',
    key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.78 7.78 5.5 5.5 0 0 1 7.78-7.78zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>',
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    box: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>',
    plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
  };

  const I18N = {
    zh: {
      searchPlaceholder: '过滤仓库货位、插件、上下文或凭据…',
      modeStandard: '标准护栏', modeYolo: 'YOLO 放行', themeLight: '浅色', themeDark: '深色',
      btnPauseShort: '总闸：放权', btnResumeShort: '已熔断 · 恢复', openWatch: '实时观战',
      dockTitle: 'ZONE 01 · 装卸光闸', kpiBays: '在线货位', kpiActions: '审计', kpiRedacted: '脱敏', kpiBlocked: '拦截', kpiVault: '密封凭据',
      sbDemoBtn: '演示信号流', btnHarnessDrawer: '接入码头',
      sbColHarness: 'Coding Harness 码头', sbColAccounts: '在线账号通道',
      sbBreakerOn: '总闸：放权运行中', sbBreakerOff: '总闸：已熔断（点击恢复）',
      sbTapeIdle: '仓库已就绪 · 点击「演示信号流」查看光学脉冲，或点击下方任意货箱拉出实体抽屉',
      zoneBaysTitle: '账号货架', zoneBaysSub: '每个编号货位封装独立登录态、凭据、2FA 与放权开关；点击货箱拉出详情抽屉',
      btnAcctAdd: '+ 存入账号', bayAddLabel: '存入新平台账号', bayAddSub: 'GitHub / Cloudflare / 任意网站',
      zonePluginsTitle: '零明文插件库', zonePluginsSub: '声明式 YAML 代理 + kuroko-exec-v1 可执行插件，一键上架或从本地/链接导入',
      psubStore: '原生货架', psubInstalled: '已上架', btnImportPlugin: '导入插件',
      zoneRacksTitle: '上下文卡带与密封凭据柜', zoneRacksSub: '左侧按需插拔非敏感背景与浏览器记忆；右侧 AES-256-GCM 加密存放全部密钥与 TOTP',
      ttlPermanent: '挂载：永久', ttl15m: '挂载：15m', ttl1h: '挂载：1h', ttl4h: '挂载：4h',
      btnNewPack: '+ 卡带', btnOpenTotp: '+ 2FA', btnOpenAddVault: '+ 存入密钥',
      rackCtxTitle: '背景与浏览器记忆', rackRecipeTitle: '站点操作指南卡带', rackVaultTitle: '密封加密凭据柜',
      dockAirlock: '光闸', dockBays: '货架', dockPlugins: '插件', dockVault: '卡带与凭据', dockHarness: '接入', dockAudit: '流水', dockSettings: '护栏与设置',
      acctSessionTitle: '隔离浏览器登录态', btnLoginSession: '弹窗登录', btnMarkLogged: '标记已登录',
      lblAcctId: '货位 ID', lblAcctLabel: '显示名称', lblAcctDomain: '主域名', lblAcctPerm: '放权档位',
      permAutonomous: '自由发挥（允许登录与操作）', permReadOnly: '仅只读（仅查询，禁止变更）', permPaused: '封存暂停（对 Agent 不可见）',
      permShortAuto: '自由发挥', permShortRead: '仅只读', permShortPause: '已封存',
      lblAcctUser: '登录账号 / 邮箱', lblAcctLoginUrl: '登录页 URL（可选）', lblAcctPassword: '登录密码（掩码录入，加密进凭据柜）',
      lblAcctApiKey: 'API Key / Token（自动关联插件）', lblAcctTotp: '2FA TOTP 种子', lblAcctNotes: '给 Agent 的操作边界备注',
      btnCancel: '取消', btnDelete: '移除', btnAcctSave: '存入仓库并放权',
      harnessDrawerTitle: '接入 Coding Harness（纯 CLI + SKILL）', btnSyncSkill: '一键同步 Skill',
      capsPreviewTitle: 'Agent 实时可见仓库货单', harnessCliTitle: '核心原生命令',
      importDrawerTitle: '导入或编写插件清单', dropTitle: '拖放 .yaml / .yml 插件文件到此处', dropSub: '自动校验并热加载，无需重启',
      btnPickFile: '选择文件', lblImportUrl: '从 HTTPS 链接导入（防 SSRF + 64KB 校验）', btnImportUrl: '拉取安装',
      impEditorTitle: '在线编辑 YAML 清单', btnLoadTemplate: '载入模板', lblPluginFile: '文件名', btnSaveReload: '保存并热加载',
      auditDrawerTitle: '仓库进出流水与审计分析', activityTimeline: '活动时间线', timelineLegend: '只读 · 变更 · 拦截',
      topHosts: '访问域名排行', riskDist: '风险级别分布', auditSearchPlaceholder: '搜索操作、域名或凭据…',
      allRisks: '全部风险', allStatuses: '全部状态', applyFilter: '筛选',
      settingsDrawerTitle: '系统护栏、体检与运行设置', closeServer: '关闭控制台', systemHealth: '运行环境体检',
      isolatedBrowsers: '活跃隔离浏览器', newHandoffCode: '单站移交码', runtimeConfig: '运行偏好', saveConfig: '保存配置',
      lblBrowserMode: '隔离浏览器模式', lblVaultProvider: '凭据加密后端', lblProfile: '默认 Profile / 休眠 / 历史天数',
      tglMute: '后台浏览器静音', tglAutoFocus: '遇验证码 / 2FA 自动前置窗口', tglYoloBypass: 'YOLO 模式直接放行策略拦截',
      securityPolicy: '静态安全护栏', btnLockPolicy: '锁定策略', btnUnlockPolicy: '解锁策略', savePolicy: '保存策略',
      tglPrivateNet: '拦截回环与内网 SSRF', tglGitignore: '写入 .env 前强制检查 .gitignore', tglRedact: '开启快照密钥自动打码',
      lblBlockPatterns: '拦截域名模式（每行一条）', lblOauthPatterns: 'OAuth 授权拦截模式', lblAllowHosts: '永久放行本地主机',
      ephemeralAllowsTitle: '会话级临时放行白名单', btnAllowAdd: '放行',
      vaultAddTitle: '存入加密凭据', vaultRotateTitle: '轮换加密凭据', lblSecretKey: '凭据名称', lblSecretVal: '密钥值（掩码输入，提交即加密）',
      lblSecretSite: '关联域名', lblSecretField: '字段类型', btnVaultSave: '加密入柜',
      totpAddTitle: '绑定 2FA (TOTP) 种子', lblTotpSite: '站点域名', lblTotpSecret: 'Base32 密钥或 otpauth:// URI', btnTotpSave: '加密绑定',
      ctxModalTitle: '编辑上下文卡带', ctxModalNewTitle: '新建上下文卡带', lblPackName: '名称（如 profile 或 sites/cloudflare）',
      lblPackBody: 'Markdown 内容（严禁写入明文密钥）', btnCtxSave: '保存并插槽挂载',
      badgeSessionOk: '会话有效', badgeApiOk: 'API 就绪', badgePwOk: '密码已存', badgeTotpOk: '2FA',
      statusSkillReady: 'Skill 已就绪', statusDetected: '待同步', statusNotFound: '未安装',
      statusOk: '正常', statusOptional: '未检测到', statusWarn: '异常',
      btnInstall: '上架', btnInstalled: '已上架', btnEdit: '编辑', btnRotate: '轮换', btnFocus: '前置', btnWatch: '观战', btnSleep: '休眠',
      keyReady: '已就绪', keyMissing: '待存入', kindBuiltin: '内置', kindYaml: 'YAML 代理', kindExec: '可执行插件',
      noBrowsers: '暂无运行中的隔离浏览器（按需启动，闲置自动休眠）。', noAudit: '暂无流水记录。', noHosts: '暂无外域记录。',
      noVault: '凭据柜为空，点击「+ 存入密钥」安全添加。', noAllows: '暂无临时放行记录。',
      sbDemoRunning: '正在演示三段真实光学脉冲…', toastSaved: '已保存', toastDeleted: '已移除', toastPaused: '总闸已熔断：全部 Agent 访问暂停',
      toastResumed: '总闸已合闸：恢复 Agent 放权', toastModeYolo: '已切换为 YOLO 放行', toastModeStd: '已恢复标准护栏',
      toastInstalled: (n) => '已上架 ' + n, toastVaultSaved: (k) => '已加密入柜：' + k, toastTotpSaved: (k) => '已绑定 2FA：' + k,
      toastSkillSynced: (n) => '已同步 SKILL.md 到 ' + n + ' 个 Harness', toastLoginReady: '已打开专属登录页，完成后点窗口右上角「完成」将自动标记会话有效',
      wpTitle: '选择观战目标', wpRunningCount: (n) => n + ' 运行中', wpOnDemand: '按需唤醒',
      wpGroupRunning: '运行中的隔离浏览器', wpGroupBays: '账号货位快速观战', wpGroupSandbox: '通用隔离环境',
      wpSandboxName: '默认沙盒浏览器', wpLiveTag: '运行中', wpWakeTag: '唤醒',
      toastWatchOpened: (name) => '已开启实时观战：' + name,
      confirmShutdown: '确定关闭本地仓库控制台？（守护进程将继续运行）',
      confirmDeleteAccount: (id) => '确定从货架移除 "' + id + '"？（已存入加密柜的密钥仍保留）',
      confirmDeleteVault: (k) => '确定永久删除加密凭据 "' + k + '"？',
      confirmDeletePlugin: (f) => '确定下架插件 "' + f + '"？',
      packDesc: { profile: '个人偏好（无密钥）', 'chrome-history': 'Chrome 历史（脱敏）', 'chrome-bookmarks': 'Chrome 书签', 'firefox-history': 'Firefox 历史', 'firefox-bookmarks': 'Firefox 书签' },
    },
    en: {
      searchPlaceholder: 'Filter bays, plugins, contexts, or secrets…',
      modeStandard: 'Standard', modeYolo: 'YOLO', themeLight: 'Light', themeDark: 'Dark',
      btnPauseShort: 'Breaker: ON', btnResumeShort: 'Paused · Resume', openWatch: 'Live Watch',
      dockTitle: 'ZONE 01 · OPTICAL AIRLOCK', kpiBays: 'Active Bays', kpiActions: 'Audited', kpiRedacted: 'Shielded', kpiBlocked: 'Blocked', kpiVault: 'Secrets',
      sbDemoBtn: 'Simulate Flow', btnHarnessDrawer: 'Harness Dock',
      sbColHarness: 'Coding Harnesses', sbColAccounts: 'Live Bay Channels',
      sbBreakerOn: 'BREAKER: ACTIVE', sbBreakerOff: 'BREAKER: PAUSED (RESUME)',
      sbTapeIdle: 'Warehouse ready · click "Simulate Flow" to preview optical pulses, or click any bay to open its drawer',
      zoneBaysTitle: 'Account Bays', zoneBaysSub: 'Each numbered bay encapsulates isolated login session, credentials, 2FA, and permissions; click to inspect',
      btnAcctAdd: '+ Add Bay', bayAddLabel: 'Add Platform Bay', bayAddSub: 'GitHub / Cloudflare / Any Site',
      zonePluginsTitle: 'Zero-Plaintext Plugin Shelf', zonePluginsSub: 'Declarative YAML proxies & kuroko-exec-v1 executables — 1-click install or direct import',
      psubStore: 'Native Shelf', psubInstalled: 'Installed', btnImportPlugin: 'Import Plugin',
      zoneRacksTitle: 'Context Cartridges & Sealed Secret Drawers', zoneRacksSub: 'Toggle non-secret profiles & browser memory left; AES-256-GCM secrets & TOTP right',
      ttlPermanent: 'Mount: Permanent', ttl15m: 'Mount: 15m', ttl1h: 'Mount: 1h', ttl4h: 'Mount: 4h',
      btnNewPack: '+ Pack', btnOpenTotp: '+ 2FA', btnOpenAddVault: '+ Secret',
      rackCtxTitle: 'Profiles & Browser Memory', rackRecipeTitle: 'Site Guide Cartridges', rackVaultTitle: 'Sealed Secret Drawers',
      dockAirlock: 'Airlock', dockBays: 'Bays', dockPlugins: 'Plugins', dockVault: 'Cartridges', dockHarness: 'Connect', dockAudit: 'Audit', dockSettings: 'Guardrails',
      acctSessionTitle: 'Isolated Browser Session', btnLoginSession: 'Sign In', btnMarkLogged: 'Mark Signed In',
      lblAcctId: 'Bay ID', lblAcctLabel: 'Display Name', lblAcctDomain: 'Domain', lblAcctPerm: 'Permission',
      permAutonomous: 'Autonomous (free login & actions)', permReadOnly: 'Read-only (inspect only)', permPaused: 'Sealed (hidden from Agent)',
      permShortAuto: 'Autonomous', permShortRead: 'Read-only', permShortPause: 'Sealed',
      lblAcctUser: 'Username / Email', lblAcctLoginUrl: 'Login URL (optional)', lblAcctPassword: 'Password (masked, encrypted into drawer)',
      lblAcctApiKey: 'API Key / Token (links plugin)', lblAcctTotp: '2FA TOTP Seed', lblAcctNotes: 'Boundary notes for Agent',
      btnCancel: 'Cancel', btnDelete: 'Remove', btnAcctSave: 'Save to Warehouse',
      harnessDrawerTitle: 'Connect Coding Harnesses (Native CLI + SKILL)', btnSyncSkill: 'Sync Skill',
      capsPreviewTitle: 'Live Agent Capability Manifest', harnessCliTitle: 'Core Native CLI',
      importDrawerTitle: 'Import or Author Plugin Manifest', dropTitle: 'Drop a .yaml / .yml manifest here', dropSub: 'Validated & hot-reloaded immediately',
      btnPickFile: 'Choose File', lblImportUrl: 'Import from HTTPS URL (SSRF-checked, 64KB cap)', btnImportUrl: 'Fetch & Install',
      impEditorTitle: 'Inline YAML Editor', btnLoadTemplate: 'Load Template', lblPluginFile: 'Filename', btnSaveReload: 'Save & Reload',
      auditDrawerTitle: 'Warehouse Telemetry & Audit Stream', activityTimeline: 'Activity Timeline', timelineLegend: 'Read · Write · Blocked',
      topHosts: 'Top Hosts', riskDist: 'Risk Distribution', auditSearchPlaceholder: 'Search action, host, or key…',
      allRisks: 'All Risks', allStatuses: 'All Statuses', applyFilter: 'Filter',
      settingsDrawerTitle: 'Guardrails, Health & Settings', closeServer: 'Shut Down Console', systemHealth: 'Runtime Health',
      isolatedBrowsers: 'Isolated Browsers', newHandoffCode: 'Handoff Code', runtimeConfig: 'Runtime Preferences', saveConfig: 'Save Config',
      lblBrowserMode: 'Browser Mode', lblVaultProvider: 'Vault Backend', lblProfile: 'Profile / Sleep / History Days',
      tglMute: 'Mute isolated browser audio', tglAutoFocus: 'Auto-focus on CAPTCHA / 2FA', tglYoloBypass: 'Bypass policy blocks in YOLO mode',
      securityPolicy: 'Static Security Policy', btnLockPolicy: 'Lock Policy', btnUnlockPolicy: 'Unlock Policy', savePolicy: 'Save Policy',
      tglPrivateNet: 'Block loopback & private SSRF', tglGitignore: 'Require .gitignore for .env', tglRedact: 'Snapshot Shield redaction',
      lblBlockPatterns: 'Blocked URL Patterns', lblOauthPatterns: 'OAuth Consent Patterns', lblAllowHosts: 'Permanently Allowed Hosts',
      ephemeralAllowsTitle: 'Temporary Session Allowlist', btnAllowAdd: 'Allow',
      vaultAddTitle: 'Store Encrypted Secret', vaultRotateTitle: 'Rotate Secret', lblSecretKey: 'Key Name', lblSecretVal: 'Secret Value (masked, encrypted immediately)',
      lblSecretSite: 'Site Domain', lblSecretField: 'Field', btnVaultSave: 'Seal into Drawer',
      totpAddTitle: 'Bind 2FA (TOTP) Seed', lblTotpSite: 'Site Domain', lblTotpSecret: 'Base32 Secret or otpauth:// URI', btnTotpSave: 'Seal 2FA',
      ctxModalTitle: 'Edit Context Cartridge', ctxModalNewTitle: 'New Context Cartridge', lblPackName: 'Pack Name (e.g. profile or sites/cloudflare)',
      lblPackBody: 'Markdown Content (zero secrets)', btnCtxSave: 'Save & Mount',
      badgeSessionOk: 'Session', badgeApiOk: 'API Ready', badgePwOk: 'Password', badgeTotpOk: '2FA',
      statusSkillReady: 'Skill synced', statusDetected: 'Detected', statusNotFound: 'Not installed',
      statusOk: 'Ready', statusOptional: 'Not found', statusWarn: 'Check',
      btnInstall: 'Install', btnInstalled: 'Installed', btnEdit: 'Edit', btnRotate: 'Rotate', btnFocus: 'Focus', btnWatch: 'Watch', btnSleep: 'Sleep',
      keyReady: 'Ready', keyMissing: 'Add key', kindBuiltin: 'Built-in', kindYaml: 'YAML Proxy', kindExec: 'Exec Plugin',
      noBrowsers: 'No isolated browsers running (lazy-starts on demand).', noAudit: 'No audit entries yet.', noHosts: 'No hosts recorded.',
      noVault: 'No secrets sealed yet. Click "+ Secret" to store one.', noAllows: 'No temporary allow entries.',
      sbDemoRunning: 'Running 3-stage optical pulse preview…', toastSaved: 'Saved', toastDeleted: 'Removed', toastPaused: 'Circuit paused: Agent access blocked',
      toastResumed: 'Circuit active: Agent access resumed', toastModeYolo: 'Switched to YOLO mode', toastModeStd: 'Restored Standard guardrails',
      toastInstalled: (n) => 'Installed ' + n, toastVaultSaved: (k) => 'Sealed into drawer: ' + k, toastTotpSaved: (k) => 'Sealed 2FA: ' + k,
      toastSkillSynced: (n) => 'Synced SKILL.md to ' + n + ' Harness(es)', toastLoginReady: 'Opened sign-in window; click "Done" when finished to auto-verify session',
      wpTitle: 'Select Live Browser', wpRunningCount: (n) => n + ' running', wpOnDemand: 'on-demand',
      wpGroupRunning: 'Active Isolated Browsers', wpGroupBays: 'Account Bays', wpGroupSandbox: 'Shared Sandbox',
      wpSandboxName: 'Default Sandbox Browser', wpLiveTag: 'LIVE', wpWakeTag: 'Launch',
      toastWatchOpened: (name) => 'Opened Live Watch: ' + name,
      confirmShutdown: 'Shut down local Console server? (Daemon stays running)',
      confirmDeleteAccount: (id) => 'Remove bay "' + id + '"? (Secrets stay sealed in drawer)',
      confirmDeleteVault: (k) => 'Permanently delete secret "' + k + '"?',
      confirmDeletePlugin: (f) => 'Remove plugin "' + f + '"?',
      packDesc: { profile: 'Preferences (zero secrets)', 'chrome-history': 'Chrome history (redacted)', 'chrome-bookmarks': 'Chrome bookmarks', 'firefox-history': 'Firefox history', 'firefox-bookmarks': 'Firefox bookmarks' },
    },
  };

  let lang = 'zh';
  let theme = 'dark';
  let currentPluginSub = 'store';
  let sseConnected = false;
  let cachedAgentPaused = false;
  let cachedPolicyLock = null;
  let cachedAccounts = [];
  let cachedPresets = [];
  let cachedHarnesses = [];
  let cachedRunningBrowsers = [];
  let cachedDefaultProfile = 'sandbox';
  let editingAccountId = null;
  let sbCablePaths = { left: new Map(), right: new Map() };
  let sbStateResetTimer = null;
  let sbRingAngle = 0;
  let sbRingVel = 0.16;
  let sbMagX = 0, sbMagY = 0, sbMagTargetX = 0, sbMagTargetY = 0;
  const kpiDisplayed = new Map();

  try {
    const sl = localStorage.getItem('kuroko_lang');
    const st = localStorage.getItem('kuroko_theme');
    if (sl === 'en' || sl === 'zh') lang = sl;
    if (st === 'dark' || st === 'light') theme = st;
  } catch {}

  const tr = (k) => (I18N[lang] && I18N[lang][k] !== undefined ? I18N[lang][k] : I18N.en[k] ?? k);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const accountLogoFor = (provider, pluginName) => PLUGIN_LOGOS[pluginName || (provider + '-api')] || PLUGIN_LOGOS[provider] || ICONS.globe;

  let toastTimer = null;
  function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = 'toast' + (isError ? ' error' : '');
    el.style.display = 'block';
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.style.display = 'none'; }, 3000);
  }

  function animateNumber(elId, target) {
    const el = document.getElementById(elId);
    if (!el) return;
    const to = Number(target) || 0;
    const from = kpiDisplayed.has(elId) ? kpiDisplayed.get(elId) : to;
    kpiDisplayed.set(elId, to);
    if (from === to) { el.textContent = String(to); return; }
    const start = performance.now();
    function tick(now) {
      const t = Math.min(1, (now - start) / 420);
      el.textContent = String(Math.round(from + (to - from) * (1 - Math.pow(1 - t, 3))));
      if (t < 1) requestAnimationFrame(tick);
      else el.textContent = String(to);
    }
    requestAnimationFrame(tick);
  }

  function syncSegmentedThumbs() {
    document.querySelectorAll('.segmented').forEach((group) => {
      let thumb = group.querySelector('.seg-thumb');
      if (!thumb) {
        thumb = document.createElement('span');
        thumb.className = 'seg-thumb';
        group.insertBefore(thumb, group.firstChild);
      }
      const active = group.querySelector('.seg.active, .seg.yolo-on');
      if (!active) { thumb.style.opacity = '0'; return; }
      const gr = group.getBoundingClientRect();
      const ar = active.getBoundingClientRect();
      if (ar.width <= 0) return;
      thumb.style.opacity = '1';
      thumb.style.width = ar.width.toFixed(1) + 'px';
      thumb.style.transform = 'translateX(' + (ar.left - gr.left).toFixed(1) + 'px)';
      thumb.classList.toggle('is-yolo', active.classList.contains('yolo-on'));
    });
  }

  function openModal(id) { document.getElementById(id).classList.add('open'); }
  function closeModal(id) { document.getElementById(id).classList.remove('open'); }
  function openDrawer(id) {
    document.querySelectorAll('.drawer-backdrop.open').forEach((d) => { if (d.id !== id) d.classList.remove('open'); });
    document.getElementById(id).classList.add('open');
    if (id === 'drawer-harness') loadHarness().catch(() => {});
    if (id === 'drawer-audit') loadAudit().catch(() => {});
    if (id === 'drawer-settings') loadSettingsDrawer().catch(() => {});
  }
  function closeDrawer(id) { document.getElementById(id).classList.remove('open'); }

  async function api(url, method = 'GET', body = undefined) {
    const res = await fetch(url, {
      method,
      headers: { 'X-Kuroko-Token': TOKEN, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({ ok: false, error: 'HTTP ' + res.status }));
    if (!res.ok || data.ok === false) throw new Error(data.error || ('HTTP ' + res.status));
    return data;
  }

  // Rotational inertia + magnetic parallax rAF loop
  (function startPhysicsLoop() {
    const ringEl = document.getElementById('sb-ring-outer');
    const innerEl = document.getElementById('sb-ring-inner');
    const contentEl = document.getElementById('sb-core-content');
    function frame() {
      const targetVel = cachedAgentPaused ? 0 : 0.16;
      sbRingVel = targetVel + (sbRingVel - targetVel) * (cachedAgentPaused ? 0.93 : 0.965);
      if (Math.abs(sbRingVel) < 0.004 && cachedAgentPaused) sbRingVel = 0;
      sbRingAngle = (sbRingAngle + sbRingVel) % 360;
      if (ringEl) ringEl.style.transform = 'rotate(' + sbRingAngle.toFixed(2) + 'deg)';

      sbMagX += (sbMagTargetX - sbMagX) * 0.14;
      sbMagY += (sbMagTargetY - sbMagY) * 0.14;
      if (contentEl && (Math.abs(sbMagX) > 0.02 || Math.abs(sbMagY) > 0.02)) {
        contentEl.style.transform = 'translate3d(' + sbMagX.toFixed(2) + 'px,' + sbMagY.toFixed(2) + 'px,0)';
      } else if (contentEl && sbMagTargetX === 0 && sbMagTargetY === 0) contentEl.style.transform = '';
      if (innerEl && (Math.abs(sbMagX) > 0.02 || Math.abs(sbMagY) > 0.02)) {
        innerEl.style.translate = (sbMagX * 0.55).toFixed(2) + 'px ' + (sbMagY * 0.55).toFixed(2) + 'px';
      } else if (innerEl && sbMagTargetX === 0 && sbMagTargetY === 0) innerEl.style.translate = '';
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  })();

  function applyTheme(next) {
    theme = next === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', theme);
    document.getElementById('theme-light').classList.toggle('active', theme === 'light');
    document.getElementById('theme-dark').classList.toggle('active', theme === 'dark');
    try { localStorage.setItem('kuroko_theme', theme); } catch {}
    requestAnimationFrame(syncSegmentedThumbs);
  }

  function applyLanguage(next) {
    lang = next === 'en' ? 'en' : 'zh';
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    document.getElementById('lang-zh').classList.toggle('active', lang === 'zh');
    document.getElementById('lang-en').classList.toggle('active', lang === 'en');
    try { localStorage.setItem('kuroko_lang', lang); } catch {}
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const k = el.getAttribute('data-i18n');
      if (k) el.textContent = tr(k);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      const k = el.getAttribute('data-i18n-placeholder');
      if (k) el.setAttribute('placeholder', tr(k));
    });
    renderKillSwitch(cachedAgentPaused, false);
    requestAnimationFrame(syncSegmentedThumbs);
  }

  function renderModeButtons(mode) {
    const isYolo = mode === 'yolo';
    document.getElementById('mode-standard').classList.toggle('active', !isYolo);
    const yb = document.getElementById('mode-yolo');
    yb.classList.toggle('active', false);
    yb.classList.toggle('yolo-on', isYolo);
    requestAnimationFrame(syncSegmentedThumbs);
  }

  function emitSvgRipple(cx, cy, color, maxR = 26) {
    const layer = document.getElementById('sb-pulses');
    if (!layer) return;
    const ns = 'http://www.w3.org/2000/svg';
    const ring = document.createElementNS(ns, 'circle');
    ring.setAttribute('cx', cx.toFixed(1)); ring.setAttribute('cy', cy.toFixed(1));
    ring.setAttribute('r', '4'); ring.setAttribute('fill', 'none');
    ring.setAttribute('stroke', color); ring.setAttribute('stroke-width', '2'); ring.setAttribute('opacity', '0.75');
    layer.appendChild(ring);
    const start = performance.now();
    function step(now) {
      const t = Math.min(1, (now - start) / 460);
      const ease = 1 - Math.pow(1 - t, 3);
      ring.setAttribute('r', (4 + (maxR - 4) * ease).toFixed(1));
      ring.setAttribute('opacity', (0.75 * (1 - t)).toFixed(2));
      ring.setAttribute('stroke-width', (2 - 1.3 * t).toFixed(2));
      if (t < 1) requestAnimationFrame(step); else ring.remove();
    }
    requestAnimationFrame(step);
  }

  function emitPortRipple(portElId, color) {
    const stage = document.getElementById('sb-stage');
    const el = document.getElementById(portElId);
    if (!stage || !el) return;
    const sr = stage.getBoundingClientRect();
    const r = el.getBoundingClientRect();
    emitSvgRipple(r.left - sr.left + r.width / 2, r.top - sr.top + r.height / 2, color, 34);
  }

  function trackCablesDuringTransition(ms = 390) {
    const end = performance.now() + ms;
    function tick(now) { drawSwitchboardCables(); if (now < end) requestAnimationFrame(tick); }
    requestAnimationFrame(tick);
  }

  function renderKillSwitch(paused, cascade = false) {
    const prev = cachedAgentPaused;
    cachedAgentPaused = Boolean(paused);
    document.body.classList.toggle('is-paused', cachedAgentPaused);
    const railBtn = document.getElementById('btn-killswitch');
    if (railBtn) {
      railBtn.classList.toggle('kill-paused', cachedAgentPaused);
      railBtn.textContent = cachedAgentPaused ? tr('btnResumeShort') : tr('btnPauseShort');
    }
    const brkBtn = document.getElementById('sb-breaker-btn');
    const brkLed = document.getElementById('sb-breaker-led');
    const brkLbl = document.getElementById('sb-breaker-label');
    const coreState = document.getElementById('sb-core-state');
    if (brkBtn) brkBtn.classList.toggle('paused', cachedAgentPaused);
    if (brkLed) brkLed.className = 'sb-led ' + (cachedAgentPaused ? 'red' : 'on');
    if (brkLbl) brkLbl.textContent = cachedAgentPaused ? tr('sbBreakerOff') : tr('sbBreakerOn');
    if (coreState) coreState.textContent = cachedAgentPaused ? 'CIRCUIT PAUSED' : 'ZERO-PLAINTEXT';
    document.getElementById('rail-status').textContent = cachedAgentPaused ? 'CIRCUIT PAUSED' : (sseConnected ? 'WAREHOUSE · SSE LIVE' : 'WAREHOUSE · LOCAL');

    if (cascade && prev !== cachedAgentPaused) {
      if (cachedAgentPaused) {
        emitPortRipple('sb-port-left', '#DC2626'); emitPortRipple('sb-port-right', '#DC2626');
        document.querySelectorAll('.sb-cartridge').forEach((el, i) => setTimeout(() => el.classList.add('power-dim'), i * 55));
      } else {
        sbRingVel = 2.4;
        emitPortRipple('sb-port-left', theme === 'dark' ? '#FAFAFA' : '#09090B');
        emitPortRipple('sb-port-right', theme === 'dark' ? '#34D399' : '#16A34A');
        document.querySelectorAll('.sb-cartridge').forEach((el, i) => setTimeout(() => el.classList.remove('power-dim'), i * 65));
      }
    }
    requestAnimationFrame(drawSwitchboardCables);
  }

  function renderSwitchboardNodes() {
    const hCol = document.getElementById('sb-harness-col');
    const aCol = document.getElementById('sb-accounts-col');
    if (!hCol || !aCol) return;

    const harnesses = cachedHarnesses.length ? cachedHarnesses : [
      { id: 'claude', name: 'Claude Code', skillInstalled: true, detected: true },
      { id: 'codex', name: 'OpenAI Codex', skillInstalled: true, detected: true },
      { id: 'dsh', name: 'DeepSeek Harness', skillInstalled: false, detected: true },
    ];
    document.getElementById('sb-harness-count').textContent = harnesses.filter((h) => h.skillInstalled).length + '/' + harnesses.length;
    hCol.innerHTML = harnesses.slice(0, 4).map((h) => {
      const ledCls = h.skillInstalled ? 'on' : (h.detected ? 'amber' : '');
      const subText = h.skillInstalled ? tr('statusSkillReady') : (h.detected ? tr('statusDetected') : tr('statusNotFound'));
      return '<div class="sb-harness' + (h.skillInstalled ? '' : ' is-idle') + '" data-sb-harness="' + esc(h.id) + '">' +
        '<div class="sb-h-main"><span class="sb-led ' + ledCls + '"></span>' +
        '<div style="min-width:0;"><div class="sb-h-name">' + esc(h.name) + '</div><div class="sb-h-sub">' + esc(subText) + '</div></div></div>' +
        '<span class="sb-jack ' + (h.skillInstalled ? 'live' : 'off') + '" data-sb-hjack="' + esc(h.id) + '"></span></div>';
    }).join('');

    const accts = cachedAccounts || [];
    document.getElementById('sb-acct-count').textContent = accts.filter((a) => a.permission !== 'paused').length + '/' + accts.length;
    if (accts.length === 0) {
      aCol.innerHTML = '<div class="sb-slot"><div class="sb-cartridge" style="justify-content:center;cursor:pointer;" id="sb-empty-add"><span class="sb-cart-title">+ ' + esc(tr('bayAddLabel')) + '</span></div></div>';
    } else {
      aCol.innerHTML = accts.slice(0, 4).map((a) => {
        const perm = a.permission || 'autonomous';
        const permCls = perm === 'autonomous' ? 'auto' : (perm === 'read-only' ? 'ro' : 'paused');
        const permTxt = perm === 'autonomous' ? tr('permShortAuto') : (perm === 'read-only' ? tr('permShortRead') : tr('permShortPause'));
        const jackCls = perm === 'autonomous' ? 'live' : (perm === 'read-only' ? 'ro' : 'off');
        const caps = [a.sessionVerifiedAt ? (lang === 'zh' ? '会话' : 'SES') : null, a.hasApiKey && a.apiPluginInstalled ? 'API' : null, a.hasTotp ? '2FA' : null].filter(Boolean).join(' · ') || a.domain;
        return '<div class="sb-slot"><div class="sb-cartridge perm-' + esc(perm) + '" data-sb-acct="' + esc(a.id) + '" data-sb-perm="' + esc(perm) + '">' +
          '<span class="sb-jack ' + jackCls + '" data-sb-ajack="' + esc(a.id) + '"></span>' +
          '<span class="sb-cart-mark">' + accountLogoFor(a.provider, a.pluginName) + '</span>' +
          '<div class="sb-cart-body" data-open-bay="' + esc(a.id) + '"><div class="sb-cart-title">' + esc(a.label) + '</div><div class="sb-cart-sub">' + esc(caps) + '</div></div>' +
          '<button class="sb-perm-chip ' + permCls + '" data-sb-cycle="' + esc(a.id) + '" type="button">' + esc(permTxt) + '</button>' +
          '</div></div>';
      }).join('');
    }
    requestAnimationFrame(drawSwitchboardCables);
  }

  function drawSwitchboardCables() {
    const stage = document.getElementById('sb-stage');
    const svg = document.getElementById('sb-svg');
    const pLeft = document.getElementById('sb-port-left');
    const pRight = document.getElementById('sb-port-right');
    if (!stage || !svg || !pLeft || !pRight) return;
    const sr = stage.getBoundingClientRect();
    if (sr.width < 100 || sr.height < 60) return;
    const pt = (el) => { const r = el.getBoundingClientRect(); return { x: r.left - sr.left + r.width / 2, y: r.top - sr.top + r.height / 2 }; };
    const cL = pt(pLeft), cR = pt(pRight);
    sbCablePaths = { left: new Map(), right: new Map() };
    let markup = '';

    stage.querySelectorAll('[data-sb-hjack]').forEach((jack) => {
      const id = jack.getAttribute('data-sb-hjack');
      const a = pt(jack);
      const dx = Math.max(36, (cL.x - a.x) * 0.52);
      const d = 'M ' + a.x.toFixed(1) + ' ' + a.y.toFixed(1) + ' C ' + (a.x + dx).toFixed(1) + ' ' + a.y.toFixed(1) + ', ' + (cL.x - dx).toFixed(1) + ' ' + cL.y.toFixed(1) + ', ' + cL.x.toFixed(1) + ' ' + cL.y.toFixed(1);
      const live = jack.classList.contains('live') && !cachedAgentPaused;
      sbCablePaths.left.set(id, d);
      markup += '<path class="sb-cable ' + (live ? 'active' : 'broken') + '" d="' + d + '" />';
      if (live) markup += '<path class="sb-cable flow" d="' + d + '" />';
    });

    stage.querySelectorAll('[data-sb-ajack]').forEach((jack) => {
      const id = jack.getAttribute('data-sb-ajack');
      const cart = stage.querySelector('[data-sb-acct="' + CSS.escape(id) + '"]');
      const perm = cart ? cart.getAttribute('data-sb-perm') : 'autonomous';
      const b = pt(jack);
      const dx = Math.max(36, (b.x - cR.x) * 0.52);
      const d = 'M ' + cR.x.toFixed(1) + ' ' + cR.y.toFixed(1) + ' C ' + (cR.x + dx).toFixed(1) + ' ' + cR.y.toFixed(1) + ', ' + (b.x - dx).toFixed(1) + ' ' + b.y.toFixed(1) + ', ' + b.x.toFixed(1) + ' ' + b.y.toFixed(1);
      const cls = cachedAgentPaused || perm === 'paused' ? 'broken' : (perm === 'read-only' ? 'ro' : 'active');
      sbCablePaths.right.set(id, d);
      markup += '<path class="sb-cable ' + cls + '" d="' + d + '" />';
      if (cls === 'active') markup += '<path class="sb-cable flow" d="' + d + '" />';
    });

    markup += '<g id="sb-pulses"></g>';
    svg.setAttribute('viewBox', '0 0 ' + Math.round(sr.width) + ' ' + Math.round(sr.height));
    svg.innerHTML = markup;
  }

  function animatePathPhoton(pathD, color, durationMs, reverse = false) {
    return new Promise((resolve) => {
      const layer = document.getElementById('sb-pulses');
      if (!layer || !pathD) return resolve();
      const ns = 'http://www.w3.org/2000/svg';
      const guide = document.createElementNS(ns, 'path');
      guide.setAttribute('d', pathD);
      const totalLen = guide.getTotalLength();
      const tailCount = 6;
      const nodes = [];
      for (let i = tailCount; i >= 0; i--) {
        const c = document.createElementNS(ns, 'circle');
        c.setAttribute('r', i === 0 ? '4.4' : (3.8 - i * 0.45).toFixed(2));
        c.setAttribute('fill', color);
        c.setAttribute('opacity', i === 0 ? '1' : (0.46 - i * 0.068).toFixed(2));
        layer.appendChild(c);
        nodes.push(c);
      }
      const halo = document.createElementNS(ns, 'circle');
      halo.setAttribute('r', '10.5'); halo.setAttribute('fill', color); halo.setAttribute('opacity', '0.18');
      layer.appendChild(halo);
      const start = performance.now();
      let lastPt = null;
      function step(now) {
        const rawT = Math.min(1, (now - start) / durationMs);
        const eased = rawT < 0.5 ? 2.5 * rawT * rawT * (1.2 - 0.4 * rawT) : 1 - Math.pow(-2 * rawT + 2, 3) / 2;
        const headDist = (reverse ? 1 - eased : eased) * totalLen;
        const dir = reverse ? 1 : -1;
        for (let idx = 0; idx < nodes.length; idx++) {
          const i = tailCount - idx;
          const p = guide.getPointAtLength(Math.max(0, Math.min(totalLen, headDist + dir * i * 7.5)));
          nodes[idx].setAttribute('cx', p.x.toFixed(1)); nodes[idx].setAttribute('cy', p.y.toFixed(1));
          if (i === 0) { halo.setAttribute('cx', p.x.toFixed(1)); halo.setAttribute('cy', p.y.toFixed(1)); lastPt = p; }
        }
        if (rawT < 1) requestAnimationFrame(step);
        else { nodes.forEach((n) => n.remove()); halo.remove(); if (lastPt) emitSvgRipple(lastPt.x, lastPt.y, color, 22); resolve(); }
      }
      requestAnimationFrame(step);
    });
  }

  function setAirlockFlash(mode, labelText) {
    const el = document.getElementById('sb-airlock');
    const st = document.getElementById('sb-core-state');
    if (!el || !st) return;
    el.classList.remove('flash-ok', 'flash-shield', 'flash-block', 'recoil');
    void el.offsetWidth;
    if (mode) el.classList.add('flash-' + mode);
    if (mode === 'ok') sbRingVel = 2.4;
    if (mode === 'shield') { sbRingVel = 3.1; emitPortRipple('sb-port-left', theme === 'dark' ? '#34D399' : '#16A34A'); }
    if (mode === 'block') { sbRingVel = -2.8; el.classList.add('recoil'); emitPortRipple('sb-port-left', theme === 'dark' ? '#F87171' : '#DC2626'); }
    if (labelText) st.textContent = labelText;
    clearTimeout(sbStateResetTimer);
    sbStateResetTimer = setTimeout(() => {
      el.classList.remove('flash-ok', 'flash-shield', 'flash-block', 'recoil');
      st.textContent = cachedAgentPaused ? 'CIRCUIT PAUSED' : 'ZERO-PLAINTEXT';
    }, 1500);
  }

  function updateTape(badge, text) {
    const b = document.getElementById('sb-tape-badge');
    const t = document.getElementById('sb-tape-text');
    if (b) b.textContent = badge;
    if (t) { t.classList.remove('slide-up'); void t.offsetWidth; t.textContent = text; t.classList.add('slide-up'); }
  }

  async function fireSwitchboardPulse(opts) {
    const { harnessId, accountId, outcome = 'ok', actionLabel = 'api.call' } = opts || {};
    const hId = (harnessId && sbCablePaths.left.has(harnessId)) ? harnessId : Array.from(sbCablePaths.left.keys())[0];
    const aId = (accountId && sbCablePaths.right.has(accountId)) ? accountId : Array.from(sbCablePaths.right.keys())[0];
    if (!hId) return;
    const hEl = document.querySelector('[data-sb-harness="' + CSS.escape(hId) + '"]');
    const aEl = aId ? document.querySelector('[data-sb-acct="' + CSS.escape(aId) + '"]') : null;
    const hName = hEl ? (hEl.querySelector('.sb-h-name')?.textContent || hId) : hId;
    const aName = aEl ? (aEl.querySelector('.sb-cart-title')?.textContent || aId) : 'Vault';
    const isDark = theme === 'dark';
    const ink = isDark ? '#FAFAFA' : '#09090B';
    const green = isDark ? '#34D399' : '#16A34A';
    const red = isDark ? '#F87171' : '#DC2626';
    const ts = new Date().toTimeString().slice(0, 8);

    if (hEl) hEl.classList.add('is-firing');
    updateTape('INBOUND', ts + '  ' + hName + ' ──▶ Optical Airlock  ·  ' + actionLabel);
    await animatePathPhoton(sbCablePaths.left.get(hId), ink, 420, false);
    if (hEl) hEl.classList.remove('is-firing');

    if (outcome === 'blocked' || cachedAgentPaused) {
      setAirlockFlash('block', 'BLOCKED');
      if (aEl) { aEl.classList.add('is-hit-block'); setTimeout(() => aEl.classList.remove('is-hit-block'), 700); }
      updateTape('BLOCKED', ts + '  ' + hName + ' ──✕ Airlock Guardrail (' + actionLabel + ' · ' + aName + ')');
      await animatePathPhoton(sbCablePaths.left.get(hId), red, 360, true);
      return;
    }

    setAirlockFlash('ok', 'FORWARDING');
    if (aId && sbCablePaths.right.has(aId)) {
      await animatePathPhoton(sbCablePaths.right.get(aId), ink, 420, false);
      if (aEl) { aEl.classList.add('is-hit'); setTimeout(() => aEl.classList.remove('is-hit'), 650); }
      await animatePathPhoton(sbCablePaths.right.get(aId), outcome === 'shielded' ? green : ink, 380, true);
    }
    if (outcome === 'shielded') {
      setAirlockFlash('shield', 'SHIELDED · 0 LEAK');
      updateTape('SHIELDED', ts + '  ' + hName + ' ◀── [REDACTED] ◀── ' + aName + '  ·  ' + actionLabel);
      await animatePathPhoton(sbCablePaths.left.get(hId), green, 400, true);
    } else {
      updateTape('OK', ts + '  ' + hName + ' ◀── Airlock ◀── ' + aName + '  ·  ' + actionLabel);
      await animatePathPhoton(sbCablePaths.left.get(hId), ink, 360, true);
    }
  }

  /* ===== RENDER NUMBERED WAREHOUSE BAYS ===== */
  function renderAccountBays() {
    document.getElementById('acct-presets-bar').innerHTML = (cachedPresets || []).slice(0, 6).map((p) =>
      '<button class="preset-chip" type="button" data-acct-preset="' + esc(p.provider) + '">' + accountLogoFor(p.provider, p.pluginName) + '<span>' + esc(p.label) + '</span></button>'
    ).join('');

    const grid = document.getElementById('bay-grid');
    const cards = (cachedAccounts || []).map((a, idx) => {
      const bayNo = 'BAY ' + String(idx + 1).padStart(2, '0');
      const perm = a.permission || 'autonomous';
      const stateCls = perm === 'paused' ? ' is-sealed' : (perm === 'read-only' ? ' is-ro' : '');
      const badges = [];
      if (a.sessionVerifiedAt) badges.push('<span class="tag ok">' + esc(tr('badgeSessionOk')) + '</span>');
      if (a.hasApiKey && a.apiPluginInstalled) badges.push('<span class="tag ok">' + esc(tr('badgeApiOk')) + '</span>');
      if (a.hasPassword) badges.push('<span class="tag">' + esc(tr('badgePwOk')) + '</span>');
      if (a.hasTotp) badges.push('<span class="tag">' + esc(tr('badgeTotpOk')) + '</span>');
      const permCtrl =
        '<div class="perm-seg" onclick="event.stopPropagation()">' +
        '<button class="perm-btn' + (perm === 'autonomous' ? ' on-auto' : '') + '" data-bay-perm="' + esc(a.id) + '" data-perm="autonomous" type="button">' + esc(tr('permShortAuto')) + '</button>' +
        '<button class="perm-btn' + (perm === 'read-only' ? ' on-read' : '') + '" data-bay-perm="' + esc(a.id) + '" data-perm="read-only" type="button">' + esc(tr('permShortRead')) + '</button>' +
        '<button class="perm-btn' + (perm === 'paused' ? ' on-pause' : '') + '" data-bay-perm="' + esc(a.id) + '" data-perm="paused" type="button">' + esc(tr('permShortPause')) + '</button>' +
        '</div>';
      const searchStr = (a.id + ' ' + a.label + ' ' + a.domain + ' ' + (a.username || '') + ' ' + (a.notes || '')).toLowerCase();
      return '<div class="bay-recess" data-searchable="' + esc(searchStr) + '">' +
        '<div class="bay-crate' + stateCls + '" data-open-bay="' + esc(a.id) + '">' +
        '<span class="bay-busbar"></span>' +
        '<div class="bay-top"><span class="bay-num">' + bayNo + '</span><span class="sb-led ' + (perm === 'autonomous' ? 'on' : (perm === 'read-only' ? 'amber' : 'red')) + '"></span></div>' +
        '<div class="bay-head"><span class="bay-mark">' + accountLogoFor(a.provider, a.pluginName) + '</span>' +
        '<div style="min-width:0;"><div class="bay-name">' + esc(a.label) + '</div><div class="bay-domain">' + esc(a.domain) + '</div></div></div>' +
        '<div class="bay-pills">' + (badges.length ? badges.join('') : '<span class="tag mono">' + esc(a.profile) + '</span>') + '</div>' +
        '<div class="bay-foot">' + permCtrl + '<button class="btn sm" data-bay-login="' + esc(a.id) + '" type="button">' + esc(tr('btnLoginSession')) + '</button></div>' +
        '</div></div>';
    }).join('');

    const accts = cachedAccounts || [];
    const wideCls = accts.length > 0 && accts.length % 4 === 0 ? ' is-wide' : '';
    grid.innerHTML = cards +
      '<button class="bay-add' + wideCls + '" id="btn-bay-add-tile" type="button">' +
      ICONS.plus + '<span style="font-size:13px;font-weight:600;color:var(--text);">' + esc(tr('bayAddLabel')) + '</span>' +
      '<span style="font-size:11.5px;">' + esc(tr('bayAddSub')) + '</span></button>';
  }

  function openAccountDrawer(presetOrAcct = null, isEdit = false) {
    editingAccountId = isEdit && presetOrAcct ? presetOrAcct.id : null;
    document.getElementById('drawer-acct-title').textContent = isEdit && presetOrAcct ? (presetOrAcct.label + ' · ' + presetOrAcct.domain) : tr('btnAcctAdd').replace(/^\\+\\s*/, '');
    document.getElementById('acct-id').value = presetOrAcct ? (presetOrAcct.id || presetOrAcct.provider || '') : '';
    document.getElementById('acct-id').disabled = Boolean(isEdit);
    document.getElementById('acct-label').value = presetOrAcct ? (presetOrAcct.label || '') : '';
    document.getElementById('acct-domain').value = presetOrAcct ? (presetOrAcct.domain || '') : '';
    document.getElementById('acct-perm').value = presetOrAcct && presetOrAcct.permission ? presetOrAcct.permission : 'autonomous';
    document.getElementById('acct-user').value = presetOrAcct ? (presetOrAcct.username || '') : '';
    document.getElementById('acct-login-url').value = presetOrAcct ? (presetOrAcct.loginUrl || '') : '';
    document.getElementById('acct-password').value = '';
    document.getElementById('acct-apikey').value = '';
    document.getElementById('acct-totp').value = '';
    document.getElementById('acct-notes').value = presetOrAcct ? (presetOrAcct.notes || '') : '';

    const sesBar = document.getElementById('drawer-acct-session-bar');
    const delBtn = document.getElementById('btn-drawer-acct-del');
    if (isEdit && presetOrAcct) {
      sesBar.style.display = 'block';
      delBtn.style.display = 'inline-flex';
      document.getElementById('drawer-acct-session-meta').textContent =
        'profile=' + presetOrAcct.profile + ' · ' + (presetOrAcct.sessionVerifiedAt ? ('verified ' + presetOrAcct.sessionVerifiedAt.slice(0, 19)) : 'not verified yet');
    } else {
      sesBar.style.display = 'none';
      delBtn.style.display = 'none';
    }
    openDrawer('drawer-account');
  }

  function openVaultModal(key = '', site = '', field = '', isRotate = false) {
    document.getElementById('modal-vault-title').textContent = isRotate ? tr('vaultRotateTitle') : tr('vaultAddTitle');
    document.getElementById('vault-add-key').value = key;
    document.getElementById('vault-add-val').value = '';
    document.getElementById('vault-add-site').value = site;
    document.getElementById('vault-add-field').value = field;
    openModal('modal-vault');
    setTimeout(() => document.getElementById(key ? 'vault-add-val' : 'vault-add-key').focus(), 60);
  }

  function renderBars(id, rows, emptyText) {
    const el = document.getElementById(id);
    if (!el) return;
    if (!rows || !rows.length) { el.innerHTML = '<div class="empty">' + esc(emptyText) + '</div>'; return; }
    const max = Math.max(1, ...rows.map((r) => r.count));
    el.innerHTML = rows.map((r) =>
      '<div class="bar-row"><div class="bar-label" title="' + esc(r.label) + '">' + esc(r.label) + '</div>' +
      '<div class="bar-track"><div class="bar-fill" style="width:' + Math.round((r.count / max) * 100) + '%;' + (r.color ? 'background:' + r.color : '') + '"></div></div>' +
      '<div class="bar-val num">' + r.count + '</div></div>'
    ).join('');
  }

  function renderTimelineSvg(timeline) {
    const svg = document.getElementById('timeline-chart');
    if (!svg) return;
    if (!timeline || !timeline.length) { svg.innerHTML = '<text x="260" y="78" text-anchor="middle" fill="var(--text-tertiary)" font-size="12">' + esc(tr('noAudit')) + '</text>'; return; }
    const maxTotal = Math.max(1, ...timeline.map((b) => b.ok + b.write + b.blocked));
    const slotW = Math.floor(472 / timeline.length);
    const barW = Math.max(10, Math.min(22, slotW - 14));
    let html = '<line x1="20" y1="124" x2="500" y2="124" stroke="var(--hairline)" stroke-width="1" />';
    timeline.forEach((b, i) => {
      const x = 24 + i * slotW + Math.floor((slotW - barW) / 2);
      const total = b.ok + b.write + b.blocked;
      const hOk = Math.round((b.ok / maxTotal) * 90), hW = Math.round((b.write / maxTotal) * 90), hB = Math.round((b.blocked / maxTotal) * 90);
      let y = 124;
      if (hOk > 0) { y -= hOk; html += '<rect x="' + x + '" y="' + y + '" width="' + barW + '" height="' + hOk + '" rx="3" fill="var(--chart-read)" />'; }
      if (hW > 0) { y -= hW; html += '<rect x="' + x + '" y="' + y + '" width="' + barW + '" height="' + hW + '" rx="3" fill="var(--chart-write)" />'; }
      if (hB > 0) { y -= hB; html += '<rect x="' + x + '" y="' + y + '" width="' + barW + '" height="' + hB + '" rx="3" fill="var(--chart-blocked)" />'; }
      html += '<text x="' + (x + barW / 2) + '" y="141" text-anchor="middle" fill="var(--text-tertiary)" font-size="10" font-family="monospace">' + esc(b.label.slice(-3)) + '</text>';
      if (total > 0) html += '<text x="' + (x + barW / 2) + '" y="' + Math.max(14, y - 6) + '" text-anchor="middle" fill="var(--text-secondary)" font-size="10" font-weight="600">' + total + '</text>';
    });
    svg.innerHTML = html;
  }

  async function loadAllWarehouse() {
    try {
      const [ov, acctRes, capRes, connRes, ctxRes, vaultRes] = await Promise.all([
        api('/api/overview'),
        api('/api/accounts'),
        api('/api/capabilities'),
        api('/api/connectors'),
        api('/api/contexts'),
        api('/api/vault'),
      ]);

      const t = ov.analytics.totals;
      animateNumber('kpi-bays', ov.counts.activeAccounts ?? 0);
      animateNumber('kpi-actions', t.actions);
      animateNumber('kpi-redacted', t.redactedSecrets);
      animateNumber('kpi-blocked', t.blocked);
      animateNumber('kpi-vault', ov.counts.vaultSecrets);
      document.getElementById('dock-bays-count').textContent = String(ov.counts.activeAccounts ?? 0);
      document.getElementById('dock-audit-count').textContent = String(t.actions);
      document.getElementById('daemon-meta').textContent = 'pid ' + ov.daemon.pid + ' · 127.0.0.1:' + ov.ui.port;
      if (ov.permissions) { renderModeButtons(ov.permissions.mode); renderKillSwitch(Boolean(ov.permissions.agent_paused), false); }
      renderTimelineSvg(ov.analytics.timeline);

      cachedAccounts = acctRes.accounts || [];
      cachedPresets = acctRes.presets || [];
      cachedHarnesses = capRes.harnesses || [];
      cachedRunningBrowsers = ov.runningBrowsers || [];
      cachedDefaultProfile = (ov.config && ov.config.defaultProfile) || 'sandbox';
      renderSwitchboardNodes();
      renderAccountBays();
      renderWatchButton();

      // Zone 03: Plugins Rack
      const native = connRes.nativeCatalog || [];
      document.getElementById('native-store-grid').innerHTML = native.map((p) => {
        const title = lang === 'zh' ? p.titleZh : p.titleEn;
        const summary = lang === 'zh' ? p.summaryZh : p.summaryEn;
        const keyTag = p.vaultReady
          ? '<span class="tag ok mono">' + esc(p.vaultKey) + ' · ' + esc(tr('keyReady')) + '</span>'
          : '<span class="tag amber clickable mono" data-quick-vault="' + esc(p.vaultKey) + '">' + esc(p.vaultKey) + ' · ' + esc(tr('keyMissing')) + '</span>';
        const btn = p.installed
          ? '<span class="tag ok">' + esc(tr('btnInstalled')) + '</span>'
          : '<button class="btn primary sm" data-install-native="' + esc(p.id) + '" type="button">' + esc(tr('btnInstall')) + '</button>';
        return '<div class="store-card" data-searchable="' + esc((p.id + ' ' + title + ' ' + summary + ' ' + p.vaultKey).toLowerCase()) + '">' +
          '<div class="store-top"><div class="store-mark">' + (PLUGIN_LOGOS[p.id] || ICONS.box) + '</div>' +
          '<div style="min-width:0;flex:1;"><div class="store-title">' + esc(title) + '</div><div class="store-desc">' + esc(summary) + '</div></div></div>' +
          '<div class="store-foot">' + keyTag + btn + '</div></div>';
      }).join('');

      const fileByConn = new Map((connRes.pluginFiles || []).filter((f) => f.connectorName).map((f) => [f.connectorName, f]));
      document.getElementById('connectors-list').innerHTML = (connRes.specs || []).map((s) => {
        const pf = fileByConn.get(s.name);
        const kindLabel = pf ? (pf.kind === 'exec' ? tr('kindExec') : tr('kindYaml')) : tr('kindBuiltin');
        return '<div class="row"><div class="row-main"><span class="row-glyph">' + (PLUGIN_LOGOS[s.name] || ICONS.box) + '</span>' +
          '<div class="row-body"><div class="row-title mono">' + esc(s.name) + ' <span class="tag">' + esc(kindLabel) + '</span></div>' +
          '<div class="row-sub">' + esc(s.summary) + '</div></div></div>' +
          '<div class="row-end">' +
          (pf && pf.editable ? '<button class="btn sm" data-plugin-edit="' + esc(pf.filename) + '" type="button">' + esc(tr('btnEdit')) + '</button>' : '') +
          (pf && pf.editable ? '<button class="btn danger sm" data-plugin-del="' + esc(pf.filename) + '" type="button">' + esc(tr('btnDelete')) + '</button>' : '') +
          '</div></div>';
      }).join('') || '<div class="empty">—</div>';

      // Zone 04: Context Cartridges + Site Recipes + Sealed Secret Drawers
      const mountedMap = new Map((ctxRes.mounted || []).map((m) => [m.name, m]));
      const locals = ctxRes.availableLocal || [];
      const virtuals = ctxRes.virtualPacks || [];
      document.getElementById('rack-ctx-meta').textContent = (ctxRes.mounted || []).length + ' mounted';
      const descMap = tr('packDesc') || {};
      document.getElementById('ctx-combined-list').innerHTML = [
        ...locals.map((n) => ({ name: n, isVirtual: false, icon: n.startsWith('sites/') ? ICONS.book : ICONS.doc })),
        ...virtuals.map((n) => ({ name: n, isVirtual: true, icon: ICONS.globe })),
      ].map((item) => {
        const m = mountedMap.get(item.name);
        return '<div class="row" data-searchable="' + esc(item.name.toLowerCase()) + '"><div class="row-main">' +
          '<span class="row-glyph">' + item.icon + '</span>' +
          '<div class="row-body"><div class="row-title mono">' + esc(item.name) + (m?.expiresAt ? ' <span class="tag amber">TTL</span>' : '') + '</div>' +
          '<div class="row-sub">' + esc(descMap[item.name] || (item.isVirtual ? 'Host bridge' : 'Context pack')) + '</div></div></div>' +
          '<div class="row-end">' +
          (!item.isVirtual ? '<button class="btn sm" data-ctx-edit="' + esc(item.name) + '" type="button">' + esc(tr('btnEdit')) + '</button>' : '') +
          '<label class="ios-switch"><input type="checkbox" data-ctx-toggle="' + esc(item.name) + '"' + (m ? ' checked' : '') + ' /><span class="ios-slider"></span></label>' +
          '</div></div>';
      }).join('');

      document.getElementById('ctx-bundled-list').innerHTML = (ctxRes.bundledRecipes || []).map((r) =>
        '<div class="row" data-searchable="' + esc((r.name + ' ' + r.summary).toLowerCase()) + '"><div class="row-main">' +
        '<span class="row-glyph">' + ICONS.book + '</span>' +
        '<div class="row-body"><div class="row-title">' + esc(r.name) + ' <span class="tag">' + esc(r.category) + '</span></div>' +
        '<div class="row-sub">' + esc(r.summary) + '</div></div></div>' +
        '<div class="row-end">' + (r.installed ? '<span class="tag ok">' + esc(tr('btnInstalled')) + '</span>' : '<button class="btn sm" data-install-recipe="' + esc(r.name) + '" type="button">' + esc(tr('btnInstall')) + '</button>') + '</div></div>'
      ).join('') || '<div class="empty">—</div>';

      document.getElementById('vault-backend-badge').textContent = vaultRes.health.backend;
      const vItems = vaultRes.items || [];
      document.getElementById('vault-list').innerHTML = vItems.length === 0
        ? '<div class="empty">' + esc(tr('noVault')) + '</div>'
        : vItems.map((item) => {
            const isTotp = item.field === 'totp' || item.key.endsWith(':totp');
            return '<div class="row" data-searchable="' + esc((item.key + ' ' + (item.site || '')).toLowerCase()) + '"><div class="row-main">' +
              '<span class="row-glyph">' + (isTotp ? ICONS.shield : ICONS.key) + '</span>' +
              '<div class="row-body"><div class="row-title mono">' + esc(item.key) + '</div>' +
              '<div class="row-sub mono">' + esc(item.mask) + ' · ' + esc(item.site || 'generic') + '</div></div></div>' +
              '<div class="row-end">' +
              (!isTotp ? '<button class="btn sm" data-vrotate="' + esc(item.key) + '" data-vsite="' + esc(item.site || '') + '" data-vfield="' + esc(item.field || '') + '" type="button">' + esc(tr('btnRotate')) + '</button>' : '') +
              '<button class="btn danger sm" data-vdel="' + esc(item.key) + '" type="button">✕</button>' +
              '</div></div>';
          }).join('');

      applySearchFilter();
    } catch (err) {
      showToast(err.message || String(err), true);
    }
  }

  async function loadHarness() {
    const data = await api('/api/capabilities');
    document.getElementById('harness-list').innerHTML = (data.harnesses || []).map((h) => {
      const cls = h.skillInstalled ? 'ok' : '';
      const txt = h.skillInstalled ? tr('statusSkillReady') : (h.detected ? tr('statusDetected') : tr('statusNotFound'));
      return '<div class="row"><div class="row-body"><div class="row-title">' + esc(h.name) + '</div>' +
        '<div class="row-sub mono" title="' + esc(h.skillPath) + '">' + esc(h.skillPath) + '</div></div>' +
        '<span class="status-dot ' + cls + '">' + esc(txt) + '</span></div>';
    }).join('');
    const cap = data.capabilities || { agentPaused: false, permissionMode: 'standard', accounts: [], mailOtp: { enabled: false, provider: 'none' }, mountedContexts: [], standalonePlugins: [] };
    const lines = [
      'Status: ' + (cap.agentPaused ? 'PAUSED (Kill-Switch)' : 'ACTIVE') + ' | mode=' + cap.permissionMode,
      '',
      'Authorized Accounts (' + cap.accounts.length + '):',
      ...(cap.accounts.length === 0 ? ['  (none authorized yet)'] : cap.accounts.map((a) => '  - ' + a.id + ' [' + a.permission + '] ' + a.domain + (a.sessionVerifiedAt ? ' · session=ready' : '') + (a.hasApiKey && a.apiPluginInstalled ? ' · api=' + a.pluginName : '') + (a.hasTotp ? ' · 2FA=ready' : ''))),
      '',
      'Mail OTP: ' + (cap.mailOtp.enabled ? cap.mailOtp.provider + ' (ready)' : 'none'),
      'Contexts: ' + (cap.mountedContexts.length ? cap.mountedContexts.join(', ') : '(none)'),
    ];
    document.getElementById('capabilities-preview').innerHTML = '<pre class="code-box" style="margin:0;white-space:pre-wrap;line-height:1.65;">' + esc(lines.join('\\n')) + '</pre>';
  }

  async function loadAudit() {
    const q = document.getElementById('audit-q').value.trim();
    const risk = document.getElementById('audit-risk').value;
    const status = document.getElementById('audit-status').value;
    const params = new URLSearchParams({ limit: '120' });
    if (q) params.set('q', q); if (risk) params.set('risk', risk); if (status) params.set('status', status);
    const data = await api('/api/audit?' + params.toString());
    renderTimelineSvg(data.analytics.timeline);
    renderBars('audit-top-hosts', (data.analytics.topHosts || []).map((h) => ({ label: h.host, count: h.count })), tr('noHosts'));
    const t = data.analytics.totals;
    renderBars('audit-risk-bars', [
      { label: 'read', count: t.read, color: 'var(--chart-read)' },
      { label: 'write', count: t.write, color: 'var(--chart-write)' },
      { label: 'exec', count: t.exec, color: 'var(--text-tertiary)' },
      { label: 'blocked', count: t.blocked, color: 'var(--red)' },
    ], tr('noAudit'));
    document.getElementById('audit-list').innerHTML = (data.entries || []).length === 0
      ? '<div class="empty">' + esc(tr('noAudit')) + '</div>'
      : data.entries.map((e) => {
          const stCls = e.status === 'ok' ? 'ok' : (e.status === 'blocked' || e.status === 'error' ? 'red' : 'amber');
          return '<div class="row"><div class="row-body"><div class="row-title mono">' + esc(e.action) +
            ' <span class="tag">' + esc(e.risk) + '</span> <span class="tag ' + stCls + '">' + esc(e.status) + '</span></div>' +
            '<div class="row-sub mono">' + esc((e.ts || '').replace('T', ' ').slice(0, 19)) + (e.keyName ? ' · vault://' + esc(e.keyName) : '') + (e.url ? ' · ' + esc(e.url) : '') + (e.detail ? ' · ' + esc(e.detail) : '') + '</div></div></div>';
        }).join('');
  }

  function renderPolicyLockUi(lock) {
    cachedPolicyLock = lock;
    const badge = document.getElementById('policy-lock-badge');
    const btn = document.getElementById('btn-policy-lock');
    if (!badge || !btn) return;
    if (lock && lock.locked) {
      badge.className = 'tag mono ' + (lock.valid ? 'ok' : 'red');
      badge.textContent = lock.valid ? 'LOCKED' : 'TAMPERED';
      btn.textContent = tr('btnUnlockPolicy');
    } else {
      badge.className = 'tag mono'; badge.textContent = 'UNLOCKED'; btn.textContent = tr('btnLockPolicy');
    }
  }

  function renderEphemeralAllows(entries) {
    const el = document.getElementById('ephemeral-allows-list');
    if (!el) return;
    el.innerHTML = !entries || !entries.length
      ? '<div class="empty" style="padding:16px;">' + esc(tr('noAllows')) + '</div>'
      : entries.map((e) => '<div class="row"><div class="row-body"><div class="row-title mono">' + esc(e.pattern) + '</div><div class="row-sub mono">expires ' + esc((e.expiresAt || '').slice(11, 19)) + ' UTC</div></div><button class="btn danger sm" data-allow-del="' + esc(e.pattern) + '" type="button">' + esc(tr('btnDelete')) + '</button></div>').join('');
  }

  async function loadSettingsDrawer() {
    const [ov, cfgRes, polRes] = await Promise.all([api('/api/overview'), api('/api/config'), api('/api/policy')]);
    const h = ov.health, pl = ov.policyLock || { locked: false, valid: true, backend: 'none' };
    const rows = [
      { name: 'Node Runtime', detail: 'Node ' + h.nodeVersion, ok: true, opt: false },
      { name: 'Isolated Browser', detail: h.browser.detail, ok: h.browser.ok, opt: false },
      { name: 'Vault (' + h.vault.backend + ')', detail: h.vault.detail, ok: h.vault.ok, opt: false },
      { name: 'Host Chrome Bridge', detail: h.hostBridge.detail, ok: h.hostBridge.ok, opt: true },
      { name: 'Host Firefox / Zen Bridge', detail: h.firefoxBridge ? h.firefoxBridge.detail : 'Optional', ok: h.firefoxBridge ? h.firefoxBridge.ok : false, opt: true },
      { name: 'Policy Lock', detail: pl.locked ? ('Locked (' + pl.backend + ')') : 'Unlocked', ok: pl.locked && pl.valid, opt: !pl.locked },
      { name: 'Mail OTP', detail: h.mail.provider, ok: h.mail.ok && h.mail.provider !== 'none', opt: h.mail.provider === 'none' },
    ];
    document.getElementById('health-list').innerHTML = rows.map((r) => {
      const cls = r.ok ? 'ok' : (r.opt ? '' : 'warn');
      const txt = r.ok ? tr('statusOk') : (r.opt ? tr('statusOptional') : tr('statusWarn'));
      return '<div class="row"><div class="row-body"><div class="row-title">' + esc(r.name) + '</div><div class="row-sub mono">' + esc(r.detail) + '</div></div><span class="status-dot ' + cls + '">' + esc(txt) + '</span></div>';
    }).join('');

    const bList = document.getElementById('browsers-list');
    bList.innerHTML = ov.runningBrowsers.length === 0
      ? '<div class="empty">' + esc(tr('noBrowsers')) + '</div>'
      : ov.runningBrowsers.map((b) => '<div class="row"><div class="row-body"><div class="row-title mono">' + esc(b.profile) + ' <span class="tag">' + esc(b.mode) + '</span></div><div class="row-sub mono">' + (b.port > 0 ? ('cdp 127.0.0.1:' + b.port) : 'cdp pipe (private)') + '</div></div><div class="row-end"><button class="btn sm" data-baction="focus" data-profile="' + esc(b.profile) + '">' + esc(tr('btnFocus')) + '</button><button class="btn sm primary" data-baction="watch" data-profile="' + esc(b.profile) + '">' + esc(tr('btnWatch')) + '</button><button class="btn sm danger" data-baction="close" data-profile="' + esc(b.profile) + '">' + esc(tr('btnSleep')) + '</button></div></div>').join('');

    const c = cfgRes.config;
    document.getElementById('cfg-mode').value = c.browser.mode;
    document.getElementById('cfg-vault').value = c.vault.provider;
    document.getElementById('cfg-profile').value = c.browser.default_profile || 'sandbox';
    document.getElementById('cfg-idle').value = c.browser.idle_sleep_after || '15m';
    document.getElementById('cfg-history-days').value = String(c.host_bridge.history_max_days ?? 30);
    document.getElementById('cfg-mute').checked = Boolean(c.browser.mute_audio);
    document.getElementById('cfg-autofocus').checked = Boolean(c.browser.auto_focus_on_blocker);
    document.getElementById('cfg-yolo-bypass').checked = Boolean(c.permissions && c.permissions.yolo_bypass_policy);

    const p = polRes.policy;
    document.getElementById('pol-private').checked = Boolean(p.browser && p.browser.block_private_networks);
    document.getElementById('pol-gitignore').checked = Boolean(p.actions && p.actions.require_gitignore_for_env);
    document.getElementById('pol-redact').checked = Boolean(p.redaction && p.redaction.enabled);
    document.getElementById('pol-block').value = ((p.browser && p.browser.block_url_patterns) || []).join('\\n');
    document.getElementById('pol-oauth').value = ((p.browser && p.browser.oauth_url_patterns) || []).join('\\n');
    document.getElementById('pol-allow').value = ((p.browser && p.browser.allow_hosts) || []).join('\\n');
    renderPolicyLockUi(ov.policyLock);
    renderEphemeralAllows(ov.ephemeralAllows);
  }

  function applySearchFilter() {
    const q = (document.getElementById('warehouse-search')?.value || '').trim().toLowerCase();
    document.querySelectorAll('[data-searchable]').forEach((el) => {
      el.classList.toggle('hidden-by-search', Boolean(q) && !el.getAttribute('data-searchable').includes(q));
    });
  }

  /* ===== EVENT WIRING ===== */
  document.getElementById('warehouse-search').addEventListener('input', applySearchFilter);
  window.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); document.getElementById('warehouse-search').focus(); }
    if (e.key === 'Escape') {
      closeWatchPopover();
      document.querySelectorAll('.modal-backdrop.open').forEach((m) => m.classList.remove('open'));
      document.querySelectorAll('.drawer-backdrop.open').forEach((d) => d.classList.remove('open'));
    }
  });

  document.getElementById('lang-zh').addEventListener('click', () => { applyLanguage('zh'); loadAllWarehouse(); });
  document.getElementById('lang-en').addEventListener('click', () => { applyLanguage('en'); loadAllWarehouse(); });
  document.getElementById('theme-light').addEventListener('click', () => applyTheme('light'));
  document.getElementById('theme-dark').addEventListener('click', () => applyTheme('dark'));

  async function setMode(mode) {
    try { await api('/api/mode', 'POST', { mode }); renderModeButtons(mode); showToast(mode === 'yolo' ? tr('toastModeYolo') : tr('toastModeStd')); }
    catch (err) { showToast(err.message, true); }
  }
  document.getElementById('mode-standard').addEventListener('click', () => setMode('standard'));
  document.getElementById('mode-yolo').addEventListener('click', () => setMode('yolo'));

  async function toggleKillSwitch() {
    try {
      const next = !cachedAgentPaused;
      await api('/api/pause', 'POST', { paused: next });
      renderKillSwitch(next, true);
      showToast(next ? tr('toastPaused') : tr('toastResumed'));
    } catch (err) { showToast(err.message, true); }
  }
  document.getElementById('btn-killswitch').addEventListener('click', toggleKillSwitch);
  document.getElementById('sb-breaker-btn').addEventListener('click', toggleKillSwitch);

  function hasMultipleWatchTargets() {
    return cachedRunningBrowsers.length > 1 || cachedAccounts.length > 0;
  }

  function closeWatchPopover() {
    const wrap = document.getElementById('watch-wrap');
    const btn = document.getElementById('btn-quick-watch');
    if (wrap) wrap.classList.remove('open');
    if (btn) btn.setAttribute('aria-expanded', 'false');
  }

  function renderWatchButton() {
    const led = document.getElementById('watch-live-led');
    const cnt = document.getElementById('watch-running-count');
    const caret = document.getElementById('watch-caret');
    const n = cachedRunningBrowsers.length;
    if (led) led.style.display = n > 0 ? 'inline-block' : 'none';
    if (cnt) { cnt.style.display = n > 0 ? 'inline-flex' : 'none'; cnt.textContent = String(n); }
    if (caret) caret.style.display = hasMultipleWatchTargets() ? 'inline-block' : 'none';
    const wrap = document.getElementById('watch-wrap');
    if (wrap && wrap.classList.contains('open')) renderWatchPopover();
  }

  function renderWatchPopover() {
    const pop = document.getElementById('watch-popover');
    if (!pop) return;
    const runningSet = new Set(cachedRunningBrowsers.map((b) => b.profile));
    const acctByProfile = new Map(cachedAccounts.map((a) => [a.profile, a]));
    const nRun = cachedRunningBrowsers.length;

    let html = '<div class="wp-head"><span class="wp-title">' + esc(tr('wpTitle')) + '</span><span class="wp-meta">' +
      esc(nRun > 0 ? tr('wpRunningCount')(nRun) : tr('wpOnDemand')) + '</span></div>';

    if (nRun > 0) {
      html += '<div class="wp-group">' + esc(tr('wpGroupRunning')) + '</div>';
      html += cachedRunningBrowsers.map((b) => {
        const acct = acctByProfile.get(b.profile);
        const title = acct ? acct.label : (b.profile === cachedDefaultProfile ? tr('wpSandboxName') : b.profile);
        const icon = acct ? accountLogoFor(acct.provider, acct.pluginName) : ICONS.globe;
        return '<button class="wp-item" type="button" data-watch-profile="' + esc(b.profile) + '" data-watch-label="' + esc(title) + '">' +
          '<span class="wp-icon">' + icon + '</span>' +
          '<div class="wp-body"><div class="wp-name"><span class="sb-led on"></span><span>' + esc(title) + '</span></div>' +
          '<div class="wp-sub">' + esc(b.profile) + ' · ' + (b.port > 0 ? ('cdp :' + b.port) : 'cdp pipe') + ' · ' + esc(b.mode) + '</div></div>' +
          '<span class="tag ok">' + esc(tr('wpLiveTag')) + '</span></button>';
      }).join('');
    }

    const idleAccts = cachedAccounts.filter((a) => !runningSet.has(a.profile));
    if (idleAccts.length > 0) {
      html += '<div class="wp-group">' + esc(tr('wpGroupBays')) + '</div>';
      html += idleAccts.map((a) => {
        const idx = cachedAccounts.indexOf(a);
        const bayNo = 'BAY ' + String(idx + 1).padStart(2, '0');
        const tagHtml = a.sessionVerifiedAt
          ? '<span class="tag ok">' + esc(tr('badgeSessionOk')) + '</span>'
          : '<span class="tag">' + esc(tr('wpWakeTag')) + '</span>';
        return '<button class="wp-item" type="button" data-watch-profile="' + esc(a.profile) + '" data-watch-label="' + esc(a.label) + '">' +
          '<span class="wp-icon">' + accountLogoFor(a.provider, a.pluginName) + '</span>' +
          '<div class="wp-body"><div class="wp-name"><span class="mono" style="font-size:10px;color:var(--text-tertiary);">' + bayNo + '</span><span>' + esc(a.label) + '</span></div>' +
          '<div class="wp-sub">' + esc(a.domain) + ' · ' + esc(a.profile) + '</div></div>' +
          tagHtml + '</button>';
      }).join('');
    }

    if (!runningSet.has(cachedDefaultProfile)) {
      html += '<div class="wp-group">' + esc(tr('wpGroupSandbox')) + '</div>' +
        '<button class="wp-item" type="button" data-watch-profile="' + esc(cachedDefaultProfile) + '" data-watch-label="' + esc(tr('wpSandboxName')) + '">' +
        '<span class="wp-icon">' + ICONS.globe + '</span>' +
        '<div class="wp-body"><div class="wp-name">' + esc(tr('wpSandboxName')) + '</div>' +
        '<div class="wp-sub">' + esc(cachedDefaultProfile) + '</div></div>' +
        '<span class="tag">' + esc(tr('wpWakeTag')) + '</span></button>';
    }

    pop.innerHTML = html;
  }

  async function launchWatchTarget(profile, label) {
    closeWatchPopover();
    try {
      const r = await api('/api/browser/watch', 'POST', profile ? { profile } : {});
      window.open(r.url, '_blank', 'noopener');
      showToast(tr('toastWatchOpened')(label || profile || cachedDefaultProfile));
      setTimeout(() => { loadAllWarehouse(); }, 600);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.getElementById('btn-quick-watch').addEventListener('click', async (e) => {
    e.stopPropagation();
    if (!hasMultipleWatchTargets()) {
      const only = cachedRunningBrowsers[0];
      await launchWatchTarget(only ? only.profile : cachedDefaultProfile, only ? only.profile : tr('wpSandboxName'));
      return;
    }
    const wrap = document.getElementById('watch-wrap');
    const willOpen = !wrap.classList.contains('open');
    if (willOpen) {
      renderWatchPopover();
      wrap.classList.add('open');
      document.getElementById('btn-quick-watch').setAttribute('aria-expanded', 'true');
    } else {
      closeWatchPopover();
    }
  });

  document.getElementById('watch-popover').addEventListener('click', (e) => {
    const item = e.target.closest('button[data-watch-profile]');
    if (!item) return;
    void launchWatchTarget(item.dataset.watchProfile, item.dataset.watchLabel);
  });

  document.addEventListener('click', (e) => {
    const wrap = document.getElementById('watch-wrap');
    if (wrap && wrap.classList.contains('open') && !wrap.contains(e.target)) closeWatchPopover();
  });

  // Floating Dock + Drawers + Modals + Scroll Spy
  const dockZoneIds = ['zone-dock', 'zone-bays', 'zone-plugins', 'zone-racks'];
  function updateDockScrollSpy() {
    let activeId = dockZoneIds[0];
    for (const id of dockZoneIds) {
      const el = document.getElementById(id);
      if (el && el.getBoundingClientRect().top <= 160) activeId = id;
    }
    document.querySelectorAll('[data-dock-scroll]').forEach((b) => {
      b.classList.toggle('active', b.dataset.dockScroll === activeId);
    });
  }
  window.addEventListener('scroll', updateDockScrollSpy, { passive: true });

  document.querySelectorAll('[data-dock-scroll]').forEach((b) => {
    b.addEventListener('click', () => {
      document.querySelectorAll('[data-dock-scroll]').forEach((x) => x.classList.toggle('active', x === b));
      const target = document.getElementById(b.dataset.dockScroll);
      if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  });
  document.querySelectorAll('[data-open-drawer]').forEach((b) => b.addEventListener('click', () => openDrawer(b.dataset.openDrawer)));
  document.querySelectorAll('[data-close-drawer]').forEach((b) => b.addEventListener('click', () => closeDrawer(b.dataset.closeDrawer)));
  document.querySelectorAll('.drawer-backdrop').forEach((bd) => bd.addEventListener('click', (e) => { if (e.target === bd) bd.classList.remove('open'); }));
  document.querySelectorAll('[data-close-modal]').forEach((b) => b.addEventListener('click', () => closeModal(b.dataset.closeModal)));
  document.querySelectorAll('.modal-backdrop').forEach((bd) => bd.addEventListener('click', (e) => { if (e.target === bd) bd.classList.remove('open'); }));

  document.getElementById('btn-open-harness-drawer').addEventListener('click', () => openDrawer('drawer-harness'));
  document.getElementById('btn-open-import-drawer').addEventListener('click', () => openDrawer('drawer-import'));
  document.getElementById('sb-harness-col').addEventListener('click', () => openDrawer('drawer-harness'));

  document.getElementById('btn-sb-demo').addEventListener('click', async () => {
    showToast(tr('sbDemoRunning'));
    const accts = cachedAccounts || [];
    const autoA = accts.find((a) => a.permission === 'autonomous') || accts[0];
    const roA = accts.find((a) => a.permission === 'read-only') || accts[1] || autoA;
    await fireSwitchboardPulse({ harnessId: 'claude', accountId: autoA?.id, outcome: 'ok', actionLabel: 'kuroko account open ' + (autoA?.id || 'github') });
    await new Promise((r) => setTimeout(r, 220));
    await fireSwitchboardPulse({ harnessId: 'codex', accountId: autoA?.id, outcome: 'shielded', actionLabel: 'act.vaultCapture [REDACTED_SECRET]' });
    await new Promise((r) => setTimeout(r, 220));
    await fireSwitchboardPulse({ harnessId: 'claude', accountId: roA?.id, outcome: 'blocked', actionLabel: 'act.api write (read-only guardrail)' });
  });

  // Switchboard right column cartridge click & cycle
  document.getElementById('sb-accounts-col').addEventListener('click', async (e) => {
    if (e.target.closest('#sb-empty-add')) { openAccountDrawer(null, false); return; }
    const openBay = e.target.closest('[data-open-bay]');
    if (openBay) {
      const a = cachedAccounts.find((x) => x.id === openBay.dataset.openBay);
      if (a) openAccountDrawer(a, true);
      return;
    }
    const cyc = e.target.closest('button[data-sb-cycle]');
    if (!cyc) return;
    const id = cyc.dataset.sbCycle;
    const acct = cachedAccounts.find((a) => a.id === id);
    if (!acct) return;
    const order = ['autonomous', 'read-only', 'paused'];
    const nextPerm = order[(order.indexOf(acct.permission) + 1) % order.length];
    const cartEl = cyc.closest('.sb-cartridge');
    try {
      await api('/api/accounts/permission', 'POST', { id, permission: nextPerm });
      showToast(acct.label + ' → ' + nextPerm);
      if (cartEl) {
        cartEl.classList.remove('perm-autonomous', 'perm-read-only', 'perm-paused', 'just-seated');
        cartEl.classList.add('perm-' + nextPerm);
        if (nextPerm === 'autonomous') cartEl.classList.add('just-seated');
        cartEl.setAttribute('data-sb-perm', nextPerm);
        trackCablesDuringTransition(400);
      }
      await loadAllWarehouse();
    } catch (err) { showToast(err.message, true); }
  });

  // Account Bays Grid interactions
  document.getElementById('btn-acct-add').addEventListener('click', () => openAccountDrawer(null, false));
  document.getElementById('acct-presets-bar').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-acct-preset]');
    if (!b) return;
    const p = cachedPresets.find((x) => x.provider === b.dataset.acctPreset);
    openAccountDrawer(p || null, false);
  });
  document.getElementById('bay-grid').addEventListener('click', async (e) => {
    if (e.target.closest('#btn-bay-add-tile')) { openAccountDrawer(null, false); return; }
    const permBtn = e.target.closest('button[data-bay-perm]');
    if (permBtn) {
      e.stopPropagation();
      try {
        await api('/api/accounts/permission', 'POST', { id: permBtn.dataset.bayPerm, permission: permBtn.dataset.perm });
        showToast(tr('toastSaved'));
        trackCablesDuringTransition(380);
        await loadAllWarehouse();
      } catch (err) { showToast(err.message, true); }
      return;
    }
    const loginBtn = e.target.closest('button[data-bay-login]');
    if (loginBtn) {
      e.stopPropagation();
      try { const r = await api('/api/accounts/login', 'POST', { id: loginBtn.dataset.bayLogin }); window.open(r.url, '_blank', 'noopener'); showToast(tr('toastLoginReady')); }
      catch (err) { showToast(err.message, true); }
      return;
    }
    const crate = e.target.closest('[data-open-bay]');
    if (crate) {
      const a = cachedAccounts.find((x) => x.id === crate.dataset.openBay);
      if (a) openAccountDrawer(a, true);
    }
  });

  // Account Drawer Save / Login / Mark / Delete
  document.getElementById('btn-acct-save').addEventListener('click', async () => {
    const payload = {
      id: document.getElementById('acct-id').value.trim(),
      label: document.getElementById('acct-label').value.trim(),
      domain: document.getElementById('acct-domain').value.trim(),
      permission: document.getElementById('acct-perm').value,
      username: document.getElementById('acct-user').value.trim(),
      loginUrl: document.getElementById('acct-login-url').value.trim() || undefined,
      password: document.getElementById('acct-password').value || undefined,
      apiKey: document.getElementById('acct-apikey').value || undefined,
      totp: document.getElementById('acct-totp').value.trim() || undefined,
      notes: document.getElementById('acct-notes').value.trim(),
    };
    if (!payload.id && !payload.domain) return showToast('Bay ID or domain required', true);
    try { await api('/api/accounts/save', 'POST', payload); closeDrawer('drawer-account'); showToast(tr('toastSaved')); await loadAllWarehouse(); }
    catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-drawer-login').addEventListener('click', async () => {
    if (!editingAccountId) return;
    try { const r = await api('/api/accounts/login', 'POST', { id: editingAccountId }); window.open(r.url, '_blank', 'noopener'); showToast(tr('toastLoginReady')); }
    catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-drawer-mark').addEventListener('click', async () => {
    if (!editingAccountId) return;
    try { await api('/api/accounts/mark-logged-in', 'POST', { id: editingAccountId }); showToast(tr('toastSaved')); await loadAllWarehouse(); closeDrawer('drawer-account'); }
    catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-drawer-acct-del').addEventListener('click', async () => {
    if (!editingAccountId || !confirm(tr('confirmDeleteAccount')(editingAccountId))) return;
    try { await api('/api/accounts/delete', 'POST', { id: editingAccountId }); closeDrawer('drawer-account'); showToast(tr('toastDeleted')); await loadAllWarehouse(); }
    catch (err) { showToast(err.message, true); }
  });

  // Plugins Rack + Import Drawer
  document.querySelectorAll('[data-psub]').forEach((b) => {
    b.addEventListener('click', () => {
      currentPluginSub = b.dataset.psub;
      document.querySelectorAll('[data-psub]').forEach((x) => x.classList.toggle('active', x === b));
      document.getElementById('psub-store').style.display = currentPluginSub === 'store' ? 'block' : 'none';
      document.getElementById('psub-installed').style.display = currentPluginSub === 'installed' ? 'block' : 'none';
      requestAnimationFrame(syncSegmentedThumbs);
    });
  });
  document.getElementById('zone-plugins').addEventListener('click', async (e) => {
    const qv = e.target.closest('[data-quick-vault]');
    if (qv) { openVaultModal(qv.dataset.quickVault, '', 'api_key', false); return; }
    const inst = e.target.closest('button[data-install-native]');
    if (inst) {
      try { const r = await api('/api/plugins/install', 'POST', { id: inst.dataset.installNative }); showToast(tr('toastInstalled')(r.connectorName)); await loadAllWarehouse(); }
      catch (err) { showToast(err.message, true); }
      return;
    }
    const ed = e.target.closest('button[data-plugin-edit]');
    if (ed) {
      try {
        const res = await api('/api/plugins/read?file=' + encodeURIComponent(ed.dataset.pluginEdit));
        document.getElementById('plugin-edit-file').value = res.filename;
        document.getElementById('plugin-edit-yaml').value = res.content;
        openDrawer('drawer-import');
      } catch (err) { showToast(err.message, true); }
      return;
    }
    const del = e.target.closest('button[data-plugin-del]');
    if (del) {
      const f = del.dataset.pluginDel;
      if (!confirm(tr('confirmDeletePlugin')(f))) return;
      try { await api('/api/plugins/delete', 'POST', { filename: f }); showToast(tr('toastDeleted')); await loadAllWarehouse(); }
      catch (err) { showToast(err.message, true); }
    }
  });

  const dz = document.getElementById('plugin-dropzone');
  const fi = document.getElementById('plugin-file-input');
  async function importFile(f) {
    if (!f) return;
    try { const r = await api('/api/plugins/save', 'POST', { filename: f.name, content: await f.text() }); closeDrawer('drawer-import'); showToast(tr('toastInstalled')(r.connectorName)); await loadAllWarehouse(); }
    catch (err) { showToast(err.message, true); }
  }
  document.getElementById('btn-pick-file').addEventListener('click', (e) => { e.stopPropagation(); fi.click(); });
  dz.addEventListener('click', () => fi.click());
  fi.addEventListener('change', () => { importFile(fi.files[0]); fi.value = ''; });
  dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
  dz.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('dragover'); if (e.dataTransfer?.files[0]) importFile(e.dataTransfer.files[0]); });

  document.getElementById('btn-import-url').addEventListener('click', async () => {
    const url = document.getElementById('plugin-import-url').value.trim();
    if (!url) return;
    try { const r = await api('/api/plugins/import-url', 'POST', { url }); document.getElementById('plugin-import-url').value = ''; closeDrawer('drawer-import'); showToast(tr('toastInstalled')(r.connectorName)); await loadAllWarehouse(); }
    catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-plugin-tpl').addEventListener('click', () => {
    document.getElementById('plugin-edit-file').value = 'my-service-api.yaml';
    document.getElementById('plugin-edit-yaml').value = 'name: my-service-api\\nversion: 0.1.0\\nsummary: Zero-plaintext API proxy\\nbase_url: https://api.example.com\\nauth:\\n  type: bearer\\n  vault_key: MY_SERVICE_API_KEY\\nactions:\\n  - name: status\\n    risk: read\\n    method: GET\\n    path: /v1/status\\n    summary: Check status\\n    params: []\\n';
  });
  document.getElementById('btn-plugin-save').addEventListener('click', async () => {
    const filename = document.getElementById('plugin-edit-file').value.trim();
    const content = document.getElementById('plugin-edit-yaml').value;
    if (!filename) return;
    try { const r = await api('/api/plugins/save', 'POST', { filename, content }); closeDrawer('drawer-import'); showToast(tr('toastInstalled')(r.connectorName)); await loadAllWarehouse(); }
    catch (err) { showToast(err.message, true); }
  });

  // Contexts + Sealed Vault Racks
  document.getElementById('zone-racks').addEventListener('change', async (e) => {
    const cb = e.target.closest('input[data-ctx-toggle]');
    if (!cb) return;
    const name = cb.dataset.ctxToggle;
    const ttl = document.getElementById('ctx-ttl-select').value || undefined;
    try {
      if (cb.checked) await api('/api/contexts/mount', 'POST', { name, ttl });
      else await api('/api/contexts/unmount', 'POST', { name });
      await loadAllWarehouse();
    } catch (err) { cb.checked = !cb.checked; showToast(err.message, true); }
  });
  document.getElementById('zone-racks').addEventListener('click', async (e) => {
    const ed = e.target.closest('button[data-ctx-edit]');
    if (ed) {
      try {
        const res = await api('/api/contexts/read?name=' + encodeURIComponent(ed.dataset.ctxEdit));
        document.getElementById('modal-ctx-title').textContent = tr('ctxModalTitle') + ' · ' + res.name;
        document.getElementById('ctx-edit-name').value = res.name;
        document.getElementById('ctx-edit-content').value = res.content;
        openModal('modal-ctx');
      } catch (err) { showToast(err.message, true); }
      return;
    }
    const rec = e.target.closest('button[data-install-recipe]');
    if (rec) {
      try { const r = await api('/api/contexts/install-recipe', 'POST', { name: rec.dataset.installRecipe, mount: true }); showToast(tr('toastInstalled')(r.installedAs)); await loadAllWarehouse(); }
      catch (err) { showToast(err.message, true); }
      return;
    }
    const rot = e.target.closest('button[data-vrotate]');
    if (rot) { openVaultModal(rot.dataset.vrotate, rot.dataset.vsite || '', rot.dataset.vfield || '', true); return; }
    const vd = e.target.closest('button[data-vdel]');
    if (vd) {
      const k = vd.dataset.vdel;
      if (!confirm(tr('confirmDeleteVault')(k))) return;
      try { await api('/api/vault/delete', 'POST', { key: k }); showToast(tr('toastDeleted')); await loadAllWarehouse(); }
      catch (err) { showToast(err.message, true); }
    }
  });

  document.getElementById('btn-ctx-new').addEventListener('click', () => {
    document.getElementById('modal-ctx-title').textContent = tr('ctxModalNewTitle');
    document.getElementById('ctx-edit-name').value = '';
    document.getElementById('ctx-edit-content').value = '# Context Cartridge\\n\\n- Add non-secret guidance here\\n';
    openModal('modal-ctx');
  });
  document.getElementById('btn-ctx-save').addEventListener('click', async () => {
    const name = document.getElementById('ctx-edit-name').value.trim();
    const content = document.getElementById('ctx-edit-content').value;
    if (!name) return;
    try { await api('/api/contexts/save', 'POST', { name, content, mount: true }); closeModal('modal-ctx'); showToast(tr('toastSaved')); await loadAllWarehouse(); }
    catch (err) { showToast(err.message, true); }
  });

  document.getElementById('btn-open-vault-modal').addEventListener('click', () => openVaultModal());
  document.getElementById('btn-open-totp-modal').addEventListener('click', () => {
    document.getElementById('totp-add-site').value = '';
    document.getElementById('totp-add-secret').value = '';
    openModal('modal-totp');
  });
  document.getElementById('btn-vault-save').addEventListener('click', async () => {
    const key = document.getElementById('vault-add-key').value.trim();
    const value = document.getElementById('vault-add-val').value;
    if (!key || !value) return;
    try {
      await api('/api/vault/set', 'POST', { key, value, site: document.getElementById('vault-add-site').value.trim(), field: document.getElementById('vault-add-field').value.trim() });
      document.getElementById('vault-add-val').value = '';
      closeModal('modal-vault'); showToast(tr('toastVaultSaved')(key)); await loadAllWarehouse();
    } catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-totp-save').addEventListener('click', async () => {
    const site = document.getElementById('totp-add-site').value.trim();
    const secretOrUri = document.getElementById('totp-add-secret').value.trim();
    if (!site || !secretOrUri) return;
    try {
      const r = await api('/api/vault/totp', 'POST', { site, secretOrUri });
      document.getElementById('totp-add-secret').value = '';
      closeModal('modal-totp'); showToast(tr('toastTotpSaved')(r.item.key)); await loadAllWarehouse();
    } catch (err) { showToast(err.message, true); }
  });

  // Harness, Audit & Settings Drawers actions
  document.getElementById('btn-sync-skill').addEventListener('click', async () => {
    try { const r = await api('/api/harness/sync-skill', 'POST', {}); showToast(tr('toastSkillSynced')((r.synced || []).length)); await loadHarness(); await loadAllWarehouse(); }
    catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-audit-filter').addEventListener('click', loadAudit);
  document.getElementById('audit-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadAudit(); });

  document.getElementById('btn-handoff-code').addEventListener('click', async () => {
    try { const r = await api('/api/browser/handoff', 'POST', {}); const box = document.getElementById('handoff-box'); box.style.display = 'block'; box.textContent = r.pairingCode; }
    catch (err) { showToast(err.message, true); }
  });
  document.getElementById('browsers-list').addEventListener('click', async (e) => {
    const b = e.target.closest('button[data-baction]');
    if (!b) return;
    try {
      if (b.dataset.baction === 'watch') { const r = await api('/api/browser/watch', 'POST', { profile: b.dataset.profile }); window.open(r.url, '_blank', 'noopener'); }
      else await api('/api/browser/' + b.dataset.baction, 'POST', { profile: b.dataset.profile });
      await loadSettingsDrawer();
    } catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-save-config').addEventListener('click', async () => {
    try {
      const current = (await api('/api/config')).config;
      current.browser.mode = document.getElementById('cfg-mode').value;
      current.browser.default_profile = document.getElementById('cfg-profile').value.trim() || 'sandbox';
      current.browser.idle_sleep_after = document.getElementById('cfg-idle').value.trim() || '15m';
      current.browser.mute_audio = document.getElementById('cfg-mute').checked;
      current.browser.auto_focus_on_blocker = document.getElementById('cfg-autofocus').checked;
      current.vault.provider = document.getElementById('cfg-vault').value;
      current.host_bridge.history_max_days = Number(document.getElementById('cfg-history-days').value) || 30;
      current.permissions = current.permissions || { mode: 'standard', yolo_bypass_policy: true };
      current.permissions.yolo_bypass_policy = document.getElementById('cfg-yolo-bypass').checked;
      await api('/api/config', 'POST', { config: current });
      showToast(tr('toastSaved')); await loadAllWarehouse();
    } catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-save-policy').addEventListener('click', async () => {
    try {
      const splitLines = (id) => document.getElementById(id).value.split(/\\r?\\n/).map((s) => s.trim()).filter(Boolean);
      const current = (await api('/api/policy')).policy;
      current.browser.block_private_networks = document.getElementById('pol-private').checked;
      current.actions = current.actions || { allow_env_write: true, require_gitignore_for_env: true };
      current.actions.require_gitignore_for_env = document.getElementById('pol-gitignore').checked;
      current.redaction.enabled = document.getElementById('pol-redact').checked;
      current.browser.block_url_patterns = splitLines('pol-block');
      current.browser.oauth_url_patterns = splitLines('pol-oauth');
      current.browser.allow_hosts = splitLines('pol-allow');
      await api('/api/policy', 'POST', { policy: current });
      showToast(tr('toastSaved')); await loadSettingsDrawer();
    } catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-policy-lock').addEventListener('click', async () => {
    try {
      const locked = Boolean(cachedPolicyLock && cachedPolicyLock.locked);
      await api(locked ? '/api/policy/unlock' : '/api/policy/lock', 'POST', {});
      showToast(tr('toastSaved')); await loadSettingsDrawer();
    } catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-allow-add').addEventListener('click', async () => {
    const host = document.getElementById('allow-host-input').value.trim();
    if (!host) return;
    try {
      const r = await api('/api/allow/add', 'POST', { host, ttl: document.getElementById('allow-ttl-select').value });
      document.getElementById('allow-host-input').value = '';
      renderEphemeralAllows(r.entries || []); showToast(tr('toastSaved'));
    } catch (err) { showToast(err.message, true); }
  });
  document.getElementById('ephemeral-allows-list').addEventListener('click', async (e) => {
    const d = e.target.closest('button[data-allow-del]');
    if (!d) return;
    try { const r = await api('/api/allow/remove', 'POST', { host: d.dataset.allowDel }); renderEphemeralAllows(r.entries || []); showToast(tr('toastDeleted')); }
    catch (err) { showToast(err.message, true); }
  });
  document.getElementById('btn-shutdown').addEventListener('click', async () => {
    if (!confirm(tr('confirmShutdown'))) return;
    try { await api('/api/shutdown', 'POST', {}); showToast('Stopped'); } catch {}
  });

  // Magnetic Airlock proximity
  const sbStageEl = document.getElementById('sb-stage');
  if (sbStageEl) {
    sbStageEl.addEventListener('pointermove', (e) => {
      const airlock = document.getElementById('sb-airlock');
      if (!airlock) return;
      const r = airlock.getBoundingClientRect();
      const dx = e.clientX - (r.left + r.width / 2), dy = e.clientY - (r.top + r.height / 2);
      const dist = Math.hypot(dx, dy);
      if (dist < 220) { const s = (1 - dist / 220) * 4; sbMagTargetX = (dx / (dist || 1)) * s; sbMagTargetY = (dy / (dist || 1)) * s; }
      else { sbMagTargetX = 0; sbMagTargetY = 0; }
    });
    sbStageEl.addEventListener('pointerleave', () => { sbMagTargetX = 0; sbMagTargetY = 0; });
  }
  window.addEventListener('resize', () => requestAnimationFrame(() => { syncSegmentedThumbs(); drawSwitchboardCables(); }));

  // Real-time SSE stream
  let sseDebounce = null;
  function connectSse() {
    if (typeof EventSource === 'undefined') return;
    const es = new EventSource('/api/events?token=' + encodeURIComponent(TOKEN));
    es.addEventListener('connected', () => { sseConnected = true; renderKillSwitch(cachedAgentPaused, false); });
    es.addEventListener('audit', (ev) => {
      try {
        const entry = JSON.parse(ev.data || '{}');
        if (entry && entry.action && !String(entry.action).startsWith('ui.')) {
          const hay = (String(entry.target || '') + ' ' + String(entry.url || '') + ' ' + String(entry.profile || '') + ' ' + String(entry.keyName || '')).toLowerCase();
          const matched = (cachedAccounts || []).find((a) => hay.includes(a.id.toLowerCase()) || hay.includes(a.domain.toLowerCase()));
          const outcome = entry.status === 'blocked' ? 'blocked' : (entry.redactedCount > 0 || String(entry.action).includes('vault') ? 'shielded' : 'ok');
          void fireSwitchboardPulse({ accountId: matched ? matched.id : undefined, outcome, actionLabel: String(entry.action) + (entry.keyName ? ' (' + entry.keyName + ')' : '') });
        }
      } catch {}
      clearTimeout(sseDebounce);
      sseDebounce = setTimeout(() => { loadAllWarehouse(); }, 280);
    });
    es.addEventListener('approval', (ev) => {
      try {
        const msg = JSON.parse(ev.data || '{}');
        if (msg.kind === 'created' && msg.approval) {
          showToast('待审批写操作: ' + msg.approval.agentId + ' -> ' + msg.approval.summary);
        }
      } catch {}
      void loadTowerData();
    });
    es.onerror = () => { sseConnected = false; renderKillSwitch(cachedAgentPaused, false); };
  }

  // ===== AI Control Tower (v1.0.0) =====
  let activeTowerTab = 'approvals';
  async function loadTowerData() {
    try {
      const [apr, sess, ag, dist] = await Promise.all([
        api('/api/approvals?all=1'),
        api('/api/sessions'),
        api('/api/agents'),
        api('/api/distill'),
      ]);
      const pending = apr.pending || [];
      const recent = apr.recent || [];
      const leases = sess.leases || [];
      const agents = ag.agents || [];
      const accts = ag.accounts || [];
      const drafts = dist.drafts || [];
      const macros = dist.macros || [];

      const badgeEl = document.getElementById('dock-tower-badge');
      if (badgeEl) {
        badgeEl.textContent = String(pending.length > 0 ? pending.length : leases.length);
        badgeEl.style.background = pending.length > 0 ? 'var(--red)' : '';
        badgeEl.style.color = pending.length > 0 ? '#fff' : '';
      }
      const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = String(v); };
      setTxt('tower-cnt-approvals', pending.length);
      setTxt('tower-cnt-sessions', leases.length);
      setTxt('tower-cnt-agents', agents.length);
      setTxt('tower-cnt-distill', drafts.length);

      // 1. Approvals
      const pendEl = document.getElementById('tower-approvals-pending');
      if (pendEl) {
        pendEl.innerHTML = pending.length === 0
          ? '<div class="card card-pad" style="color:var(--text-tertiary);font-size:12.5px;">暂无等待审批的高危写操作</div>'
          : pending.map((p) => '<div class="card card-pad" style="display:flex;flex-direction:column;gap:8px;border-color:var(--red);">'
              + '<div style="display:flex;justify-content:space-between;align-items:center;">'
              + '<strong>' + esc(p.agentId) + ' · ' + esc(p.action) + '</strong>'
              + '<span class="mono" style="font-size:11px;color:var(--text-tertiary);">' + esc(p.id) + '</span></div>'
              + '<div style="font-size:12.5px;">' + esc(p.summary) + '</div>'
              + (p.preview ? '<pre class="code-box" style="margin:0;white-space:pre-wrap;">' + esc(p.preview) + '</pre>' : '')
              + '<div style="display:flex;gap:8px;justify-content:flex-end;">'
              + '<button class="btn danger sm" data-apr-deny="' + esc(p.id) + '" type="button">拒绝</button>'
              + '<button class="btn primary sm" data-apr-ok="' + esc(p.id) + '" type="button">批准放行</button>'
              + '</div></div>').join('');
      }
      const histEl = document.getElementById('tower-approvals-history');
      if (histEl) {
        histEl.innerHTML = recent.length === 0
          ? '<div style="font-size:12px;color:var(--text-tertiary);">暂无历史记录</div>'
          : recent.slice(0, 10).map((r) => '<div style="display:flex;justify-content:space-between;font-size:12px;">'
              + '<span>[' + esc(r.status) + '] ' + esc(r.agentId) + ' · ' + esc(r.summary) + '</span>'
              + '<span class="mono" style="color:var(--text-tertiary);">' + esc(r.id) + '</span></div>').join('');
      }

      // 2. Active Tab Leases
      const sessEl = document.getElementById('tower-sessions-list');
      if (sessEl) {
        sessEl.innerHTML = leases.length === 0
          ? '<div class="card card-pad" style="color:var(--text-tertiary);font-size:12.5px;">当前没有活跃的 AI Tab 租约</div>'
          : leases.map((l) => '<div class="card card-pad" style="display:flex;justify-content:space-between;align-items:center;gap:10px;">'
              + '<div style="min-width:0;">'
              + '<div style="font-weight:600;font-size:13px;">' + esc(l.ownerAgentId) + ' · ' + esc(l.accountId || l.profile) + ' <span class="mono" style="font-size:11px;color:var(--text-tertiary);">[' + esc(l.engine) + ']</span></div>'
              + '<div class="mono" style="font-size:11px;color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(l.leaseId) + ' · ' + esc(l.url) + '</div>'
              + '</div>'
              + '<div style="display:flex;gap:6px;flex-shrink:0;">'
              + (l.engine === 'chromium' ? '<button class="btn sm" data-lease-watch="' + esc(l.leaseId) + '" type="button">观战</button>' : '')
              + '<button class="btn danger sm" data-lease-close="' + esc(l.leaseId) + '" type="button">释放</button>'
              + '</div></div>').join('');
      }

      // 3. Agents & Matrix
      const agEl = document.getElementById('tower-agents-list');
      if (agEl) {
        agEl.innerHTML = agents.length === 0
          ? '<div class="card card-pad" style="color:var(--text-tertiary);font-size:12.5px;">尚未注册专属 Agent（单机默认零摩擦模式；创建首个 Agent 后自动启用 Token 防冒充鉴权）</div>'
          : agents.map((a) => {
              const matrixRows = accts.map((acct) => {
                const cur = (a.accountPermissions && a.accountPermissions[acct.id]) || 'default';
                const opts = ['default', 'autonomous', 'require-approval', 'read-only', 'paused']
                  .map((v) => '<option value="' + v + '"' + (cur === v ? ' selected' : '') + '>' + v + '</option>').join('');
                return '<div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;padding:3px 0;">'
                  + '<span>' + esc(acct.label) + ' <span class="mono" style="color:var(--text-tertiary);">(' + esc(acct.id) + ')</span></span>'
                  + '<select data-matrix-agent="' + esc(a.id) + '" data-matrix-acct="' + esc(acct.id) + '" style="padding:3px 8px;font-size:11.5px;">' + opts + '</select>'
                  + '</div>';
              }).join('');
              return '<div class="card card-pad" style="display:flex;flex-direction:column;gap:8px;">'
                + '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">'
                + '<div><strong>' + esc(a.label) + '</strong> <span class="mono" style="font-size:11px;color:var(--text-tertiary);">' + esc(a.id) + ' · ' + esc(a.tokenPrefix) + (a.paused ? ' · PAUSED' : '') + '</span></div>'
                + '<div style="display:flex;gap:6px;">'
                + '<button class="btn sm" data-ag-pause="' + esc(a.id) + '" data-ag-paused="' + (a.paused ? '1' : '0') + '" type="button">' + (a.paused ? '恢复' : '熔断') + '</button>'
                + '<button class="btn sm" data-ag-rotate="' + esc(a.id) + '" type="button">轮换 Token</button>'
                + '<button class="btn danger sm" data-ag-del="' + esc(a.id) + '" type="button">吊销</button>'
                + '</div></div>'
                + (accts.length > 0 ? '<div style="border-top:1px solid var(--hairline);padding-top:6px;">' + matrixRows + '</div>' : '')
                + '</div>';
            }).join('');
      }

      // 4. Distill Review
      const draftEl = document.getElementById('tower-distill-drafts');
      if (draftEl) {
        draftEl.innerHTML = drafts.length === 0
          ? '<div class="card card-pad" style="color:var(--text-tertiary);font-size:12.5px;">暂无待审核的 Web-to-API 蒸馏草稿</div>'
          : drafts.map((d) => '<div class="card card-pad" style="display:flex;justify-content:space-between;align-items:center;gap:10px;">'
              + '<div><strong>' + esc(d.name) + '</strong><div class="mono" style="font-size:11px;color:var(--text-tertiary);">' + esc(d.summary) + ' · by ' + esc(d.createdByAgent) + '</div></div>'
              + '<div style="display:flex;gap:6px;">'
              + '<button class="btn primary sm" data-distill-ok="' + esc(d.name) + '" type="button">审核上架插件</button>'
              + '<button class="btn danger sm" data-distill-del="' + esc(d.name) + '" type="button">丢弃</button>'
              + '</div></div>').join('');
      }
      const macroEl = document.getElementById('tower-distill-macros');
      if (macroEl) {
        macroEl.innerHTML = macros.length === 0
          ? '<div style="font-size:12px;color:var(--text-tertiary);">暂无已录制 Macro</div>'
          : macros.map((m) => '<div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;">'
              + '<span><strong>' + esc(m.name) + '</strong> (' + m.stepCount + ' steps)</span>'
              + '<button class="btn ghost sm" data-macro-del="' + esc(m.name) + '" type="button">删除</button>'
              + '</div>').join('');
      }
    } catch {}
  }

  document.getElementById('btn-tower-refresh')?.addEventListener('click', () => void loadTowerData());
  document.getElementById('tower-tabs')?.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-tower-tab]');
    if (!btn) return;
    activeTowerTab = btn.dataset.towerTab;
    document.querySelectorAll('#tower-tabs .seg').forEach((b) => b.classList.toggle('active', b === btn));
    ['approvals', 'sessions', 'agents', 'distill'].forEach((t) => {
      const pane = document.getElementById('tower-pane-' + t);
      if (pane) pane.style.display = t === activeTowerTab ? 'flex' : 'none';
    });
  });
  document.getElementById('btn-tower-agent-create')?.addEventListener('click', async () => {
    const id = document.getElementById('tower-agent-id').value.trim();
    const label = document.getElementById('tower-agent-label').value.trim();
    const defaultPermission = document.getElementById('tower-agent-default-perm').value;
    if (!id) return;
    try {
      const r = await api('/api/agents/create', 'POST', { id, label: label || undefined, defaultPermission });
      const box = document.getElementById('tower-agent-token-box');
      if (box) { box.style.display = 'block'; box.textContent = 'KUROKO_AGENT_TOKEN=' + r.token + '  (仅展示一次，请立即复制)'; }
      document.getElementById('tower-agent-id').value = '';
      showToast('Agent Token 已签发');
      await loadTowerData();
    } catch (err) { showToast(err.message, true); }
  });
  document.getElementById('drawer-tower')?.addEventListener('click', async (e) => {
    const okBtn = e.target.closest('button[data-apr-ok]');
    if (okBtn) { try { await api('/api/approvals/approve', 'POST', { id: okBtn.dataset.aprOk }); showToast('已批准'); await loadTowerData(); } catch (err) { showToast(err.message, true); } return; }
    const denyBtn = e.target.closest('button[data-apr-deny]');
    if (denyBtn) { try { await api('/api/approvals/deny', 'POST', { id: denyBtn.dataset.aprDeny }); showToast('已拒绝'); await loadTowerData(); } catch (err) { showToast(err.message, true); } return; }
    const watchBtn = e.target.closest('button[data-lease-watch]');
    if (watchBtn) { try { const r = await api('/api/sessions/watch', 'POST', { leaseId: watchBtn.dataset.leaseWatch }); if (r.watch?.url) window.open(r.watch.url, '_blank'); } catch (err) { showToast(err.message, true); } return; }
    const closeBtn = e.target.closest('button[data-lease-close]');
    if (closeBtn) { try { await api('/api/sessions/close', 'POST', { leaseId: closeBtn.dataset.leaseClose }); showToast('已释放租约'); await loadTowerData(); } catch (err) { showToast(err.message, true); } return; }
    const pauseBtn = e.target.closest('button[data-ag-pause]');
    if (pauseBtn) { try { await api('/api/agents/pause', 'POST', { id: pauseBtn.dataset.agPause, paused: pauseBtn.dataset.agPaused !== '1' }); await loadTowerData(); } catch (err) { showToast(err.message, true); } return; }
    const rotBtn = e.target.closest('button[data-ag-rotate]');
    if (rotBtn) { try { const r = await api('/api/agents/rotate', 'POST', { id: rotBtn.dataset.agRotate }); const box = document.getElementById('tower-agent-token-box'); if (box) { box.style.display = 'block'; box.textContent = 'NEW KUROKO_AGENT_TOKEN=' + r.token; } showToast('Token 已轮换'); await loadTowerData(); } catch (err) { showToast(err.message, true); } return; }
    const delAg = e.target.closest('button[data-ag-del]');
    if (delAg) { try { await api('/api/agents/delete', 'POST', { id: delAg.dataset.agDel }); showToast('Agent 已吊销'); await loadTowerData(); } catch (err) { showToast(err.message, true); } return; }
    const okDist = e.target.closest('button[data-distill-ok]');
    if (okDist) { try { await api('/api/distill/approve', 'POST', { name: okDist.dataset.distillOk }); showToast('已上架为正式 YAML 插件'); await loadTowerData(); await loadAllWarehouse(); } catch (err) { showToast(err.message, true); } return; }
    const delDist = e.target.closest('button[data-distill-del]');
    if (delDist) { try { await api('/api/distill/discard', 'POST', { name: delDist.dataset.distillDel }); await loadTowerData(); } catch (err) { showToast(err.message, true); } return; }
    const delMacro = e.target.closest('button[data-macro-del]');
    if (delMacro) { try { await api('/api/distill/delete-macro', 'POST', { name: delMacro.dataset.macroDel }); await loadTowerData(); } catch (err) { showToast(err.message, true); } return; }
  });
  document.getElementById('drawer-tower')?.addEventListener('change', async (e) => {
    const sel = e.target.closest('select[data-matrix-agent]');
    if (!sel) return;
    try {
      await api('/api/agents/grant', 'POST', { agentId: sel.dataset.matrixAgent, accountId: sel.dataset.matrixAcct, permission: sel.value });
      showToast('权限矩阵已更新');
    } catch (err) { showToast(err.message, true); }
  });
  document.querySelector('button[data-open-drawer="drawer-tower"]')?.addEventListener('click', () => void loadTowerData());

  applyTheme(theme);
  applyLanguage(lang);
  loadAllWarehouse();
  loadTowerData();
  connectSse();
  requestAnimationFrame(syncSegmentedThumbs);
  setTimeout(() => { syncSegmentedThumbs(); drawSwitchboardCables(); }, 180);
  setInterval(() => { loadAllWarehouse(); loadTowerData(); }, 25000);
})();
</script>
</body>
</html>`;
}
