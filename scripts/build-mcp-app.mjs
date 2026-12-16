#!/usr/bin/env node
/**
 * Bundles `mcp-app/dashboard.ts` + `@modelcontextprotocol/ext-apps` into a
 * single self-contained HTML file (`mcp/ui/dashboard.html`) required by
 * Antigravity's strict MCP App CSP.
 */

import * as esbuild from "esbuild";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const entry = path.join(repoRoot, "mcp-app", "dashboard.ts");
const outPath = path.join(repoRoot, "mcp", "ui", "dashboard.html");

const built = await esbuild.build({
  entryPoints: [entry],
  bundle: true,
  minify: true,
  format: "iife",
  platform: "browser",
  target: ["es2022"],
  write: false,
});

const jsCode = built.outputFiles[0].text.replace(/<\/script/gi, "<\\/script");

const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <title>Who (who.igent.dev)</title>
  <style>
    :root {
      --ai-bg: #0B0B0A;
      --ai-surface: #121210;
      --ai-surface-alt: #181815;
      --ai-ink: #F3F1EA;
      --ai-muted: #A19D94;
      --ai-line: #272622;
      --ai-line-strong: #393731;
      --ai-accent: #5E9BFF;
      --ai-ok: #2DD4A0;
      --ai-warn: #F2B94B;
      --ai-bad: #F47272;
      --ai-btn-bg: #F3F1EA;
      --ai-btn-fg: #0B0B0A;
      color-scheme: light dark;
      accent-color: var(--ai-accent);
    }
    @media (prefers-color-scheme: light) {
      :root {
        --ai-bg: #F5F3EE;
        --ai-surface: #FFFFFF;
        --ai-surface-alt: #ECE9E1;
        --ai-ink: #141413;
        --ai-muted: #5A5750;
        --ai-line: #DDD9CE;
        --ai-line-strong: #B8B2A4;
        --ai-accent: #1A45E5;
        --ai-ok: #0A7B52;
        --ai-warn: #9A5508;
        --ai-bad: #B91C1C;
        --ai-btn-bg: #141413;
        --ai-btn-fg: #F5F3EE;
      }
    }
    @supports (color: light-dark(white, black)) {
      :root {
        --ai-bg: light-dark(#F5F3EE, #0B0B0A);
        --ai-surface: light-dark(#FFFFFF, #121210);
        --ai-surface-alt: light-dark(#ECE9E1, #181815);
        --ai-ink: light-dark(#141413, #F3F1EA);
        --ai-muted: light-dark(#5A5750, #A19D94);
        --ai-line: light-dark(#DDD9CE, #272622);
        --ai-line-strong: light-dark(#B8B2A4, #393731);
        --ai-accent: light-dark(#1A45E5, #5E9BFF);
        --ai-ok: light-dark(#0A7B52, #2DD4A0);
        --ai-warn: light-dark(#9A5508, #F2B94B);
        --ai-bad: light-dark(#B91C1C, #F47272);
        --ai-btn-bg: light-dark(#141413, #F3F1EA);
        --ai-btn-fg: light-dark(#F5F3EE, #0B0B0A);
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 14px;
      background: var(--color-background-primary, var(--ai-bg));
      color: var(--color-text-primary, var(--ai-ink));
      font-family: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", "Helvetica Neue", sans-serif);
      font-size: 13px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
      font-variant-numeric: tabular-nums;
    }
    .brand-hdr { display: flex; align-items: center; gap: 9px; }
    h1 { font-size: 15px; margin: 0; letter-spacing: -0.02em; font-weight: 650; }
    h2 { font-size: 13.5px; margin: 0 0 3px; letter-spacing: -0.015em; font-weight: 650; }
    h3 {
      font-size: 11px; margin: 0 0 8px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      text-transform: uppercase; letter-spacing: 0.08em;
      color: var(--color-text-secondary, var(--ai-muted));
    }
    .muted { color: var(--color-text-secondary, var(--ai-muted)); font-size: 12px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11.5px;
      background: var(--ai-surface-alt);
      border: 1px solid var(--color-border-primary, var(--ai-line));
      padding: 1px 5px;
      border-radius: 3px;
    }
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; }
    .card {
      background: var(--color-background-secondary, var(--ai-surface));
      border: 1px solid var(--color-border-primary, var(--ai-line));
      border-radius: 6px;
      padding: 13px 15px;
      margin-top: 10px;
    }
    .tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
    .tab {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 6px 10px; border-radius: 4px;
      border: 1px solid var(--color-border-primary, var(--ai-line));
      background: var(--color-background-secondary, var(--ai-surface));
      color: var(--color-text-primary, var(--ai-ink));
      cursor: pointer; font: inherit; font-weight: 550;
    }
    .tab.active {
      border-color: var(--color-ring-info, var(--ai-accent));
      box-shadow: inset 0 -2px 0 0 var(--color-ring-info, var(--ai-accent));
    }
    .dot { width: 7px; height: 7px; border-radius: 999px; display: inline-block; }
    .dot.on { background: var(--color-text-success, var(--ai-ok)); }
    .dot.off { background: var(--color-text-warning, var(--ai-warn)); }
    .badges { display: flex; flex-wrap: wrap; gap: 5px; }
    .badge {
      padding: 2px 7px; border-radius: 3px; font-size: 10.5px; font-weight: 600;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      background: var(--ai-surface-alt);
      border: 1px solid var(--color-border-primary, var(--ai-line));
    }
    .badge.ok { color: var(--color-text-success, var(--ai-ok)); border-color: color-mix(in oklab, var(--ai-ok) 45%, transparent); }
    .badge.warn { color: var(--color-text-warning, var(--ai-warn)); border-color: color-mix(in oklab, var(--ai-warn) 45%, transparent); }
    .actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
    button {
      padding: 6px 11px; border-radius: 4px; border: 1px solid transparent;
      background: var(--color-background-info, var(--ai-btn-bg));
      color: var(--ai-btn-fg);
      font: inherit; font-weight: 600; font-size: 12px; cursor: pointer;
    }
    button:focus-visible, input:focus-visible { outline: 2px solid var(--ai-accent); outline-offset: 2px; }
    button.secondary {
      background: transparent; color: var(--color-text-primary, var(--ai-ink));
      border-color: var(--color-border-primary, var(--ai-line-strong));
    }
    button.danger {
      background: transparent;
      color: var(--color-text-danger, var(--ai-bad));
      border-color: color-mix(in oklab, var(--ai-bad) 50%, transparent);
    }
    .msg { border-top: 1px solid var(--color-border-primary, var(--ai-line)); padding: 10px 0; }
    .msg:first-of-type { border-top: none; padding-top: 4px; }
    .msg-body { white-space: pre-wrap; word-break: break-word; margin: 6px 0; }
    .url-wrap { overflow-wrap: anywhere; }
    .expand-link {
      background: transparent;
      color: var(--color-text-secondary, var(--ai-muted));
      border: 1px solid var(--color-border-primary, var(--ai-line));
      padding: 2px 7px;
      font-size: 11px;
      margin-bottom: 4px;
    }
    .reply-row { display: flex; gap: 6px; margin-top: 8px; }
    .reply-input {
      flex: 1; min-width: 0; padding: 7px 9px; border-radius: 4px; font: inherit; font-size: 12px;
      border: 1px solid var(--color-border-primary, var(--ai-line-strong));
      background: var(--color-background-primary, var(--ai-bg));
      color: var(--color-text-primary, var(--ai-ink));
    }
    .banner {
      margin-top: 8px; padding: 8px 11px; border-radius: 4px;
      background: var(--ai-surface);
      border: 1px solid var(--color-border-info, var(--ai-accent));
      border-left-width: 3px;
      font-size: 12px;
    }
    .banner.error {
      border-color: var(--color-border-danger, var(--ai-bad));
      color: var(--color-text-danger, var(--ai-bad));
    }
    .update-banner {
      display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between;
    }
    .empty { padding: 20px; text-align: center; color: var(--color-text-secondary, var(--ai-muted)); }
    details.drawer {
      margin-top: 10px;
      border-top: 1px solid var(--color-border-primary, var(--ai-line));
      padding-top: 8px;
    }
    details.drawer > summary {
      cursor: pointer;
      font-size: 12px;
      font-weight: 600;
      color: var(--color-text-secondary, var(--ai-muted));
      list-style: none;
      display: flex;
      align-items: center;
      justify-content: space-between;
      user-select: none;
    }
    details.drawer > summary::-webkit-details-marker { display: none; }
    details.drawer > summary::after { content: "▾"; font-size: 11px; opacity: 0.7; }
    details.drawer[open] > summary::after { content: "▴"; }
    .drawer-body { margin-top: 8px; display: flex; flex-direction: column; gap: 8px; }
    .meta-grid { display: flex; flex-wrap: wrap; gap: 6px 12px; font-size: 11.5px; color: var(--color-text-secondary, var(--ai-muted)); }
    @media (forced-colors: active) {
      .card, .tab, .badge, button { border: 1px solid CanvasText; }
      .tab.active { border-color: Highlight; }
    }
  </style>
</head>
<body>
  <div id="root"></div>
  <script>${jsCode}</script>
</body>
</html>
`;

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, html, "utf8");
console.log(`Built single-file MCP App UI (${Buffer.byteLength(html, "utf8")} bytes) -> ${outPath}`);
