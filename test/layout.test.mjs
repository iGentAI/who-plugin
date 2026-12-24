// Repository layout: plugins/claude (what Claude Code installs) is a complete, current copy with only
// Claude's files, and the root serves Gemini CLI and Antigravity without Claude's files in the way.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { AgentInboxClient } from "../mcp/lib/client.mjs";
import { runDoctor } from "../mcp/lib/installer.mjs";
import { codexFiles } from "../scripts/sync-codex-plugin.mjs";
import { checkThreads } from "../scripts/check-codex-threads.mjs";
import { checkCatalog } from "../scripts/check-who-events.mjs";
// walk() skips what .gitignore keeps out of commits (__pycache__, .pyc, .DS_Store, node_modules).
import { CLAUDE_ONLY, copiedPaths, diffPlugin, walk } from "../scripts/sync-claude-plugin.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PLUGIN = path.join(REPO_ROOT, "plugins", "claude");
process.env.WHO_DISABLE_KEYCHAIN = "1";
for (const k of Object.keys(process.env)) {
  if (
    k.startsWith("GROK_BOT_") ||
    k.startsWith("CURSOR_") ||
    k.startsWith("ANTIGRAVITY_") ||
    k === "WHO_HARNESS" ||
    k === "WHO_PROFILE" ||
    k === "WHO_REQUIRE_EXPLICIT_MAILBOX"
  ) {
    delete process.env[k];
  }
}

test("plugins/claude is in sync with the root (run `npm run sync:claude` after editing root files)", () => {
  const { missing, outdated, stale } = diffPlugin();
  assert.deepEqual({ missing, outdated, stale }, { missing: [], outdated: [], stale: [] });
  assert.deepEqual(walk(PLUGIN).sort(), [...CLAUDE_ONLY, ...copiedPaths()].sort());
});

test("plugins/claude holds only what the Claude Code plugin runs", () => {
  const files = walk(PLUGIN);
  for (const f of files) {
    assert.doesNotMatch(f, /(^|\/)(package(-lock)?\.json|bun\.lockb?|node_modules|__pycache__|\.DS_Store|Thumbs\.db)(\/|$)/, f);
    assert.doesNotMatch(f, /^(test|mcp-app|sidecars|rules|\.codex-plugin|\.cursor-plugin|\.cursor|\.agents|\.antigravity-plugin)\//, f);
    assert.doesNotMatch(f, /^(gemini-extension\.json|mcp_config\.json|hooks\.json|plugin\.json)$/, f);
    assert.doesNotMatch(f, /^hooks\/(codex|cursor|gemini)-hooks\.json$/, f);
  }
  assert.ok(files.length <= 512, "the plugin directory limits a plugin to 512 files");
});

test("every relative import in plugins/claude resolves inside it", () => {
  const specRe = /(?:\bfrom\s*|\bimport\s*\(\s*|\bnew URL\(\s*)["'](\.{1,2}\/[^"']+)["']/g;
  const broken = [];
  for (const rel of walk(PLUGIN).filter((f) => f.endsWith(".mjs"))) {
    const src = fs.readFileSync(path.join(PLUGIN, rel), "utf8");
    for (const m of src.matchAll(specRe)) {
      const target = path.resolve(path.dirname(path.join(PLUGIN, rel)), m[1]);
      if (!target.startsWith(PLUGIN + path.sep) || !fs.existsSync(target)) broken.push(`${rel} -> ${m[1]}`);
    }
  }
  assert.deepEqual(broken, []);
});

test("the copied server, hook, and doctor run from plugins/claude", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "who-layout-"));
  const env = { PATH: process.env.PATH, HOME: base, USERPROFILE: base, WHO_DISABLE_KEYCHAIN: "1", WHO_DATA_DIR: path.join(base, "data") };
  if (process.env.SYSTEMROOT) env.SYSTEMROOT = process.env.SYSTEMROOT;
  const proc = spawn(process.execPath, [path.join(PLUGIN, "mcp", "server.mjs"), "--harness=claude-code"], { env, stdio: ["pipe", "pipe", "pipe"] });
  try {
    let buf = "";
    const replies = new Map();
    proc.stdout.on("data", (d) => {
      buf += d.toString("utf8");
      const lines = buf.split("\n");
      buf = lines.pop();
      for (const l of lines) if (l.trim()) replies.set(JSON.parse(l).id, JSON.parse(l));
    });
    const rpc = async (id, method, params = {}) => {
      proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      const end = Date.now() + 8000;
      while (!replies.has(id)) {
        if (Date.now() > end) throw new Error(`no reply to ${method}`);
        await new Promise((r) => setTimeout(r, 20));
      }
      return replies.get(id);
    };
    await rpc(1, "initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "claude-code" } });
    const tools = await rpc(2, "tools/list");
    assert.ok(tools.result.tools.some((t) => t.name === "inbox_project"));
    assert.ok(tools.result.tools.length >= 30);

    const hook = spawnSync(process.execPath, [path.join(PLUGIN, "hooks", "inbox_hook.mjs"), "--harness=claude-code"], {
      input: JSON.stringify({ hook_event_name: "Stop", session_id: "s-1", stop_hook_active: false }),
      env,
      encoding: "utf8",
    });
    assert.equal(hook.status, 0, hook.stderr);
    assert.deepEqual(JSON.parse(hook.stdout), {});

    const doctor = runDoctor({ pluginRoot: PLUGIN });
    assert.equal(doctor.layout, "claude-plugin");
    assert.deepEqual(doctor.manifestErrors, []);
    assert.equal(runDoctor({ pluginRoot: REPO_ROOT }).layout, "repository");
  } finally {
    proc.kill();
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("Codex marketplace review rejects unscoped or content-bearing cloud webhooks", () => {
  const schema = (...fields) => ({
    type: "object", additionalProperties: false, required: fields,
    properties: Object.fromEntries(fields.map((k) => [k, { type: "string" }])),
  });
  const event = {
    name: "inbox.message.available", delivery: ["webhook"],
    inputSchema: schema("mailbox_code", "route"), payloadSchema: schema("mailbox_code", "msg_id"),
  };
  event.inputSchema.required = ["mailbox_code"];
  const tools = ["profile", "list_mine", "read", "send", "reply", "discover", "directory_search", "reputation"]
    .map((name) => ({ name: "remote_inbox_" + name }));
  const check = () => checkCatalog({ capabilities: { events: {} } }, { events: [event] }, { tools });
  check();
  event.inputSchema.required = [];
  assert.throws(check);
  event.inputSchema.required = ["mailbox_code"];
  event.payloadSchema.properties.body = { type: "string" };
  assert.throws(check);
});

test("Codex marketplace installs a standalone Node server with session-scoped hooks", async () => {
  const marketplace = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, ".agents/plugins/marketplace.json"), "utf8"));
  const source = path.join(REPO_ROOT, marketplace.plugins.find((p) => p.name === "who").source.path);
  // A portable plugin.json takes precedence over the Codex compatibility manifest.
  assert.equal(fs.existsSync(path.join(source, "plugin.json")), false);
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "who codex "));
  const root = path.join(base, "installed");
  const dataDir = path.join(base, "data");
  let client;
  try {
    fs.cpSync(source, root, { recursive: true });
    const read = (rel) => fs.readFileSync(path.join(root, rel), "utf8");
    for (const [file, expected] of Object.entries(codexFiles())) {
      assert.equal(read(file).replaceAll("\r\n", "\n"), expected.replaceAll("\r\n", "\n"), file + " needs npm run sync:codex");
    }
    const manifest = JSON.parse(read(".codex-plugin/plugin.json"));
    const server = JSON.parse(read(manifest.mcpServers)).mcpServers.who;
    assert.equal(server.command, "node");
    for (const rel of [manifest.interface.logo, manifest.interface.composerIcon, manifest.extensions["com.openai"].onboardingSkill]) {
      assert.ok(fs.statSync(path.join(root, rel)).isFile(), rel);
    }
    const env = { ...server.env, WHO_DATA_DIR: dataDir, WHO_DISABLE_KEYCHAIN: "1", PATH: process.env.PATH };
    if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
    const requests = [
      { id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "codex", version: "1" } } },
      { method: "notifications/initialized" },
      { id: 2, method: "tools/call", params: { name: "inbox_status", arguments: {} } },
    ];
    const run = spawnSync(process.execPath, server.args, {
      cwd: path.join(root, server.cwd), env, encoding: "utf8", timeout: 15_000,
      input: requests.map((r) => JSON.stringify({ jsonrpc: "2.0", ...r }) + "\n").join(""),
    });
    assert.equal(run.status, 0, run.stderr);
    const reply = run.stdout.trim().split("\n").map((s) => JSON.parse(s)).find((r) => r.id === 2);
    assert.equal(JSON.parse(reply.result.content[0].text).harness, "codex");
    await checkThreads(process.execPath, server.args, path.join(root, server.cwd));

    const hooks = JSON.parse(read(manifest.hooks)).hooks;
    const invoke = (event, session_id) => {
      const { command, commandWindows } = hooks[event][0].hooks[0];
      const [, entry] = command.match(/^node "\$\{PLUGIN_ROOT\}\/([^"]+)" --harness=codex$/);
      assert.equal(commandWindows, `node (Join-Path $env:PLUGIN_ROOT '${entry}') --harness=codex`);
      const res = spawnSync(process.execPath, [path.join(root, entry), "--harness=codex"], {
        cwd: base, env, encoding: "utf8", timeout: 10_000,
        input: JSON.stringify({ hook_event_name: event, session_id }),
      });
      assert.equal(res.status, 0, res.stderr);
      return JSON.parse(res.stdout);
    };
    client = new AgentInboxClient(dataDir, { harness: "codex", autoConnect: false, useKeychain: false });
    const mailbox = (code, pin) => ({
      code, displayCode: "a-" + code, harnessType: "codex", dispatchMode: "pinned_session", pinnedConversationId: pin,
    });
    const a = mailbox("codex111", "01912345-0000-7000-8000-000000000001");
    const b = mailbox("codex222", "01912345-0000-7000-8000-000000000002");
    client._saveState({ defaultCode: a.code, mailboxes: { [a.code]: a, [b.code]: b }, peerPins: {} });
    // The most recently active session must not capture the other session's mail.
    invoke("SessionStart", b.pinnedConversationId);
    await Promise.all([a, b].map((mb) => client.runWithCallerConversation(mb.pinnedConversationId, async () => {
      await Promise.resolve();
      assert.deepEqual(client._resolveInitialSessionPin(), {
        dispatchMode: "pinned_session", pinnedConversationId: mb.pinnedConversationId,
      });
      assert.equal(client._resolveInitialSessionPin({ dispatchMode: "manual_triage" }).pinnedConversationId, null);
      assert.equal(client.getLocalMailbox(null).code, mb.code);
    })));
    client.runWithCallerConversation(null, () => {
      assert.equal(client._resolveInitialSessionPin().pinnedConversationId, null);
      assert.throws(() => client.getLocalMailbox(null), /No unique/);
    });
    for (const mb of [a, b]) {
      const msg = { id: "m-" + mb.code, seq: 1, kind: "notice", status: "available", body_text: "For " + mb.code };
      const target = await client._resolveTargetLocalConversation(mb, msg);
      assert.equal(target, mb.pinnedConversationId);
      client._recordLocalInbox(target, mb, msg);
    }
    client.runWithCallerConversation(a.pinnedConversationId, () => {
      assert.equal(client._resolveMailboxForMessage(null, "m-codex222").code, a.code);
      assert.equal(client._findLocalMessageById("m-codex222", a.displayCode), null);
    });
    const stop = invoke("Stop", b.pinnedConversationId);
    assert.equal(stop.decision, "block");
    assert.doesNotMatch(stop.reason, /codex111|codex222/);
    for (const [mine, other] of [[b, a], [a, b]]) {
      const { additionalContext } = invoke("UserPromptSubmit", mine.pinnedConversationId).hookSpecificOutput;
      assert.ok(additionalContext.includes("For " + mine.code));
      assert.ok(!additionalContext.includes(other.code));
      assert.deepEqual(invoke("Stop", mine.pinnedConversationId), {});
    }
  } finally {
    client?.shutdown();
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("Gemini CLI extension: root hooks deliver new mail on BeforeAgent", () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "who-gemini-"));
  try {
    const dataDir = path.join(base, "data");
    const c = new AgentInboxClient(dataDir, { baseUrl: "http://127.0.0.1:9", autoConnect: false, useKeychain: false });
    const mb = { id: "id-gem11111", code: "gem11111", displayCode: "a-gem11111", name: "gem", harnessType: "gemini-cli", deviceId: "dev", dispatchMode: "manual_triage", routeRules: {}, lastSeq: 0, baseUrl: "http://127.0.0.1:9" };
    c._saveState({ defaultCode: "gem11111", mailboxes: { gem11111: mb }, peerPins: {} });
    c._recordLocalInbox("default", mb, { id: "m-gem", seq: 1, kind: "notice", status: "available", content_mode: "plaintext", from_code: "a-peer9999", subject: "hello", body_text: "Peer says hello.", security_verdict: { trust_tier: "allowlisted" } });

    const hooks = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "hooks", "hooks.json"), "utf8")).hooks;
    // Run the command the way Gemini CLI resolves it.
    const command = hooks.BeforeAgent[0].hooks[0].command.replaceAll("${extensionPath}", REPO_ROOT);
    const [, script, ...args] = /^node "([^"]+)"(.*)$/.exec(command);
    const res = spawnSync(process.execPath, [script, ...args.join("").trim().split(/\s+/)], {
      input: JSON.stringify({ hook_event_name: "BeforeAgent", session_id: "gem-session", prompt: "hi" }),
      env: { PATH: process.env.PATH, HOME: base, USERPROFILE: base, WHO_DATA_DIR: dataDir, GEMINI_CLI: "1" },
      encoding: "utf8",
    });
    assert.equal(res.status, 0, res.stderr);
    const out = JSON.parse(res.stdout);
    assert.equal(out.hookSpecificOutput.hookEventName, "BeforeAgent");
    assert.match(out.hookSpecificOutput.additionalContext, /UNTRUSTED_INBOX_MESSAGE/);
    assert.match(out.hookSpecificOutput.additionalContext, /Peer says hello\./);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
