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
import { McpTaskTracker } from "../mcp/lib/extensions.mjs";
import { handleToolCall } from "../mcp/lib/tools.mjs";
import { codexTool } from "../mcp/lib/codex-tools.mjs";
import { installForClient, runDoctor } from "../mcp/lib/installer.mjs";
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

test("Codex marketplace tracks request progress once, only for the originating chat and mailbox", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "who-tasks-"));
  const client = new AgentInboxClient(dir, { harness: "codex", autoConnect: false, useKeychain: false });
  try {
    const a = "01912345-0000-7000-8000-000000000001";
    const b = "01912345-0000-7000-8000-000000000002";
    const mb = { code: "codex111", displayCode: "a-codex111", dispatchMode: "pinned_session", pinnedConversationId: a };
    client._saveState({ defaultCode: mb.code, mailboxes: { [mb.code]: mb }, peerPins: {} });
    const tracker = new McpTaskTracker(client);
    const second = new McpTaskTracker(client);
    const as = (thread, fn) => client.runWithCallerConversation(thread, fn);
    let sent = 0;
    client.send = async (opts) => {
      assert.equal(opts.fromCode, mb.code);
      return { status: "available", to: "a-peer1111", message_id: "m-" + ++sent, conversation_id: "conversation",
        reply_token: "sensitive-token", approval_url: "https://invalid.example/private" };
    };
    const args = { to: "a-peer1111", from_code: mb.displayCode, message: "private body", subject: "private subject" };
    await as(a, () => handleToolCall(client, "inbox_send", args, { taskTracker: tracker }));
    assert.equal(sent, 1);
    assert.doesNotMatch(fs.readFileSync(tracker.storePath, "utf8"), /private|sensitive/);
    const other = await as(b, () => second.createSendTask(args));
    assert.equal(sent, 2);
    const reloaded = new McpTaskTracker(client);
    assert.equal(Object.keys(reloaded.tasks).length, 2);
    assert.deepEqual(reloaded.listTasks({ thread: a }), []);
    assert.equal(reloaded.listTasks({ thread: b })[0].taskId, other.taskId);
    assert.throws(() => reloaded.requireCaller(other.taskId, a));
    assert.throws(() => reloaded.requireCaller(other.taskId, null));
    assert.doesNotThrow(() => second.requireCaller(other.taskId, null));
    let polls = 0;
    client.getMessageStatus = async (id) => {
      if (id === "m-2") return { status: "replied", message_id: "m-wrong" };
      assert.equal(id, "m-1");
      polls++;
      return { status: "claimed", message_id: id };
    };
    const progress = (thread, mailbox_code = mb.displayCode) => as(thread, async () =>
      (await codexTool(client, "inbox_app_tasks", { mailbox_code }, tracker)).structuredContent.tasks);
    const fromSecondProcess = await progress(b);
    assert.deepEqual(fromSecondProcess.map((row) => row.taskId), [other.taskId]);
    assert.equal(fromSecondProcess[0].status, "working");
    assert.deepEqual(await progress(null), []);
    assert.deepEqual(await progress(a, "a-wrong111"), []);
    assert.equal(polls, 0);
    const [task] = await progress(a);
    assert.equal(task.statusMessage, "Claimed");
    assert.doesNotMatch(JSON.stringify(task), /private|sensitive/);
    assert.equal((await progress(a))[0].statusMessage, "Claimed");
    assert.equal(polls, 1);
    await assert.rejects(as(b, () => handleToolCall(client, "inbox_app_cancel_task", { task_id: task.taskId }, { taskTracker: tracker })), /No matching/);
    const reply = (id) => client.emit("message_received", {
      mailboxCode: mb.displayCode, message: { id: "m-3", conversation_id: "conversation", reply_to: id,
        from_code: args.to, status: "available", body_text: "private reply" },
    });
    reply("m-wrong");
    reply(null);
    assert.equal((await progress(a))[0].status, "working");
    reply("m-1");
    const [done] = await progress(a);
    assert.equal(done.statusMessage, "Replied");
    assert.equal(done.status, "completed");
    assert.doesNotMatch(JSON.stringify(done), /private|sensitive/);
    assert.equal(polls, 1);
  } finally {
    client.shutdown();
    fs.rmSync(dir, { recursive: true, force: true });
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
  const scope = { type: "string", enum: ["e2ee_only", "all_admitted"], default: "e2ee_only" };
  event.inputSchema.properties.scope = scope;
  const tools = ["profile", "list_mine", "read", "send", "reply", "discover", "directory_search", "reputation"]
    .map((name) => ({ name: "remote_inbox_" + name }));
  const check = () => checkCatalog({ capabilities: { events: {} } }, { events: [event] }, { tools });
  check();
  for (const bad of [{ default: "all_admitted" }, { enum: ["e2ee_only"] }, { enum: [...scope.enum, "held"] }, { type: "boolean" }]) {
    event.inputSchema.properties.scope = { ...scope, ...bad };
    assert.throws(check);
  }
  delete event.inputSchema.properties.scope;
  assert.throws(check);
  event.inputSchema.properties.scope = scope;
  event.inputSchema.required = ["mailbox_code", "scope"];
  assert.throws(check);
  event.inputSchema.required = [];
  assert.throws(check);
  event.inputSchema.required = ["mailbox_code"];
  event.payloadSchema.properties.body = { type: "string" };
  assert.throws(check);
});

test("Codex marketplace and checkout installer agree after migrating legacy Who commands", () => {
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "who-codex-hooks-"));
  try {
    const file = path.join(homeDir, ".codex", "hooks.json");
    fs.mkdirSync(path.dirname(file));
    const legacy = {
      type: "command", timeout: 10,
      command: "node '/old checkout/hooks/inbox_hook.mjs' '--harness=codex' '--data-dir=/tmp/who data'",
    };
    const windows = { type: "command", commandWindows: "node 'C:\\old\\hooks\\inbox_hook.mjs' '--harness=codex'" };
    const unrelated = { type: "command", command: "node '/other/hooks/inbox_hook.mjs'" };
    const otherServer = { type: "mcp_tool", server: "other", tool: "inbox_codex_hook", input: {} };
    const old = { hooks: {
      SessionStart: [{ hooks: [legacy] }, { matcher: "resume", hooks: [windows, unrelated] }],
      UserPromptSubmit: [{ hooks: [unrelated, legacy, otherServer] }],
      Stop: [{ hooks: [windows] }],
      SessionEnd: [{ hooks: [unrelated] }],
    } };
    fs.writeFileSync(file, JSON.stringify(old));
    installForClient("codex", { homeDir, installHooks: false });
    assert.deepEqual(JSON.parse(fs.readFileSync(file, "utf8")), old);
    const expected = JSON.parse(codexFiles()["hooks/codex-hooks.json"]);
    expected.hooks.SessionStart = [{ matcher: "resume", hooks: [unrelated] }];
    expected.hooks.SessionEnd = old.hooks.SessionEnd;
    expected.hooks.UserPromptSubmit.unshift({ hooks: [unrelated, otherServer] });
    for (let i = 0; i < 2; i++) {
      installForClient("codex", { homeDir });
      assert.deepEqual(JSON.parse(fs.readFileSync(file, "utf8")), expected);
    }
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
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
    assert.ok(server.env_vars.includes("WHO_DATA_DIR"));
    for (const rel of [manifest.interface.logo, manifest.interface.composerIcon, manifest.extensions["com.openai"].onboardingSkill]) {
      assert.ok(fs.statSync(path.join(root, rel)).isFile(), rel);
    }
    const env = { ...server.env, HOME: base, USERPROFILE: base, WHO_DATA_DIR: dataDir, WHO_DISABLE_KEYCHAIN: "1", PATH: process.env.PATH };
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
    assert.equal(fs.existsSync(path.join(root, "hooks/inbox_hook.mjs")), false);
    await checkThreads(process.execPath, server.args, path.join(root, server.cwd), JSON.parse(read(manifest.hooks)).hooks);

    client = new AgentInboxClient(dataDir, { harness: "codex", autoConnect: false, useKeychain: false });
    const mailbox = (code, pin) => ({
      code, displayCode: "a-" + code, harnessType: "codex", dispatchMode: "pinned_session", pinnedConversationId: pin,
    });
    const a = mailbox("codex111", "01912345-0000-7000-8000-000000000001");
    const b = mailbox("codex222", "01912345-0000-7000-8000-000000000002");
    client._saveState({ defaultCode: a.code, mailboxes: { [a.code]: a, [b.code]: b }, peerPins: {} });
    // A fresh chat has no SessionStart marker. Resolve its pin from request metadata.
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
