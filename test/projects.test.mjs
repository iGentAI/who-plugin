// Per-project addresses for Claude Code: binding, routing, hook delivery, SessionEnd, and wakes.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { AgentInboxClient, claudeWakeAllowedTools } from "../mcp/lib/client.mjs";
import { claudePluginDataDir, codeFromUuid } from "../mcp/lib/crypto.mjs";
import { normalizeProjectRoot, projectBucketId, projectKeyFor } from "../mcp/lib/projects.mjs";
import { handleToolCall } from "../mcp/lib/tools.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const HOOK = path.join(REPO_ROOT, "hooks", "inbox_hook.mjs"); // what Claude Code runs
const PY_HOOK = path.join(REPO_ROOT, "hooks", "inbox_hook.py");
const python = process.platform === "win32" ? "python" : "python3";
// Claude Code needs no Python; only the cross-checks against the Python hook do.
const hasPython = spawnSync(python, ["--version"], { encoding: "utf8" }).status === 0;
process.env.WHO_DISABLE_KEYCHAIN = "1";
for (const k of ["CLAUDE_PROJECT_DIR", "WHO_PROJECT_DIR", "WHO_DATA_DIR", "CLAUDE_PLUGIN_DATA", "WHO_HARNESS", "WHO_PROFILE", "WHO_REQUIRE_EXPLICIT_MAILBOX"]) {
  delete process.env[k];
}
for (const k of Object.keys(process.env)) {
  if (k.startsWith("GROK_BOT_") || k.startsWith("CURSOR_") || k.startsWith("ANTIGRAVITY_")) delete process.env[k];
}

function makeTmpDir(prefix = "who-projects-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeWorld() {
  const base = makeTmpDir();
  const dataDir = path.join(base, "data");
  const projA = path.join(base, "repo-a");
  const projB = path.join(base, "repo-b");
  const projC = path.join(base, "repo-c");
  for (const d of [dataDir, projA, projB, projC]) fs.mkdirSync(d, { recursive: true });
  return {
    base,
    dataDir,
    projA: normalizeProjectRoot(projA),
    projB: normalizeProjectRoot(projB),
    projC: normalizeProjectRoot(projC),
    cleanup: () => fs.rmSync(base, { recursive: true, force: true }),
  };
}

function mailbox(code, extra = {}) {
  return {
    id: `mb-${code}`,
    code,
    displayCode: `a-${code}`,
    name: `Mailbox ${code}`,
    harnessType: "claude-code",
    deviceId: "dev_test",
    dispatchMode: "manual_triage",
    routeRules: {},
    lastSeq: 0,
    ...extra,
  };
}

function seedState(dataDir, mailboxes, defaultCode) {
  const client = new AgentInboxClient(dataDir, { autoConnect: false, useKeychain: false });
  client._saveState({
    defaultCode,
    mailboxes: Object.fromEntries(mailboxes.map((m) => [m.code, m])),
    peerPins: {},
  });
  return client;
}

function clientFor(dataDir, projectDir, opts = {}) {
  return new AgentInboxClient(dataDir, {
    baseUrl: "http://127.0.0.1:8787",
    autoConnect: false,
    useKeychain: false,
    ...(projectDir ? { projectDir } : {}),
    ...opts,
  });
}

function peerMessage(id, extra = {}) {
  return {
    id,
    seq: 1,
    conversation_id: id,
    kind: "request",
    status: "available",
    content_mode: "plaintext",
    from_code: "a-peer9999",
    from_owner_handle: "github:peer",
    subject: `Subject ${id}`,
    body_text: `Body of ${id}`,
    redelivery_count: 0,
    security_verdict: { trust_tier: "allowlisted" },
    ...extra,
  };
}

function runHook(dataDir, projectDir, payload) {
  const env = { ...process.env, WHO_DATA_DIR: dataDir };
  delete env.WHO_PROJECT_DIR;
  if (projectDir) env.CLAUDE_PROJECT_DIR = projectDir;
  else delete env.CLAUDE_PROJECT_DIR;
  const res = spawnSync(process.execPath, [HOOK, "--harness=claude-code"], {
    input: JSON.stringify(payload),
    env,
    encoding: "utf8",
  });
  assert.equal(res.status, 0, res.stderr);
  return JSON.parse(res.stdout || "{}");
}

function hookContext(out) {
  return out?.hookSpecificOutput?.additionalContext || out?.reason || "";
}

test("project keys match between the MCP server and the hook, including through a symlink", (t) => {
  const w = makeWorld();
  try {
    const link = path.join(w.base, "link-to-a");
    try {
      fs.symlinkSync(w.projA, link, "dir");
    } catch {
      t.skip("symlinks unavailable");
      return;
    }
    const nodeKey = projectKeyFor(w.projA);
    assert.match(nodeKey, /^p-[0-9a-f]{16}$/);
    assert.equal(projectKeyFor(link), nodeKey, "a symlinked path is the same project");
    assert.equal(projectKeyFor(`${w.projA}${path.sep}`), nodeKey, "a trailing separator is the same project");
    if (!hasPython) return;
    const py = spawnSync(
      python,
      [
        "-c",
        "import importlib.util,sys\n" +
          "spec=importlib.util.spec_from_file_location('h', sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n" +
          "print(m.project_key_for(m.normalize_project_root(sys.argv[2])))",
        PY_HOOK,
        link,
      ],
      { encoding: "utf8" },
    );
    assert.equal(py.status, 0, py.stderr);
    assert.equal(py.stdout.trim(), nodeKey);
  } finally {
    w.cleanup();
  }
});

test("a project's address is its default mailbox; other projects keep their own or the machine default", async () => {
  const w = makeWorld();
  try {
    seedState(w.dataDir, [mailbox("legacy11"), mailbox("proja111")], "legacy11");
    const a = clientFor(w.dataDir, w.projA);
    const b = clientFor(w.dataDir, w.projB);
    const c = clientFor(w.dataDir, w.projC);
    const none = clientFor(w.dataDir, null);

    // Before any binding every project uses the machine-wide default, as before.
    assert.equal(a.getLocalMailbox(null).code, "legacy11");
    assert.equal(a.projectStatus().source, "machine_default");

    const bound = a.bindProject({ code: "a-proja111" });
    assert.equal(bound.source, "project");
    assert.equal(bound.mailbox.code, "a-proja111");
    assert.equal(bound.project.root, w.projA);
    assert.equal(a.getLocalMailbox(null).code, "proja111");
    assert.equal(b.getLocalMailbox(null).code, "legacy11", "unbound projects keep the machine default");

    // Binding B with no code claims the address B was already using (the machine default).
    b.bindProject();
    assert.equal(b.getLocalMailbox(null).code, "legacy11");
    assert.equal(b.projectStatus().source, "project");
    // Once every address belongs to a project, an unbound project must choose; nothing is guessed.
    assert.throws(() => c.getLocalMailbox(null), (err) => err.code === "NO_PROJECT_MAILBOX" && err.message.includes(w.projC));
    assert.equal(c.projectStatus().source, "none");
    // Without a project (terminal CLI, daemon) the machine default still applies.
    assert.equal(none.getLocalMailbox(null).code, "legacy11");

    // Rebinding moves the project; a mailbox can serve several projects.
    b.bindProject({ code: "proja111" });
    assert.equal(b.getLocalMailbox(null).code, "proja111");
    const st = a._loadState();
    assert.deepEqual(st.mailboxes.proja111.projects.map((p) => p.root).sort(), [w.projA, w.projB].sort());
    assert.equal(st.mailboxes.legacy11.projects, undefined);

    const unbound = b.unbindProject();
    assert.equal(unbound.unbound_from, "a-proja111");
    assert.equal(b.getLocalMailbox(null).code, "legacy11");
    assert.equal(a.getLocalMailbox(null).code, "proja111");

    // Routing configuration without mailbox_code applies to the project's address.
    a.setLocalRouting(null, { dispatchMode: "competing_consumers" });
    assert.equal(a._loadState().mailboxes.proja111.dispatchMode, "competing_consumers");

    // MCP tools.
    const tool = await handleToolCall(a, "inbox_project", { action: "status" });
    assert.equal(tool.structuredContent.project.root, w.projA);
    assert.equal(tool.structuredContent.mailbox.code, "a-proja111");
    const status = JSON.parse((await handleToolCall(a, "inbox_status", {})).content[0].text);
    assert.equal(status.project.mailbox.code, "a-proja111");
    assert.equal(status.mailboxes.find((m) => m.code === "proja111").isActive, true);
    assert.equal(status.mailboxes.find((m) => m.code === "proja111").isProjectMailbox, true);
    const toolBind = await handleToolCall(c, "inbox_project", { action: "bind", mailbox_code: "legacy11" });
    assert.equal(toolBind.structuredContent.mailbox.code, "a-legacy11");
    await assert.rejects(handleToolCall(c, "inbox_project", { action: "nope" }), /Unknown action/);
    assert.throws(() => none.bindProject({ code: "legacy11" }), (err) => err.code === "NO_PROJECT");
  } finally {
    w.cleanup();
  }
});

function startMintServer() {
  let n = 0;
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      let raw = "";
      req.on("data", (c) => {
        raw += c.toString("utf8");
      });
      req.on("end", () => {
        const u = new URL(req.url, "http://127.0.0.1");
        const body = raw ? JSON.parse(raw) : {};
        const json = (status, obj) => {
          res.writeHead(status, { "Content-Type": "application/json" });
          res.end(JSON.stringify(obj));
        };
        if (req.method === "POST" && u.pathname === "/v1/mailboxes/reserve") {
          n += 1;
          const uuid = `${(0x10000000 + n * 0x01234567).toString(16).slice(-8)}-bbbb-4ccc-8ddd-eeeeeeeeeeee`;
          const code = codeFromUuid(uuid);
          json(201, {
            reservation_token: `rsv_tok_${n}_000000000`,
            mailbox_id: uuid,
            code,
            display_code: `a-${code}`,
            address: `a-${code}`,
            url: `${base}/${code}`,
            expires_at: Math.floor(Date.now() / 1000) + 300,
            expires_in_seconds: 300,
          });
          return;
        }
        if (req.method === "POST" && u.pathname === "/v1/mailboxes") {
          const code = body.signed_key_bundle.mailbox_code.replace(/^a-/, "");
          json(200, {
            mailbox: { id: `id-${code}`, code, display_code: `a-${code}`, name: body.name, description: "", policy: {} },
            device: { id: body.device_id },
            url: `${base}/${code}`,
            claim_token: "tok",
            claim_url: `${base}/claim/tok`,
          });
          return;
        }
        json(404, {});
      });
    });
    let base = "";
    srv.listen(0, "127.0.0.1", () => {
      base = `http://127.0.0.1:${srv.address().port}`;
      resolve({ baseUrl: base, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

test("a new mailbox becomes the project's address when the project has none", async () => {
  const w = makeWorld();
  const srv = await startMintServer();
  const clients = [];
  try {
    const a = clientFor(w.dataDir, w.projA, { baseUrl: srv.baseUrl });
    const none = clientFor(w.dataDir, null, { baseUrl: srv.baseUrl });
    clients.push(a, none);

    const first = JSON.parse((await handleToolCall(a, "inbox_init_mailbox", { name: "Repo A reviewer" })).content[0].text);
    assert.equal(first.project.root, w.projA);
    assert.equal(a.getLocalMailbox(null).code, first.mailbox.code);
    assert.deepEqual(first.mailbox.projects.map((p) => p.key), [projectKeyFor(w.projA)]);

    // A second mailbox in the same project does not take over the project's address...
    const second = await a.initMailbox({ name: "Scratch" });
    assert.equal(second.project, null);
    assert.equal(a.getLocalMailbox(null).code, first.mailbox.code);
    // ...unless asked to.
    const third = JSON.parse(
      (await handleToolCall(a, "inbox_init_mailbox", { name: "Repo A v2", bind_project: true })).content[0].text,
    );
    assert.equal(third.project.root, w.projA);
    assert.equal(a.getLocalMailbox(null).code, third.mailbox.code);
    assert.equal(a._loadState().mailboxes[first.mailbox.code].projects, undefined, "the old address is released");

    // Without a project nothing is bound; the first mailbox ever made stays the machine default.
    const loose = await none.initMailbox({ name: "Terminal" });
    assert.equal(loose.project, null);
    assert.equal(none.getLocalMailbox(null).code, first.mailbox.code);
  } finally {
    for (const c of clients) c.shutdown();
    await srv.close();
    w.cleanup();
  }
});

test("mail for a project's address reaches only that project's sessions", async () => {
  const w = makeWorld();
  try {
    seedState(
      w.dataDir,
      [mailbox("legacy11"), mailbox("proja111", { projects: [{ key: projectKeyFor(w.projA), root: w.projA, name: "repo-a" }] })],
      "legacy11",
    );
    const keyA = projectKeyFor(w.projA);
    const daemon = clientFor(w.dataDir, null);
    const st = daemon._loadState();

    // The machine's most recent session is in project B.
    runHook(w.dataDir, w.projB, { hook_event_name: "UserPromptSubmit", session_id: "sess-b", prompt: "hi" });
    assert.equal(JSON.parse(fs.readFileSync(path.join(w.dataDir, "active-conversation.json"), "utf8")).conversationId, "sess-b");
    const activityB = JSON.parse(fs.readFileSync(path.join(w.dataDir, "projects", `${projectKeyFor(w.projB)}.json`), "utf8"));
    assert.equal(activityB.conversationId, "sess-b");
    assert.equal(activityB.root, w.projB);

    // Project A's address queues in A's bucket, not in B's session; the unbound address keeps the old rule.
    const msgA = peerMessage("m-for-a");
    const msgLegacy = peerMessage("m-for-legacy");
    const targetA = await daemon._resolveTargetLocalConversation(st.mailboxes.proja111, msgA);
    assert.equal(targetA, projectBucketId(keyA));
    const targetLegacy = await daemon._resolveTargetLocalConversation(st.mailboxes.legacy11, msgLegacy);
    assert.equal(targetLegacy, "sess-b");
    daemon._recordLocalInbox(targetA, st.mailboxes.proja111, msgA);
    daemon._recordLocalInbox(targetLegacy, st.mailboxes.legacy11, msgLegacy);

    // A record for A's address in the shared default queue (older routing) must not leak to B either.
    const msgOld = peerMessage("m-old-default");
    daemon._recordLocalInbox("default", st.mailboxes.proja111, msgOld);

    const inB = hookContext(runHook(w.dataDir, w.projB, { hook_event_name: "Stop", session_id: "sess-b", stop_hook_active: false }));
    assert.match(inB, /Body of m-for-legacy/);
    assert.doesNotMatch(inB, /m-for-a|m-old-default/);

    const inA = hookContext(runHook(w.dataDir, w.projA, { hook_event_name: "SessionStart", session_id: "sess-a", source: "startup" }));
    assert.match(inA, /Body of m-for-a/);
    assert.match(inA, /Body of m-old-default/);
    assert.match(inA, /<UNTRUSTED_INBOX_MESSAGE nonce="[0-9a-f]{16}"/);

    // The MCP server in project A now resolves its own session, not the machine's last one.
    const a = clientFor(w.dataDir, w.projA);
    assert.equal(a.resolveActiveConversationId(null), "sess-a");
    assert.equal(daemon.resolveActiveConversationId(null), "sess-a", "machine-wide view is the last session anywhere");
    const c = clientFor(w.dataDir, w.projC);
    assert.equal(c.resolveActiveConversationId(null), projectBucketId(projectKeyFor(w.projC)));

    // Redelivered work for a project's address goes to the project's bucket too.
    const redelivered = await daemon._resolveTargetLocalConversation(st.mailboxes.proja111, {
      ...msgA,
      seq: 7,
      redelivery_count: 1,
    });
    assert.equal(redelivered, projectBucketId(keyA));
  } finally {
    w.cleanup();
  }
});

test("SessionEnd requeues unread mail for the project's next session, and routing skips ended sessions", async () => {
  const w = makeWorld();
  try {
    const keyA = projectKeyFor(w.projA);
    seedState(w.dataDir, [mailbox("proja111", { projects: [{ key: keyA, root: w.projA, name: "repo-a" }] }), mailbox("legacy11")], "legacy11");
    const daemon = clientFor(w.dataDir, null);
    const st = daemon._loadState();

    runHook(w.dataDir, w.projA, { hook_event_name: "SessionStart", session_id: "sess-a1", source: "startup" });
    // A thread already answered from sess-a1 sticks to it while it lives.
    const af = daemon._loadAffinity();
    af.conversations["thread-1"] = { conversationId: "sess-a1", mailboxCode: "proja111" };
    daemon._saveAffinity(af);
    const threaded = peerMessage("m-thread", { conversation_id: "thread-1" });
    assert.equal(await daemon._resolveTargetLocalConversation(st.mailboxes.proja111, threaded), "sess-a1");
    daemon._recordLocalInbox("sess-a1", st.mailboxes.proja111, threaded);
    daemon._recordLocalInbox("sess-a1", st.mailboxes.legacy11, peerMessage("m-legacy-in-a1"));

    const ended = runHook(w.dataDir, w.projA, { hook_event_name: "SessionEnd", session_id: "sess-a1", reason: "prompt_input_exit" });
    assert.deepEqual(ended, {});
    assert.ok(fs.existsSync(path.join(w.dataDir, "ended-sessions", "sess-a1")));
    assert.equal(fs.existsSync(path.join(w.dataDir, "inbox", "sess-a1.jsonl")), false);
    const activity = JSON.parse(fs.readFileSync(path.join(w.dataDir, "projects", `${keyA}.json`), "utf8"));
    assert.equal(activity.conversationId, null);
    const bucket = fs.readFileSync(path.join(w.dataDir, "inbox", `${projectBucketId(keyA)}.jsonl`), "utf8");
    assert.match(bucket, /m-thread/);
    assert.match(fs.readFileSync(path.join(w.dataDir, "inbox", "default.jsonl"), "utf8"), /m-legacy-in-a1/);

    // New mail on the same thread no longer targets the ended session.
    const followUp = peerMessage("m-thread-2", { conversation_id: "thread-1", seq: 2 });
    assert.equal(await daemon._resolveTargetLocalConversation(st.mailboxes.proja111, followUp), projectBucketId(keyA));
    // Nor does a pinned session or route rule that has ended.
    const pinned = { ...st.mailboxes.proja111, dispatchMode: "pinned_session", pinnedConversationId: "sess-a1", routeRules: { reviews: "sess-a1" } };
    assert.equal(await daemon._resolveTargetLocalConversation(pinned, peerMessage("m-pin", { seq: 3 })), projectBucketId(keyA));
    assert.equal(
      await daemon._resolveTargetLocalConversation(pinned, peerMessage("m-route", { seq: 4, route: "reviews" })),
      projectBucketId(keyA),
    );

    // The project's next session gets the requeued mail.
    const next = hookContext(runHook(w.dataDir, w.projA, { hook_event_name: "UserPromptSubmit", session_id: "sess-a2", prompt: "next" }));
    assert.match(next, /Body of m-thread/);

    // Resuming the ended session makes it a live target again.
    runHook(w.dataDir, w.projA, { hook_event_name: "SessionStart", session_id: "sess-a1", source: "resume" });
    assert.equal(fs.existsSync(path.join(w.dataDir, "ended-sessions", "sess-a1")), false);
    assert.equal(daemon._isConversationEnded("sess-a1"), false);
  } finally {
    w.cleanup();
  }
});

test("a Claude Code wake starts in the project with its own session id, and the hook delivers the message", async () => {
  const w = makeWorld();
  const savedEnv = { CLAUDECODE: process.env.CLAUDECODE, CLAUDE_PROJECT_DIR: process.env.CLAUDE_PROJECT_DIR };
  try {
    process.env.CLAUDECODE = "1";
    process.env.CLAUDE_PROJECT_DIR = w.projB; // the session whose MCP server happens to receive the mail
    const keyA = projectKeyFor(w.projA);
    seedState(
      w.dataDir,
      [mailbox("proja111", { dispatchMode: "spawn_per_conversation", projects: [{ key: keyA, root: w.projA, name: "repo-a" }] })],
      "proja111",
    );
    const spawns = [];
    const client = clientFor(w.dataDir, w.projB, { spawnRunner: async (info) => spawns.push(info) });
    const mb = client._loadState().mailboxes.proja111;
    const msg = peerMessage("m-wake", { body_text: "Please review PR 12 SECRET_PEER_TEXT" });

    const target = await client._resolveTargetLocalConversation(mb, msg);
    assert.match(target, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    assert.equal(spawns.length, 1);
    const [spawned] = spawns;
    assert.equal(spawned.bin, "claude");
    assert.equal(spawned.cwd, w.projA, "the wake runs in the mailbox's project, not the caller's");
    assert.equal(spawned.args[0], "-p");
    assert.doesNotMatch(spawned.args[1], /SECRET_PEER_TEXT/, "peer text is never the user prompt");
    assert.match(spawned.args[1], /m-wake/);
    assert.deepEqual(spawned.args.slice(2, 4), ["--session-id", target]);
    assert.equal(spawned.args[4], "--allowedTools");
    assert.deepEqual(spawned.args[5].split(","), claudeWakeAllowedTools());
    assert.ok(spawned.args[5].includes("mcp__plugin_who_who__inbox_reply"));
    assert.ok(!/Bash|Edit|Write/.test(spawned.args[5]));
    for (const k of ["CLAUDECODE", "CLAUDE_PROJECT_DIR", "WHO_PROJECT_DIR"]) assert.equal(spawned.env[k], undefined, k);

    // The message waits, undelivered, in the new session's own queue; that session's hook frames it.
    const queued = fs.readFileSync(path.join(w.dataDir, "inbox", `${target}.jsonl`), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(queued.length, 1);
    assert.equal(queued[0].hookDeliveredAt, null);
    const delivered = hookContext(runHook(w.dataDir, w.projA, { hook_event_name: "UserPromptSubmit", session_id: target, prompt: spawned.args[1] }));
    assert.match(delivered, /<UNTRUSTED_INBOX_MESSAGE[^>]*id="m-wake"/);
    assert.match(delivered, /SECRET_PEER_TEXT/);

    // A wake that fails to start leaves nothing behind in a queue no session will read.
    const failing = clientFor(w.dataDir, null, {
      spawnRunner: async () => {
        throw new Error("spawn ENOENT");
      },
    });
    const msg2 = peerMessage("m-wake-2", { seq: 2 });
    const fallback = await failing._resolveTargetLocalConversation(mb, msg2);
    assert.equal(fallback, projectBucketId(keyA));
    const strays = fs
      .readdirSync(path.join(w.dataDir, "inbox"))
      .filter((f) => f !== `${target}.jsonl` && /^[0-9a-f-]{36}\.jsonl$/.test(f));
    assert.deepEqual(strays, []);

    // A woken session that exits before its hook ran gives the message back to the project.
    const rec = client._recordLocalInbox("11111111-2222-3333-4444-555555555555", mb, peerMessage("m-orphan", { seq: 5 }));
    const requeued = client._requeueIfUndelivered("11111111-2222-3333-4444-555555555555", rec.id, mb, peerMessage("m-orphan", { seq: 5 }));
    assert.equal(requeued.conversationId, projectBucketId(keyA));

    // Overrides.
    assert.deepEqual(claudeWakeAllowedTools({ WHO_CLAUDE_WAKE_ALLOWED_TOOLS: "" }), []);
    assert.deepEqual(claudeWakeAllowedTools({ WHO_CLAUDE_WAKE_ALLOWED_TOOLS: "a, b" }), ["a", "b"]);
  } finally {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    w.cleanup();
  }
});

test("a real wake process that exits before its hook runs: ended, and the message goes back to the project", async (t) => {
  if (process.platform === "win32") {
    t.skip("POSIX shebang stand-in for claude");
    return;
  }
  const w = makeWorld();
  const saved = process.env.WHO_CLAUDE_BIN;
  try {
    const keyA = projectKeyFor(w.projA);
    const record = path.join(w.base, "claude-invocation.txt");
    const fakeClaude = path.join(w.base, "fake-claude");
    fs.writeFileSync(fakeClaude, `#!/bin/sh\npwd > "${record}"\nfor a in "$@"; do printf '%s\\n' "$a" >> "${record}"; done\nexit 1\n`, { mode: 0o755 });
    process.env.WHO_CLAUDE_BIN = fakeClaude;
    seedState(
      w.dataDir,
      [mailbox("proja111", { dispatchMode: "spawn_per_conversation", projects: [{ key: keyA, root: w.projA, name: "repo-a" }] })],
      "proja111",
    );
    const daemon = clientFor(w.dataDir, null);
    const mb = daemon._loadState().mailboxes.proja111;
    const sessionId = await daemon._resolveTargetLocalConversation(mb, peerMessage("m-real-wake"));
    assert.match(sessionId, /^[0-9a-f-]{36}$/);

    const endedMarker = path.join(w.dataDir, "ended-sessions", sessionId);
    const deadline = Date.now() + 5000;
    while (!fs.existsSync(endedMarker) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    assert.ok(fs.existsSync(endedMarker), "the exited wake is marked ended");

    const lines = fs.readFileSync(record, "utf8").trim().split("\n");
    assert.equal(lines[0], w.projA, "ran in the project directory");
    assert.equal(lines[1], "-p");
    assert.deepEqual(lines.slice(3, 5), ["--session-id", sessionId]);

    const bucket = path.join(w.dataDir, "inbox", `${projectBucketId(keyA)}.jsonl`);
    while (!fs.existsSync(bucket) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    assert.match(fs.readFileSync(bucket, "utf8"), /m-real-wake/, "undelivered message requeued for the project");
    assert.equal(fs.existsSync(path.join(w.dataDir, "inbox", `${sessionId}.jsonl`)), false);
  } finally {
    if (saved === undefined) delete process.env.WHO_CLAUDE_BIN;
    else process.env.WHO_CLAUDE_BIN = saved;
    w.cleanup();
  }
});

test("a terminal daemon or CLI finds the Claude Code plugin's mailboxes", () => {
  const fakeHome = makeTmpDir("who-home-");
  // Resolve as a freshly started daemon or CLI would: in a child process with this HOME.
  const env = { PATH: process.env.PATH, HOME: fakeHome, USERPROFILE: fakeHome, WHO_DISABLE_KEYCHAIN: "1" };
  if (process.env.SYSTEMROOT) env.SYSTEMROOT = process.env.SYSTEMROOT;
  const resolveIn = (extra = {}) => {
    const res = spawnSync(process.execPath, [path.join(__dirname, "fixtures", "print-data-dir.mjs"), "claude-code"], {
      encoding: "utf8",
      env: { ...env, ...extra },
    });
    assert.equal(res.status, 0, res.stderr);
    return JSON.parse(res.stdout);
  };
  try {
    const harnessDir = path.join(fakeHome, ".config", "who", "claude-code");
    const pluginData = path.join(fakeHome, ".claude", "plugins", "data", "who-igent-who");
    assert.equal(resolveIn().dataDir, harnessDir, "nothing installed: the harness directory");
    assert.equal(resolveIn().claudePluginDataDir, pluginData);

    fs.mkdirSync(pluginData, { recursive: true });
    fs.writeFileSync(path.join(pluginData, "mailboxes.json"), JSON.stringify({ mailboxes: {} }));
    fs.rmSync(path.join(harnessDir, "mailboxes.json"), { force: true });
    assert.equal(resolveIn().dataDir, pluginData, "the plugin's store is found");

    if (hasPython) {
      const pyDir = spawnSync(
        python,
        [
          "-c",
          "import importlib.util,sys\n" +
            "spec=importlib.util.spec_from_file_location('h', sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n" +
            "print(m.resolve_data_dir(None, 'claude-code'))",
          PY_HOOK,
        ],
        { encoding: "utf8", env },
      );
      assert.equal(pyDir.status, 0, pyDir.stderr);
      assert.equal(pyDir.stdout.trim(), pluginData);
    }

    // A harness directory that already has mailboxes keeps priority, and CLAUDE_CONFIG_DIR is honoured.
    fs.writeFileSync(path.join(harnessDir, "mailboxes.json"), JSON.stringify({ mailboxes: {} }));
    assert.equal(resolveIn().dataDir, harnessDir);
    assert.equal(
      resolveIn({ CLAUDE_CONFIG_DIR: path.join(fakeHome, "alt-claude") }).claudePluginDataDir,
      path.join(fakeHome, "alt-claude", "plugins", "data", "who-igent-who"),
    );
    // Same function in-process, for an explicit environment.
    assert.equal(claudePluginDataDir({ CLAUDE_CONFIG_DIR: path.join(fakeHome, "x") }), path.join(fakeHome, "x", "plugins", "data", "who-igent-who"));
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("CLI `who-mcp project` and the Claude hook manifest", () => {
  const w = makeWorld();
  try {
    seedState(w.dataDir, [mailbox("legacy11")], "legacy11");
    const cli = (...argv) =>
      spawnSync(process.execPath, [path.join(REPO_ROOT, "bin", "who-mcp.mjs"), ...argv, `--data-dir=${w.dataDir}`], {
        encoding: "utf8",
        env: { ...process.env, WHO_HARNESS: "claude-code" },
      });
    const bind = cli("project", "bind", "--code", "a-legacy11", "--project-dir", w.projA);
    assert.equal(bind.status, 0, bind.stderr);
    assert.equal(JSON.parse(bind.stdout).mailbox.code, "a-legacy11");
    const status = cli("project", "status", "--project-dir", w.projA);
    assert.equal(JSON.parse(status.stdout).source, "project");
    const other = cli("project", "status", "--project-dir", w.projB);
    assert.equal(JSON.parse(other.stdout).source, "none");
    const noProject = cli("project", "bind", "--code", "a-legacy11");
    assert.notEqual(noProject.status, 0);
    assert.match(noProject.stderr, /No project context/);

    // Claude Code hooks go through the sh launcher (Bun, else Node, else one quiet notice; no Python).
    const PLUGIN = path.join(REPO_ROOT, "plugins", "claude");
    const hooks = JSON.parse(fs.readFileSync(path.join(PLUGIN, "hooks", "hooks.json"), "utf8"));
    for (const ev of ["SessionStart", "UserPromptSubmit", "Stop", "SessionEnd"]) {
      const cmd = hooks.hooks[ev][0].hooks[0].command;
      assert.equal(cmd, 'sh "${CLAUDE_PLUGIN_ROOT}/hooks/launch.sh" --harness=claude-code', ev);
      assert.ok(fs.existsSync(/^sh "([^"]+)"/.exec(cmd.replace("${CLAUDE_PLUGIN_ROOT}", PLUGIN))[1]), ev);
    }
    const plugin = JSON.parse(fs.readFileSync(path.join(PLUGIN, ".claude-plugin", "plugin.json"), "utf8"));
    assert.deepEqual(plugin.channels, [{ server: "who", displayName: "Who inbox" }]);
    // The server runs on Bun, never reading the project's bunfig.toml or .env.
    const mcp = JSON.parse(fs.readFileSync(path.join(PLUGIN, ".mcp.json"), "utf8"));
    const server = mcp.mcpServers[plugin.channels[0].server];
    assert.ok(server, "the channel binds to the plugin's MCP server");
    assert.equal(server.command, "bun");
    assert.deepEqual(server.args.slice(0, 3), [
      "--no-env-file",
      "--config=${CLAUDE_PLUGIN_ROOT}/bunfig.toml",
      "${CLAUDE_PLUGIN_ROOT}/mcp/server.mjs",
    ]);
    assert.ok(fs.existsSync(path.join(PLUGIN, "bunfig.toml")));
    assert.ok(fs.existsSync(path.join(PLUGIN, "mcp", "server.mjs")));
  } finally {
    w.cleanup();
  }
});
