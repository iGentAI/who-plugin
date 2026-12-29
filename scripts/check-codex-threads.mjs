import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";

// Exercise the actual MCP transport on all local builds. The server may serve
// multiple threads at once. Fixtures have no keys and only a loopback origin.
export async function checkThreads(command, args, cwd, hooks, { useDefaultStore = false } = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "who-thread-"));
  const data = useDefaultStore ? path.join(home, ".config", "who", "codex") : path.join(home, "data");
  fs.mkdirSync(data, { recursive: true });
  const base = "http://127.0.0.1:9";
  const a = "01912345-0000-7000-8000-000000000001";
  const b = "01912345-0000-7000-8000-000000000002";
  const address = (code) => ({
    code, displayCode: "a-" + code, baseUrl: base, name: code, claimUrl: "hidden-claim",
    routeRules: { review: "existing" }, dispatchMode: "manual_triage",
  });
  const statePath = path.join(data, "mailboxes.json");
  fs.writeFileSync(statePath, JSON.stringify({
    defaultCode: "codex111", mailboxes: { codex111: address("codex111"), codex222: address("codex222") },
    peerPins: {
      "a-test1234": { root_sign_pub_key: "fixture-key", display_name: "Build Reviewer" },
      "a-codex111": { root_sign_pub_key: "self" },
      "../private": { root_sign_pub_key: "malformed" },
    },
  }));
  const child = spawn(command, args, { cwd, windowsHide: true, env: {
    PATH: "", HOME: home, USERPROFILE: home, WHO_DISABLE_KEYCHAIN: "1", WHO_BASE_URL: base,
    ...(useDefaultStore ? {} : { WHO_DATA_DIR: data }),
    ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
  } });
  const closed = once(child, "close");
  const timer = setTimeout(() => child.kill(), 20000);
  const pending = new Map();
  let id = 0;
  child.stderr.resume();
  const lines = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  lines.on("line", (s) => {
    const reply = JSON.parse(s);
    pending.get(reply.id)?.(reply);
    pending.delete(reply.id);
  });
  const write = (body) => child.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...body }) + "\n");
  const rpc = (method, params) => {
    const n = ++id;
    const response = new Promise((resolve) => pending.set(n, resolve));
    write({ method, params, id: n });
    return Promise.race([response, closed.then(() => { throw new Error("Who exited during " + method); })]);
  };
  const call = (threadId, name, input = {}) => rpc("tools/call", {
    _meta: { threadId, sessionId: a, "com.google.antigravity/conversationId": a }, name, arguments: input,
  });
  const ok = (reply) => {
    assert.ok(reply.result && !reply.result.isError, JSON.stringify(reply));
    assert.doesNotMatch(JSON.stringify(reply), /hidden-claim/);
    return reply.result.structuredContent ?? JSON.parse(reply.result.content[0].text);
  };
  const refused = (reply) => assert.ok(reply.error || reply.result?.isError, JSON.stringify(reply));
  try {
    const init = await rpc("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "codex", version: "1" } });
    write({ method: "notifications/initialized" });
    assert.equal(init.result.capabilities.extensions["openai/mentions"].searchTool, "inbox_mentions");
    // A portable host may omit WHO_DATA_DIR. Check the actual store before
    // running any hook or pin operation, even in a disposable profile.
    const fresh = ok(await call(a, "inbox_status"));
    if (hooks) assert.equal(fs.realpathSync(fresh.dataDir), fs.realpathSync(data));
    assert.deepEqual(fresh.mailboxes.map((m) => m.code).sort(), ["codex111", "codex222"]);
    for (const query of ["", "review", "@a-test"]) {
      const mentions = ok(await call(a, "inbox_mentions", { query }));
      assert.deepEqual(mentions.items, [{ type: "resource_link", name: "Build Reviewer (a-test1234)", uri: base + "/test1234" }]);
    }
    assert.deepEqual(ok(await call(a, "inbox_mentions", { query: "fixture-key" })).items, []);
    assert.equal(Boolean(hooks), args.includes("--harness=codex"));
    const pin = (thread, mailbox_code) => call(thread, "inbox_pin_here", { mailbox_code });
    refused(await pin(undefined, "a-codex111"));
    refused(await pin("not-a-thread", "a-codex111"));
    const empty = ok(await call(a, "inbox_dashboard"));
    assert.deepEqual(empty.mailboxes, []);
    assert.deepEqual(empty.pin_candidates.map((m) => m.code).sort(), ["a-codex111", "a-codex222"]);
    ok(await pin(a, "a-codex111"));
    ok(await pin(a, "a-codex111"));
    refused(await pin(b, "a-codex111"));
    ok(await pin(b, "a-codex222"));
    if (hooks) {
      // Use the same running server for both chats, without a startup hook
      // or a separate CLI process. Seed queued mail before either first prompt.
      assert.deepEqual(Object.keys(hooks).sort(), ["Stop", "UserPromptSubmit"]);
      for (const event of Object.keys(hooks)) {
        const input = { event, session_id: "${session_id}" };
        if (event === "Stop") input.stop_hook_active = "${stop_hook_active}";
        assert.deepEqual(hooks[event], [{ hooks: [{ type: "mcp_tool", server: "who", tool: "inbox_codex_hook", input, timeout: 10 }] }]);
      }
      const hook = async (thread, event, active = false) => {
        const def = hooks[event][0].hooks[0];
        const reply = await call(thread, def.tool, {
          event, session_id: thread, ...(event === "Stop" ? { stop_hook_active: active } : {}),
        });
        const result = ok(reply);
        assert.deepEqual(JSON.parse(reply.result.content[0].text), result);
        return result;
      };
      const inbox = path.join(data, "inbox");
      fs.mkdirSync(inbox, { recursive: true });
      for (const [id, code] of [[a, "codex111"], [b, "codex222"]]) {
        const record = {
          id: "evt-" + code, mailboxCode: "a-" + code, createdAt: new Date().toISOString(),
          message: { id: "m-" + code, kind: "notice", status: "available", body_text: "For " + code, depth: 2 },
        };
        fs.writeFileSync(path.join(inbox, id + ".jsonl"), JSON.stringify(record) + "\n");
      }
      refused(await call(a, "inbox_codex_hook", { session_id: b, event: "UserPromptSubmit" }));
      refused(await call(undefined, "inbox_codex_hook", { session_id: a, event: "Stop", stop_hook_active: false }));
      refused(await call(a, "inbox_codex_hook", { session_id: a, event: "SessionStart" }));
      const first = await hook(a, "UserPromptSubmit");
      assert.ok(first.hookSpecificOutput.additionalContext.includes("For codex111"));
      assert.doesNotMatch(first.hookSpecificOutput.additionalContext, /codex222/);
      const context = JSON.parse(fs.readFileSync(path.join(data, "turn-context", a + ".json"), "utf8"));
      assert.equal(context.triggerMsgId, "m-codex111");
      assert.equal(context.triggerDepth, 2);
      assert.deepEqual(await hook(a, "UserPromptSubmit"), {});
      assert.deepEqual(await hook(a, "Stop"), {});
      const stop = await hook(b, "Stop");
      assert.equal(stop.decision, "block");
      assert.doesNotMatch(stop.reason, /codex111|codex222/);
      assert.deepEqual(await hook(b, "Stop", true), {});
      const second = await hook(b, "UserPromptSubmit");
      assert.ok(second.hookSpecificOutput.additionalContext.includes("For codex222"));
      assert.doesNotMatch(second.hookSpecificOutput.additionalContext, /codex111/);
      assert.deepEqual(await hook(b, "Stop"), {});
    }
    const [one, two] = await Promise.all([call(a, "inbox_status"), call(b, "inbox_status")]);
    for (const [reply, code] of [[one, "codex111"], [two, "codex222"]]) {
      const list = ok(reply).mailboxes;
      assert.equal(ok(reply).thread_available, true);
      assert.deepEqual(list.filter((m) => m.isActive && m.thread_binding === "here").map((m) => m.code), [code]);
      assert.equal(list.filter((m) => m.thread_binding === "elsewhere").length, 1);
    }
    for (const [thread, codes] of [[a, ["codex111"]], [b, ["codex222"]], [undefined, []], ["bad", []]]) {
      const snapshot = ok(await call(thread, "inbox_dashboard"));
      assert.deepEqual(snapshot.mailboxes.map((m) => m.short_code), codes);
    }
    const focused = ok(await call(a, "inbox_dashboard", { mailbox_code: "a-codex222" }));
    assert.equal(focused.focus_code, "a-codex222");
    assert.equal(focused.mailboxes[0].thread_binding, "elsewhere");
    refused(await call(a, "inbox_read", { msg_id: "m-test", require_verified_e2ee: true }));
    refused(await call(a, "inbox_read", { msg_id: "m_owner", allow_admitted_plaintext: true }));
    refused(await call(a, "inbox_read", { mailbox_code: "a-codex111", allow_admitted_plaintext: true }));
    const state = JSON.parse(fs.readFileSync(statePath, "utf8"));
    assert.equal(state.defaultCode, "codex111");
    assert.equal(state.mailboxes.codex111.routeRules.review, "existing");
    assert.equal(state.mailboxes.codex111.pinnedConversationId, a);
    assert.equal(state.mailboxes.codex222.pinnedConversationId, b);
  } finally {
    clearTimeout(timer);
    child.stdin.end();
    child.kill();
    await closed;
    fs.rmSync(home, { recursive: true, force: true });
  }
}
