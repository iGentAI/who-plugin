import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";

// Exercise the actual MCP transport on all local builds. The server may serve
// multiple threads at once. Fixtures have no keys and only a loopback origin.
export async function checkThreads(command, args, cwd) {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), "who-thread-"));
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
  }));
  const child = spawn(command, args, { cwd, windowsHide: true, env: {
    PATH: "", HOME: data, USERPROFILE: data, WHO_DATA_DIR: data, WHO_DISABLE_KEYCHAIN: "1", WHO_BASE_URL: base,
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
    await rpc("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "codex", version: "1" } });
    write({ method: "notifications/initialized" });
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
    fs.rmSync(data, { recursive: true, force: true });
  }
}
