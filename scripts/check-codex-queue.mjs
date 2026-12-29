// Run explicitly with a local Codex CLI. The real host owns the queue and
// runs the turns. Both the model and the mailbox are local test doubles.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { AgentInboxClient } from "../mcp/lib/client.mjs";
import { resolveCodexBin } from "../mcp/lib/codex-queue.mjs";
import { generateSigningKeypair } from "../mcp/lib/crypto.mjs";

const codex = resolveCodexBin();
assert.ok(path.isAbsolute(codex), "Set WHO_CODEX_BIN to the native Codex executable");
const home = fs.mkdtempSync(path.join(os.tmpdir(), "who-queue-"));
process.env.CODEX_HOME = home;
process.env.WHO_CODEX_BIN = codex;
const turns = [];
let release;
const busy = new Promise(resolve => { release = resolve; });
const provider = http.createServer(async (req, res) => {
  if (req.method !== "POST" || !req.url.endsWith("/responses")) return res.writeHead(404).end();
  let raw = "";
  for await (const part of req) raw += part;
  const { input, model } = JSON.parse(raw);
  const n = turns.push(input.findLast(item => item.role === "user")?.content);
  if (n === 1) await busy;
  const item = { id: `msg_${n}`, type: "message", role: "assistant", status: "completed",
    content: [{ type: "output_text", text: "OK", annotations: [] }] };
  const response = { id: `resp_${n}`, object: "response", status: "completed", model, output: [item],
    usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 } };
  res.writeHead(200, { "Content-Type": "text/event-stream" });
  for (const event of [
    { type: "response.created", response: { ...response, status: "in_progress", output: [] } },
    { type: "response.output_item.added", output_index: 0, item: { ...item, status: "in_progress", content: [] } },
    { type: "response.output_text.delta", output_index: 0, content_index: 0, item_id: item.id, delta: "OK" },
    { type: "response.output_item.done", output_index: 0, item },
    { type: "response.completed", response },
  ]) res.write(`event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
  res.end();
});
await once(provider.listen(0, "127.0.0.1"), "listening");
fs.writeFileSync(path.join(home, "config.toml"), `model = "gpt-5.4"
model_provider = "fixture"
[model_providers.fixture]
name = "Local test"
base_url = "http://127.0.0.1:${provider.address().port}/v1"
wire_api = "responses"
supports_websockets = false
`);
const host = spawn(codex, ["app-server", "--listen", "stdio://"], {
  cwd: home, windowsHide: true, stdio: ["pipe", "pipe", "ignore"],
});
const closed = once(host, "close");
const lines = createInterface({ input: host.stdout });
const pending = new Map();
let id = 0, completed = 0;
lines.on("line", line => {
  const msg = JSON.parse(line);
  if (msg.method === "turn/completed") completed++;
  pending.get(msg.id)?.(msg);
  pending.delete(msg.id);
});
const send = message => host.stdin.write(JSON.stringify(message) + "\n");
const rpc = async (method, params) => {
  const result = new Promise(resolve => pending.set(++id, resolve));
  send({ id, method, params });
  const msg = await Promise.race([result, closed.then(() => { throw new Error("Codex stopped during " + method); })]);
  if (msg.error) throw new Error(msg.error.message);
  return msg.result;
};
const timeout = setTimeout(() => host.kill(), 45000);
const wait = async condition => {
  for (let i = 0; i < 150 && !condition(); i++) await delay(100);
  assert.ok(condition(), "Timed out waiting for Codex");
};
const client = new AgentInboxClient(path.join(home, "who"), {
  harness: "codex", autoConnect: false, useKeychain: false, codexPinnedWake: true,
});
try {
  await rpc("initialize", { clientInfo: { name: "who_fixture", version: "1" }, capabilities: { experimentalApi: true } });
  send({ method: "initialized" });
  const { thread } = await rpc("thread/start", { cwd: home, sandbox: "read-only", approvalPolicy: "never" });
  const threadId = thread.id;
  const list = async () => (await rpc("thread/queue/list", { threadId })).data;
  await rpc("turn/start", { threadId, input: [{ type: "text", text: "original turn" }] });
  await wait(() => turns.length === 1);

  const mb = { code: "testabcd", displayCode: "a-testabcd", harnessType: "codex",
    pinnedConversationId: threadId, dispatchMode: "pinned_session" };
  client._saveState({ defaultCode: mb.code, mailboxes: { [mb.code]: mb } });
  const messages = ["m-reply", "m_ack", "m-decline", "m-unread", "m-edited"].map((id, i) => ({
    id, seq: i + 1, from_code: "a-peerabcd", content_mode: "plaintext", body_text: "fixture", kind: "notice", status: "available",
  }));
  const keys = generateSigningKeypair();
  client._getKeys = () => ({ rootSignPrivKey: keys.privKey });
  client.discover = async () => ({ code: "a-peerabcd" });
  client._signedFetch = async (_mb, method, url, params) => method === "GET" ? { messages }
    : url.endsWith("/ack") ? { status: params.body.status } : { message_id: params.body.msg_id, delivery: "waiting" };
  await client.syncMailbox(mb.code);
  const before = await list();
  assert.equal(before.length, 5);
  const edited = before[4].id;
  await rpc("thread/queue/update", { threadId, queuedSubmissionId: edited, input: [{ type: "text", text: "user edit" }] });
  execFileSync(codex, ["queue", "--thread", threadId, "--message", "user prompt"], { cwd: home, windowsHide: true, timeout: 10000 });
  const user = (await list()).at(-1).id;
  await client.reply({ fromCode: mb.code, replyTo: "m-reply", message: "done", contentMode: "plaintext" });
  await client.ackMessage(mb.code, "m_ack");
  await client.ackMessage(mb.code, "m-decline", "declined");
  await client.ackMessage(mb.code, "m-edited");
  assert.deepEqual((await list()).map(row => row.id), [before[3].id, edited, user]);
  release();
  await wait(() => completed >= 4);
  assert.deepEqual(await list(), []);
  assert.equal(turns.length, 4);
  for (const [i, expected] of ["original turn", "message m-unread ", "user edit", "user prompt"].entries()) {
    assert.ok(JSON.stringify(turns[i]).includes(expected), "Unexpected turn " + i);
  }
  console.log("PASS Only the outstanding wake, edited notice and user prompt ran after the original turn.");
} finally {
  release();
  clearTimeout(timeout);
  client.shutdown();
  host.kill();
  provider.closeAllConnections();
  provider.close();
  await closed;
  fs.rmSync(home, { recursive: true, force: true, maxRetries: 5 });
}
