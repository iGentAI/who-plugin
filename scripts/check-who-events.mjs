// Opt-in, read-only probe of the production remote plugin. No credentials,
// subscriptions, inbox reads or messages are needed for these catalog calls.
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

export function checkCatalog(init, catalog, tools) {
  assert.ok(init.capabilities?.events, "Who must advertise MCP Events at initialization");
  const event = catalog.events.find((e) => e.name === "inbox.message.available");
  assert.ok(event?.delivery.includes("webhook"), "ChatGPT requires webhook delivery");
  const { inputSchema: filter, payloadSchema: payload } = event;
  for (const schema of [filter, payload]) {
    assert.equal(schema.type, "object");
    assert.equal(schema.additionalProperties, false);
    assert.equal(schema.properties.mailbox_code.type, "string");
  }
  assert.deepEqual(filter.required, ["mailbox_code"]);
  assert.deepEqual(Object.keys(filter.properties).sort(), ["mailbox_code", "route", "scope"]);
  assert.equal(filter.properties.route.type, "string");
  const scope = filter.properties.scope;
  assert.equal(scope.type, "string");
  assert.equal(scope.default, "e2ee_only");
  assert.ok(Array.isArray(scope.enum));
  assert.deepEqual([...scope.enum].sort(), ["all_admitted", "e2ee_only"]);
  assert.deepEqual([...payload.required].sort(), ["mailbox_code", "msg_id"]);
  assert.deepEqual(Object.keys(payload.properties).sort(), ["mailbox_code", "msg_id"]);
  assert.equal(payload.properties.msg_id.type, "string");
  for (const name of ["profile", "list_mine", "read", "send", "reply", "discover", "directory_search", "reputation"]) {
    assert.ok(tools.tools.some((tool) => tool.name === "remote_inbox_" + name), "Missing remote tool " + name);
  }
}

async function rpc(method, params = {}) {
  const res = await fetch("https://who.igent.dev/mcp", {
    method: "POST", redirect: "error", signal: AbortSignal.timeout(15000),
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  assert.ok(res.ok, method + " HTTP " + res.status);
  const reply = await res.json();
  assert.ok(reply.result, method + " failed");
  return reply.result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const init = await rpc("initialize", {
    protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "who-package-review", version: "1" },
  });
  checkCatalog(init, await rpc("events/list"), await rpc("tools/list"));
  console.log("Who advertises mailbox-filtered, ID-only webhooks and remote tools. Authenticated delivery was not tested.");
}
