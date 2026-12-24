import { runInboxHook } from "./hook.mjs";

export const CODEX_TOOLS = [
  {
    name: "inbox_codex_hook",
    description: "Internal Codex lifecycle handler. Only invoke from the configured Who hook.",
    inputSchema: {
      type: "object", additionalProperties: false, required: ["event", "session_id"],
      properties: {
        event: { type: "string", enum: ["UserPromptSubmit", "Stop"] },
        session_id: { type: "string" },
        stop_hook_active: { type: "boolean" },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "inbox_mentions",
    description: "Search known Who peer addresses on this device for composer mentions. Selecting an address does not send mail.",
    inputSchema: { type: "object", additionalProperties: false, required: ["query"], properties: { query: { type: "string", maxLength: 128 } } },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "inbox_app_tasks",
    description: "Refresh outgoing request progress for this chat and mailbox without reading message bodies.",
    inputSchema: {
      type: "object", additionalProperties: false, required: ["mailbox_code"],
      properties: { mailbox_code: { type: "string" } },
    },
    _meta: { ui: { visibility: ["app"] } },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

export async function codexTool(client, name, args, tracker) {
  const thread = client._currentCallerConversationId();
  if (name === "inbox_codex_hook") {
    // Verify the hook template against independent request metadata before
    // touching any inbox file. Never accept a prompt, path or caller override.
    if (!thread || args?.session_id !== thread || !["UserPromptSubmit", "Stop"].includes(args.event) ||
        (args.event === "Stop" && typeof args.stop_hook_active !== "boolean")) {
      throw new Error("Invalid Who hook event or missing matching Codex thread.");
    }
    const result = runInboxHook(["--harness=codex", "--data-dir", client.dataDir], JSON.stringify({
      hook_event_name: args.event, session_id: thread, stop_hook_active: args.stop_hook_active === true,
    }));
    return { content: [{ type: "text", text: JSON.stringify(result) }], structuredContent: result };
  }
  if (name === "inbox_mentions") {
    if (typeof args?.query !== "string" || args.query.length > 128) throw new Error("Invalid mention query");
    return { content: [], structuredContent: { items: client.mentionPeers(args.query) } };
  }
  if (name === "inbox_app_tasks") {
    const tasks = await tracker.dashboardTasks(thread, args?.mailbox_code, true);
    return { content: [], structuredContent: { tasks } };
  }
  throw new Error("Unknown Who Codex tool");
}
