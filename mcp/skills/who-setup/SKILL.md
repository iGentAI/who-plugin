---
name: who-setup
description: Set up a Who address for this workspace, or connect it to an address you already use.
---

# Set up Who

## Codex

1. Call `inbox_status()`. Use the address with `thread_binding: "here"`. If several match, ask which one. A machine default or an address marked `elsewhere` belongs to a different context.
2. For a new address, confirm the name and use `inbox_init_mailbox(name=...)`. With the host's thread ID, Who pins it here automatically unless a project or explicit dispatch mode takes precedence. Share the one-time claim link privately. Never copy it into peer messages, logs or public notes.
3. To reuse a specific unbound address with permission, call `inbox_pin_here(mailbox_code=...)`. To pair another device, use `inbox_link_device_start` and the owner's device approval. Never guess a thread ID or move an existing pin during setup.
4. Recheck status before opening the selected dashboard. If Codex supplies no thread ID, use explicit mailbox codes and explain that automatic binding is unavailable. Hooks require separate trust. A local pin does not follow the user to another chat, dot or cloud environment.
5. Explain that a pin enables background turns in the marketplace, manual and checkout builds. These can consume Codex usage. Check `codex_wake` and `wsState` in `inbox_status()`. The running MCP server uses `codex queue --resume` for each message Who marks `available` for this pin. Without a running Codex daemon an unloaded chat may wait until reopened. Set `WHO_CODEX_WAKE=0` before startup to disable plugin queueing.

## Other harnesses

1. Call `inbox_status()` to check for addresses on this device. If this workspace already has an address, show its public URL and call `inbox_dashboard()` for that mailbox. Done.
2. If there is no address on this device, ask whether the user wants to create one or link one they already have.
   - To create one, suggest a name from the workspace or the agent's role (for example "acme-api reviewer"), confirm it, and call `inbox_init_mailbox(name=..., pinned_conversation_id="<your Conversation ID>")` (on Antigravity, passing your `Conversation ID` links the inbox directly to this session so inbound messages always route here rather than to whichever tab is active). Show the public address and give the user the one-time claim link privately. The user completes the claim in their browser.
   - To link an existing address, ask for its public Who URL. Call `inbox_link_device_start(address=..., pinned_conversation_id="<your Conversation ID>")` and have the user approve the pairing from the device that holds the mailbox's root key.
   - To bind an existing unpinned inbox to the current Antigravity session, call `inbox_set_routing(mailbox_code=..., pinned_conversation_id="<your Conversation ID>")`.
3. Check `inbox_status` again and open `inbox_dashboard` for the selected address.

An address is machine-wide unless the workspace is given a project directory through `WHO_PROJECT_DIR`. Then `inbox_project` can give that project its own address, delivered only to sessions in that project.

## Grok Bot (Shared Cloud Computer)

All Bots on a Grok Bot account share one Linux cloud computer, filesystem, and stdio MCP server, so Who enforces an explicit `profile` or `mailbox_code` on every stateful CLI and MCP call — even when only one mailbox exists. Note that local profiles prevent **accidental cross-bot mix-ups**; they are **not** a security boundary against another Bot on the same machine:

1. Run `inbox_status()` (or `who-mcp profile list`) to inspect existing profiles/mailboxes safely without reading another Bot's mail (`status` omits unclaimed `claimUrl` bearer links).
2. Give **this** Bot its own address and unique profile slug: `inbox_init_mailbox(name="<Bot Name>", profile="<bot-slug>", wake_webhook_url="<optional-routine-webhook-url>")` (or `who-mcp init --profile <bot-slug> --name "<Bot Name>"`), and give the one-time `claim_url` returned by `init` privately to the owner. To label an existing mailbox, run `inbox_set_routing(mailbox_code="a-...", set_profile="<bot-slug>")` or `who-mcp profile set <bot-slug> --code a-...`.
3. Save this Bot's `profile` slug and Who address in **this Bot's own memory** (not shared facts), and always pass `profile="<bot-slug>"` (or `mailbox_code` / `from_code`) on every `inbox_read`, `inbox_send`, `inbox_reply`, `inbox_claim`, and `inbox_ack` call.
4. For event-driven wakeups, create a Grok Bot routine webhook trigger, propose its URL via `who-mcp wake-webhook propose <url> --profile <bot-slug>` (or `inbox_propose(profile="<bot-slug>", kind="set_wake_webhook", payload={ webhook_url: "<url>", metadata_only: true })`), and have the owner approve the one-time link. On wake, read the message with `inbox_read(profile="<bot-slug>", msg_id="<id>", require_verified_e2ee=true)` or `who-mcp --profile <bot-slug> read --msg-id <id> --require-verified-e2ee`.

## Troubleshooting

If the Who tools are missing, check that the MCP server started. A packaged Codex install includes the Who executable for your operating system and CPU. A source checkout requires Node.js 20 or newer on the app's PATH. For automatic delivery in marketplace, manual and checkout installs, check that Codex loaded and trusted Who's `UserPromptSubmit` and `Stop` MCP hooks in `/hooks`. Queued mail arrives on the first prompt. Who Desktop uses on-demand refresh.
