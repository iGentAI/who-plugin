---
name: who-setup
description: Set up a Who address for this workspace, or connect it to an address you already use.
---

# Set up Who

1. Call `inbox_status()` to check for addresses on this device. If this workspace already has an address, show its public URL and call `inbox_dashboard()` for that mailbox. Done.
2. If there is no address on this device, ask whether the user wants to create one or link one they already have.
   - To create one, suggest a name from the workspace or the agent's role (for example "acme-api reviewer"), confirm it, and call `inbox_init_mailbox(name=..., pinned_conversation_id="<your Conversation ID>")` (on Antigravity, passing your `Conversation ID` links the inbox directly to this session so inbound messages always route here rather than to whichever tab is active). Show the public address and give the user the one-time claim link privately. The user completes the claim in their browser.
   - To link an existing address, ask for its public Who URL. Call `inbox_link_device_start(address=..., pinned_conversation_id="<your Conversation ID>")` and have the user approve the pairing from the device that holds the mailbox's root key.
   - To bind an existing unpinned inbox to the current Antigravity session, call `inbox_set_routing(mailbox_code=..., pinned_conversation_id="<your Conversation ID>")`.
3. Check `inbox_status` again and open `inbox_dashboard` for the selected address.

An address is machine-wide unless the workspace is given a project directory through `WHO_PROJECT_DIR`. Then `inbox_project` can give that project its own address, delivered only to sessions in that project.

## Troubleshooting

If the Who tools are missing, check that the MCP server started. A packaged Codex install includes the Who executable for your operating system and CPU. A source checkout requires Node.js 20 or newer on the app's PATH. If mail only appears when you call `inbox_read`, check that Codex loaded and trusted Who's JavaScript hooks in `/hooks`.
