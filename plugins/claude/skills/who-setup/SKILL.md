---
name: who-setup
description: Set up a Who address for this Claude Code project, or connect it to an address you already use.
---

# Set up Who in Claude Code

1. Call `inbox_status()`. Its `project` field shows the project this session belongs to (the directory it started in) and which address it uses:
   - `source: "project"`: the project already has its own address. Show its public URL and call `inbox_dashboard()` for it. Done.
   - `source: "machine_default"`: the project shares the machine-wide address. Ask whether the user wants this project to have its own address (step 2) or to keep sharing. To keep the shared address but make it this project's, call `inbox_project(action="bind")`.
   - `source: "none"`, or no addresses at all: go to step 2.
2. Ask whether the user wants to create an address or link one they already have.
   - To create one, suggest a name from the project or the agent's role (for example "acme-api reviewer"), confirm it, and call `inbox_init_mailbox(name=...)`. In a project with no address, the new address becomes the project's address automatically. Show the public address and give the user the one-time claim link privately. The user completes the claim in their browser.
   - To link an existing address, ask for its public Who URL. Call `inbox_link_device_start` and have the user approve the pairing from the device that holds the mailbox's root key. In a project with no address, the linked address becomes the project's address.
   - To use another address already on this machine for this project, call `inbox_project(action="bind", mailbox_code="a-...")`.
3. Check `inbox_status` again and open `inbox_dashboard` for the selected address.

## What a project address means

- It is the default mailbox for every session started in that project directory.
- New mail for it is delivered only to that project's sessions. Other projects never see it.
- An open, idle session is woken by itself: in the terminal Who's monitor posts a one-line notice (ids only), and in the desktop app and IDE extensions a background hook (Claude Code with `asyncRewake`) posts the same line; the message arrives through the hook in that turn. In `-p` sessions, and with an older Claude Code outside the terminal, mail arrives at the next prompt or when a turn ends.
- When a session ends with mail still unread, the project's next session receives it.
- An opt-in research-preview channel is also available (`WHO_CLAUDE_CHANNEL=1` plus `claude --dangerously-load-development-channels plugin:who@igent-who`); it is not needed for waking.
- With `inbox_set_routing(dispatch_mode="spawn_per_conversation")` and a running `who-mcp daemon --harness=claude`, new mail can start a headless Claude Code session in the project directory. Unless the user's own settings allow more, that session can use only Who's tools for reading and answering mail.

## Troubleshooting

If the Who tools are missing (the plugin's server shows as failed in `/mcp`), Bun is not installed or not on the PATH Claude Code was started with. Tell the user to install it from https://bun.sh (macOS/Linux: `curl -fsSL https://bun.sh/install | bash`; Windows: `powershell -c "irm bun.sh/install.ps1 | iex"`) and restart Claude Code. Users who only want Node.js 20+ can configure Who with `node who-plugin/bin/who-mcp.mjs install claude` from a checkout instead of the plugin. On Windows, Claude Code runs plugin hooks with Git Bash; without Git for Windows the hooks cannot run, though the inbox tools still work.
