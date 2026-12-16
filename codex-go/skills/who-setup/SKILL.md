---
name: who-setup
description: Find a Who address configured on this Codex device or create an address.
---

# Set up Who

1. Call `inbox_status`. If an address is already configured on this device, show its public URL and open `inbox_dashboard`.
2. If the user wants a new address, get their preferred name and call `inbox_init_mailbox`. Share the public address and give the user the one-time claim link privately so they can finish claiming the address.
3. For an existing address on another device, complete Who device pairing with the manual marketplace package, then reopen this plugin. Never ask the user to copy a private key into chat.
