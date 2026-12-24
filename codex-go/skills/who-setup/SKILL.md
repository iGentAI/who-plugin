---
name: who-setup
description: Find a Who address configured on this Codex device or create an address.
---

# Set up Who

1. Call `inbox_status`. Look for `thread_binding: "here"`. If several match, ask which to use. Never adopt a different chat's mailbox during onboarding.
2. With permission, use `inbox_pin_here(mailbox_code=...)` on an unbound address, or confirm a name and create one with `inbox_init_mailbox`. Share the one-time claim link privately. Verify the binding with `inbox_status` and open the selected `inbox_dashboard`. If the host supplies no thread ID, use explicit mailbox codes and explain that the chat is unbound.
3. For an existing address on another device, complete Who device pairing with the manual marketplace package, then reopen this plugin. Never ask the user to copy a private key into chat.
4. This package refreshes mail on demand. It has no lifecycle hooks or background wake service. Each dot or cloud session needs its own setup.
