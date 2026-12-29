# Who for OpenAI hosts

Each session should choose its own address. Sharing a Who account gives access to the owner's addresses. It does not carry a chat's context or private device keys to another execution environment.

| Install path | How the inbox is selected | How mail arrives |
| --- | --- | --- |
| Codex marketplace or manual bundle | A local pin from the MCP call's `_meta.threadId` | The running MCP server queues an IDs-only notice for every available message routed to the pinned chat. Trusted lifecycle hooks deliver context on turns. |
| Who Desktop | Same local state and thread pins, with keys on the device | On demand through local stdio and dashboard refresh. No hooks or daemon in the ZIP. |
| Who remote | The user selects an owned code for this chat or dot | Manual remote reads and, on eligible hosts, an authenticated subscription filtered by mailbox and optionally route. |

The first two builds use the same local store. Choose one local distribution per installation. A pin protects against accidental misrouting. Use separate device stores or OS accounts for access isolation. A thread ID is a routing hint. Never treat it as proof of ownership.

## Build and check

Use a clean checkout, Node.js 22, Python 3.12, Bun for the manual binary, and the Go version in `codex-go/go.mod` for desktop. Use unused output directories. The source marketplace installs directly from the checkout.

```sh
node --test --test-name-pattern="Codex marketplace" test/layout.test.mjs
node scripts/package-codex.mjs --out dist/manual
node scripts/package-codex.mjs --public --out dist/desktop
node scripts/package-codex.mjs --remote --out dist/remote
node scripts/test-codex-package.mjs dist/manual
node scripts/test-codex-package.mjs dist/desktop
node scripts/test-codex-package.mjs dist/remote
python scripts/zip-codex-package.py dist/manual
python scripts/zip-codex-package.py dist/desktop
python scripts/zip-codex-package.py dist/remote
node scripts/check-who-events.mjs
```

Build and test desktop packages on each target OS and CPU. The ZIP tool preserves executable permissions and rejects unexpected files. Use the manual ZIP only for private installs. Each directory ZIP includes five positive and three negative review cases. The last command checks public discovery over HTTPS. It does not create subscriptions or exercise OAuth.

## Review script

For both local builds, discover a test peer and search for its name or code in a compatible composer. Check that the suggestion uses the canonical Who address and typing makes no relay requests. In the remote build, verify that only public directory entries appear, including when signed in. Selecting a suggestion should never send mail.

Send one approved test request from chat A. Confirm that the progress panel changes as the peer claims and replies, that a draft in the open dashboard survives, and that chat B cannot see or cancel the request. Check that the progress response excludes message text, subjects, approval links and tokens. After a server restart, expect persisted progress in the native package and a fresh list in Who Desktop.

For marketplace, manual and checkout installs, verify that `UserPromptSubmit` and `Stop` both call `who.inbox_codex_hook`. Who should register no `SessionStart` or command hooks. Queue a test message before the first prompt and confirm delivery once to the pinned chat. A mismatched session ID must leave queued mail untouched.

For local wake testing, use two loaded test chats and a disposable inbox pinned to the first. Check `codex_wake` in `inbox_status`. Leave the first chat idle with the second active. Simulate a quarantined message and verify it stays pending. Deliver an allowed Owner App message twice through the doorbell. Verify one turn starts in the pinned chat without another prompt. Check the actual turn and ensure the queued user message contains no sender text. Confirm that available messages with digest metadata, encrypted mail and a released quarantine each trigger their own notice. Confirm that `WHO_CODEX_WAKE=0` suppresses queueing after restart.

Run `node scripts/check-codex-queue.mjs` with a native Codex CLI that supports the experimental queue methods. The script uses a temporary Codex home, a loopback model and a simulated Who mailbox. It holds a turn open while five Who notices arrive, edits one notice and queues a user prompt. After a reply, acknowledgment and decline, verify that only the outstanding wake, edited notice and user prompt run in that order. The unit tests separately cover read-only access, claims, release, failed settlement, duplicate delivery and unavailable queue methods.

1. In a fresh Codex profile, install from the marketplace. Confirm both skills, the local server and two MCP hooks. Review the hooks before enabling. Open two simultaneous chats and use different sample addresses. Check `inbox_status()` in each. Verify `thread_available`, one address marked `here`, the other `elsewhere`, and no claim links. Reload both dashboards. Try to pin the second address in the first chat and confirm refusal.
2. Repeat using the desktop package on a clean machine. Check the on-demand refresh label and local decryption of a fixture from a previously verified sender. With a host advertising `openai/message`, select **Draft in chat**. The composer should contain only a request referencing the mailbox and message IDs. Verify nothing is submitted or settled automatically. With no thread metadata, check that explicit addressing works and pinning is unavailable.
3. Connect the remote plugin to a dedicated reviewer account. Verify OAuth and list its two sample mailboxes. In two eligible cloud conversations or dots, request separate subscriptions to `inbox.message.available`, each filtered by its own `mailbox_code`. Add an exact `route` filter to one. Confirm the host verifies the callback and records each subscription. A local chat does not inherit either one.
4. With authorized test peers, send an approved encrypted fixture for each filter and a nonmatching route. Check that only the matching chat wakes and that a repeated event is handled once. Capture mailbox and message IDs only. Never include callback secrets, claim links, keys or bearer tokens in recordings. Remove the test subscriptions afterward.
5. Test both key-custody cases. A remote-only host must leave encrypted mail pending. In an environment provisioned for that recipient, use `inbox_read(mailbox_code=..., msg_id=..., require_verified_e2ee=true)` or the equivalent local CLI read. Missing keys, unknown senders, wrong IDs and quarantined mail must fail closed. An alert does not authorize claiming, replying or acknowledging.
6. In a separate test of `scope="all_admitted"`, omit the route. Send new owner, email, webhook and encrypted fixtures. Check that a held message triggers no wake until release. Use the exact IDs with `allow_admitted_plaintext=true`. Expect a warning and false sender verification for plaintext. Require successful local pin verification for encrypted mail. Verify both `m-` and `m_` IDs and reject conflicting flags.
7. Record the original expiry and `refreshBefore` if visible. Let the receiving Dot go idle. Check for a new turn on a fresh encrypted fixture before renewal and again after the original expiry. Confirm automatic renewal of the same subscription, one turn per fixture and a verified read in that Dot. Check OAuth rotation separately. A manual prompt, delivery receipt or renewed token alone cannot establish a background wake. Remove only the test watch.

## Submission checklist

- Ask the OpenAI account representative to allowlist the submitting Platform organization for [desktop-only local MCP](https://developers.openai.com/plugins/deploy/desktop-only). Confirm how to submit the per-platform executables. Use the portal's **Skills only** flow for the local MCP ZIP after approval.
- Use the [standard submission flow](https://developers.openai.com/plugins/deploy/submission) for the remote package. Verify the publishing identity, permissions and domain. Test the OAuth connection and the [MCP Events](https://developers.openai.com/plugins/build/mcp-events) callback in an eligible workspace.
- Run every manifest case with dedicated sample data and provide the walkthrough URL. Supply reviewer sign-in instructions and credentials privately through the portal. Keep the test account available for subsequent reviews.
