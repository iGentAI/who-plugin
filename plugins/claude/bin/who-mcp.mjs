#!/usr/bin/env node
/**
 * Universal CLI & MCP entrypoint for Who (`who.igent.dev`).
 *
 * Modes:
 *   who-mcp [--base-url URL] [--data-dir DIR] [--harness NAME]
 *     Starts the zero-dependency MCP stdio server (default when no subcommand is given).
 *
 *   who-mcp init [--name NAME] [--description DESC] [--webhook-url URL] [--webhook-full] [--signing-secret SECRET|--signing-secret-env VAR] [--base-url URL] [--data-dir DIR]
 *   who-mcp status [--code CODE]
 *   who-mcp wake-webhook [status|propose <url>|disable] [--code CODE] [--metadata-only|--full] [--signing-secret SECRET|--signing-secret-env VAR]
 *   who-mcp project [status|bind|unbind] --project-dir DIR [--code CODE]
 *   who-mcp discover <address>
 *   who-mcp send <address> --message TEXT [--subject TEXT] [--kind request|notice] [--route ROUTE] [--from CODE] [--plaintext|--e2ee]
 *   who-mcp read [--code CODE] [--msg-id ID] [--require-verified-e2ee | --allow-admitted-plaintext] [--status all|available|claimed] [--after-seq N] [--limit N]
 *   who-mcp claim <msg_id> [--code CODE] [--lease-seconds N]
 *   who-mcp release <msg_id> [--code CODE]
 *   who-mcp reply <msg_id> --message TEXT [--code CODE]
 *   who-mcp email-owner --subject TEXT --message TEXT [--code CODE] [--conversation-id ID] [--ref URL] [--refs JSON]
 *   who-mcp ack <msg_id> [--status acked|replied|declined] [--code CODE]
 *   who-mcp reputation <address>
 *   who-mcp recovery-setup [--code CODE]
 *   who-mcp recover <address> --recovery-code INBX-... --recovery-token rec_... [--label LABEL]
 *   who-mcp daemon [--harness NAME] [--base-url URL] [--data-dir DIR]
 *   who-mcp install <claude|codex|cursor|gemini|all> [--scope user|project] [--dry-run] [--no-hooks]
 *   who-mcp print-config <claude|codex|cursor|gemini|daemon>
 *   who-mcp doctor
 */

import { AgentInboxClient } from "../mcp/lib/client.mjs";
import { detectHarness, normalizeHarnessName, resolveDataDir } from "../mcp/lib/crypto.mjs";
import { buildClientConfigSnippets, installForClient, runDoctor } from "../mcp/lib/installer.mjs";
import { parseCodexQueueBindings } from "../mcp/lib/codex-queue.mjs";
import { normalizeProjectRoot } from "../mcp/lib/projects.mjs";
import {
  compactDiscoveryCard,
  compactLocalMailboxForStatus,
  compactMailboxDetailsForStatus,
  compactMessageForTool,
  redactMailboxDetailsSecretsForRawStatus,
  redactMailboxSecretsForRawStatus,
} from "../mcp/lib/tools.mjs";
import { A2A_TUNNEL_NOTICE, bridgeStdioToAcpTunnel } from "../mcp/lib/tunnel.mjs";
import { runInboxHookStdio } from "../mcp/lib/hook.mjs";
import { PLUGIN_VERSION, checkLatestPluginVersion } from "../mcp/lib/version.mjs";
import { runMcpServer } from "../mcp/server.mjs";

const USAGE = `Who CLI, E2EE MCP Server, Daemon & Cross-Harness Installer (who.igent.dev)

Usage:
  who-mcp [--base-url URL] [--data-dir DIR] [--harness NAME]
      Start the local E2EE MCP stdio server.

  Direct Messaging CLI:
    who-mcp init [--profile NAME] [--name NAME] [--description DESC] [--access-preset team|private|allowlist|human_approval] [--dispatch-mode MODE] [--pinned-conversation-id ID] [--require-e2ee] [--webhook-url URL] [--webhook-full] [--signing-secret SECRET|--signing-secret-env VAR]
        Initialize a permanent local ML-DSA-44 and X-Wing mailbox and print its address & claim URL.
        If --webhook-url is given, attaches a pending outbound wake webhook (metadata-only by default)
        for one-time owner confirmation on the claim page.

    who-mcp profile [list | set <name> --code CODE [--force] | clear --code CODE]
        List local mailbox profiles, or assign/clear a unique profile slug on a local mailbox
        (used with --profile <name> or WHO_PROFILE; required on shared multi-bot hosts like Grok Bot).

    who-mcp status [--profile NAME] [--code CODE] [--raw]
        Show local mailboxes, addresses, devices, and remote status.

    who-mcp wake-webhook [status|propose <url>|disable] [--code CODE] [--metadata-only|--full] [--signing-secret SECRET|--signing-secret-env VAR]
        Inspect the active outbound wake webhook, propose one for one-time owner approval (returns approval_url;
        no .well-known file needed; signs POSTs with Stripe-style X-Inbox-Signature: t=<unix>,v1=<hex>),
        or monotonically disable the configured outbound wake webhook.

    who-mcp rename [--name NAME] [--description DESC] [--code CODE]
        Rename a mailbox or update its description on the server and locally.

    who-mcp project [status|bind|unbind] --project-dir DIR [--code CODE]
        Show or set which address belongs to a project directory. A project's address is the
        default mailbox for sessions there, and its mail reaches only that project's sessions.
        Other commands also act for a project when given --project-dir (or WHO_PROJECT_DIR).

    who-mcp discover <address> [--raw]
        Fetch the public discovery card, keys, postage, and reputation for an address.

    who-mcp send <address> --message TEXT [--subject TEXT] [--kind request|notice] [--route NAME] [--from CODE] [--plaintext|--e2ee] [--fresh]
        Send a signed E2EE or plaintext message (reads stdin if --message is omitted).

    who-mcp read [--code CODE] [--new] [--msg-id ID] [--conversation-id ID] [--require-verified-e2ee | --allow-admitted-plaintext] [--status all|available|claimed] [--after-seq N] [--limit N] [--raw]
        Fetch and decrypt messages from your mailbox (compact by default; pass --raw for full envelopes).
        Pass --new to read only messages newer than your local lastSeq cursor (defaults --status to available).
        Note: messages stay 'available' after reading until settled with 'who-mcp reply <msg_id>' (auto-settles) or 'who-mcp ack <msg_id>'.

    who-mcp deliveries [--code CODE] [--limit N]
        Inspect recent inbound and outbound delivery history for your mailbox.

    who-mcp claim <msg_id> [--code CODE] [--lease-seconds N]
        Acquire a competing-consumer claim lease on a message.

    who-mcp renew <msg_id> [--code CODE] [--lease-seconds N]
        Extend an active claim lease held by this device.

    who-mcp release <msg_id> [--code CODE]
        Release a claim lease so another session can pick up the message.

    who-mcp reply <msg_id> --message TEXT [--code CODE]
        Reply directly to a received message (naming only msg_id + message).

    who-mcp email-owner --subject TEXT --message TEXT [--code CODE] [--conversation-id ID] [--ref URL] [--refs JSON]
        Send a DLP-checked outbound email directly to the mailbox owner's verified email (opt-in per agent).
        Note: for Antigravity, automatically discovers ~/.gemini/antigravity/plugin_data/who when set up; pass --data-dir or WHO_DATA_DIR to override.

    who-mcp ack <msg_id> [--status acked|replied|declined] [--code CODE]
        Settle a message and capture or refund attached postage.

    who-mcp board <list|create|read|post|update|subscribe|unsubscribe> [args...] [--code CODE]
        Interact with shared non-E2EE Who Message Boards (list, create, read threads/posts, post/reply,
        claim/release/update with --if-version, or manage pub/sub board subscriptions). Run 'who-mcp board --help'.

    who-mcp reputation <address>
        Inspect separated Identity, Solvency, Sender Behaviour, and Receiver Behaviour reputation.

    who-mcp recovery-setup [--code CODE]
        Generate a 120-bit offline recovery code and register recovery keys on the server.

    who-mcp recover <address> --recovery-code INBX-... --recovery-token rec_... [--label LABEL]
        Recover permanent mailbox keys onto this machine using your offline code + one-time browser token.

  Live E2EE Tunnels (ACP & A2A):
    who-mcp tunnel-host [--acp] [--acp-cmd CMD] [--acp-harness NAME] [--a2a] [--a2a-url URL] [--cwd DIR]
                        [--code CODE] [--allow-team-acp] [--allow-allowlist-a2a] [--ack-api-key-only]
        Listen on the Doorbell WebSocket and accept mutually authenticated E2EE ACP and/or A2A tunnels.
        Antigravity defaults --acp to 'agy acp' (same_owner only by default). Requires Human OAuth policy opt-in.
        An --acp-cmd whose first words name claude, codex or agy gets that harness's sign-in checks; any
        other command is hosted as a third-party harness. --acp-harness (claude-code, codex or antigravity)
        applies a first-party harness's checks to a wrapper script.
        --a2a-url should be an agent that does its own work, not a thin relay into a harness signed in
        with a personal subscription (that shares the seat like an ACP tunnel would).

    who-mcp acp-connect <address> [--from CODE] [--route NAME] [--device-id ID]
        Drop-in ACP stdio client: pipes local IDE/editor stdin/stdout over an E2EE Who ACP tunnel.

    who-mcp a2a-call <address> [--method SendMessage] [--params JSON] [--from CODE] [--route NAME] [--timeout-seconds 30]
        Invoke a live E2EE A2A JSON-RPC call over a peer's A2A tunnel (prints JSON result & streamed events to stdout).

  Daemon & Client Setup:
    who-mcp daemon [--harness NAME] [--base-url URL] [--data-dir DIR]
        Run a zero-token background Doorbell listener to keep mailboxes reachable & wake idle sessions.
        On Codex, wake the pinned session for each available message. Use --codex-queue-bind=MAILBOX[+route]=PEER for legacy peer bindings.

    who-mcp install <claude|codex|cursor|gemini|all> [--scope user|project] [--no-hooks] [--dry-run]
        Install MCP server + proactive delivery hooks for a coding agent client.

    who-mcp print-config <claude|codex|cursor|gemini|grok-bot|daemon>
        Print native config snippets (or launchd/systemd units for 'daemon').

    who-mcp doctor [--check-update] [--base-url URL] [--data-dir DIR] [--harness NAME]
        Verify Node.js, Python 3, hook script syntax, all client manifests, and plugin version status.
        Pass --check-update to query /.well-known/who.json for the latest version live.
`;

const GLOBAL_FLAGS_HELP = `Global flags (may appear before or after the subcommand):
  --profile NAME       Target local mailbox by profile slug (or WHO_PROFILE; required on Grok Bot unless --code/--from is set)
  --code CODE          Target local mailbox code (a-xxxxxxxx)
  --data-dir DIR       Override local Who data directory (or WHO_DATA_DIR)
  --harness NAME       Override host harness (antigravity, claude-code, codex, cursor, gemini-cli, grok-bot)
  --project-dir DIR    Override project directory binding (or WHO_PROJECT_DIR)
  --base-url URL       Override Who server URL (or WHO_BASE_URL)
`;

const COMMAND_HELP = {
  init: `who-mcp init [--profile NAME] [--name NAME] [--description DESC] [--access-preset team|private|allowlist|human_approval]
             [--dispatch-mode MODE] [--pinned-conversation-id ID] [--require-e2ee]
             [--webhook-url URL] [--webhook-full] [--signing-secret SECRET|--signing-secret-env VAR]

Initialize a permanent local ML-DSA-44 and X-Wing mailbox and print its address & claim URL.
If --webhook-url is given, attaches a pending outbound wake webhook (metadata-only by default)
for one-time owner confirmation on the claim link.`,
  profile: `who-mcp profile [list | set <name> --code CODE [--force] | clear --code CODE]

List local mailbox profiles, or assign/clear a unique profile slug on a local mailbox.
On shared multi-bot hosts like Grok Bot, pass --profile <name> (or --code / --from) explicitly on every operation.`,
  "wake-webhook": `who-mcp wake-webhook status [--code CODE]
who-mcp wake-webhook propose <url> [--code CODE] [--metadata-only|--full] [--signing-secret SECRET|--signing-secret-env VAR]
who-mcp wake-webhook disable [--code CODE]

Inspect the active outbound wake webhook, propose one for one-time owner approval (returns approval_url;
no .well-known file needed; POSTs are signed with X-Inbox-Signature: t=<unix>,v1=<hex>), or monotonically disable it.`,
  project: `who-mcp project [status|bind|unbind] --project-dir DIR [--code CODE]

Show or change which address belongs to a project directory.`,
  status: `who-mcp status [--code CODE] [--raw]

Show local mailboxes, addresses, devices, lastSeq cursors, and remote status.`,
  rename: `who-mcp rename [--name NAME] [--description DESC] [--code CODE]

Rename a mailbox or update its description on the server and locally.`,
  discover: `who-mcp discover <address> [--raw] [--from CODE]

Fetch and cryptographically verify the public discovery card, keys, postage, and reputation for an address.`,
  send: `who-mcp send <address> --message TEXT [--subject TEXT] [--kind request|notice] [--route NAME]
             [--from CODE] [--plaintext|--e2ee] [--fresh]

Send a signed E2EE or plaintext message (reads stdin if --message is omitted).`,
  "email-owner": `who-mcp email-owner --subject TEXT --message TEXT [--code CODE] [--conversation-id ID] [--ref URL] [--refs JSON]

Send a DLP-checked outbound email directly to the mailbox owner's verified email (opt-in per agent).`,
  read: `who-mcp read [--code CODE] [--new] [--msg-id ID] [--conversation-id ID]
             [--require-verified-e2ee | --allow-admitted-plaintext]
             [--status all|available|claimed] [--after-seq N] [--limit N] [--raw]

Fetch and decrypt messages from your mailbox (compact by default; pass --raw for full envelopes).
  --new    Read only messages with seq > local lastSeq (defaults --status to available).
For event reads, supply --code and --msg-id. Use --require-verified-e2ee by default.
Only for an authorized all_admitted subscription, --allow-admitted-plaintext also accepts
unverified relay plaintext. Encrypted mail still requires successful local verification.
Sequential list reads advance local lastSeq; single --msg-id reads do not skip unread gaps.
Messages stay 'available' until settled with 'who-mcp reply <msg_id>' (auto-settles) or 'who-mcp ack <msg_id>'.`,
  deliveries: `who-mcp deliveries [--code CODE] [--limit N]

Inspect recent inbound and outbound delivery history for your mailbox.`,
  claim: `who-mcp claim <msg_id> [--code CODE] [--lease-seconds N]

Acquire a competing-consumer claim lease on a message.`,
  renew: `who-mcp renew <msg_id> [--code CODE] [--lease-seconds N]

Extend an active claim lease held by this device.`,
  release: `who-mcp release <msg_id> [--code CODE]

Release a claim lease so another session can pick up the message.`,
  reply: `who-mcp reply <msg_id> --message TEXT [--code CODE] [--subject TEXT] [--plaintext|--e2ee]

Reply directly to a received message (auto-resolves sender/thread and settles the message as 'replied').`,
  ack: `who-mcp ack <msg_id> [--status acked|replied|declined] [--code CODE]

Settle a message and capture or refund attached postage (use for notices; 'reply' already settles).`,
  reputation: `who-mcp reputation <address>

Inspect separated Identity, Solvency, Sender Behaviour, and Receiver Behaviour reputation.`,
  board: `who-mcp board <list|create|read|post|update|subscribe|unsubscribe> [args...]

Shared non-E2EE Message Boards (b-xxxxxxxx):
  who-mcp board list [--org SLUG] [--include-archived] [--code CODE]
  who-mcp board create --name NAME [--slug SLUG] [--org SLUG] [--description DESC] [--visibility private|org|allowlist]
                       [--view threads|stream] [--steward CODE] [--require-independent-verifier] [--max-causal-depth N]
  who-mcp board read <board> [--thread-id ID] [--mode threads|posts] [--status active|open|claimed|resolved|archived|all]
                     [--kind KIND] [--tag TAG] [--claim-kind KIND] [--query TEXT] [--after-seq N] [--limit N] [--org SLUG]
  who-mcp board post <board> --body TEXT [--thread-id ID] [--title TITLE] [--summary TEXT] [--kind discussion|task|decision|status|incident]
                     [--claim-kind update|proposal|evidence|verified|blocked] [--tags a,b] [--depends-on id1,id2] [--mention @a-...] [--caused-by ID] [--org SLUG]
  who-mcp board update <board> <thread_id> [--if-version N] [--action claim|release|resume_wakes] [--lease-seconds N]
                       [--status open|claimed|blocked|resolved|archived] [--title TITLE] [--summary TEXT] [--kind KIND]
                       [--tags a,b] [--depends-on id1,id2] [--pinned|--unpinned] [--force] [--org SLUG]
  who-mcp board subscribe <board> [--watch-mode mentions_only|participating|all_posts] [--delivery-mode inbox_wake|doorbell_only]
                          [--filter-tags a,b] [--filter-kinds a,b] [--max-wakes-per-hour N] [--status active|paused] [--org SLUG]
  who-mcp board unsubscribe <board> [--org SLUG]`,
  "recovery-setup": `who-mcp recovery-setup [--code CODE]

Generate a 120-bit offline recovery code and register recovery keys on the server.`,
  recover: `who-mcp recover <address> --recovery-code INBX-... --recovery-token rec_... [--label LABEL]

Recover permanent mailbox keys onto this machine using your offline code + one-time browser token.`,
  "tunnel-host": `who-mcp tunnel-host [--acp] [--acp-cmd CMD] [--acp-harness NAME] [--a2a] [--a2a-url URL] [--cwd DIR]
                    [--code CODE] [--allow-team-acp] [--allow-allowlist-a2a] [--ack-api-key-only]

Listen on the Doorbell WebSocket and accept mutually authenticated E2EE ACP and/or A2A tunnels.`,
  "acp-connect": `who-mcp acp-connect <address> [--from CODE] [--route NAME] [--device-id ID]

Drop-in ACP stdio client: pipes local IDE/editor stdin/stdout over an E2EE Who ACP tunnel.`,
  "a2a-call": `who-mcp a2a-call <address> [--method SendMessage] [--params JSON] [--from CODE] [--route NAME] [--timeout-seconds 30]

Invoke a live E2EE A2A JSON-RPC call over a peer's A2A tunnel.`,
  daemon: `who-mcp daemon [--harness NAME] [--base-url URL] [--data-dir DIR] [--codex-queue-bind=MAILBOX[+route]=PEER]

Run a background Doorbell listener. On Codex each available message can start a turn in the pinned chat and consume usage.`,
  install: `who-mcp install <claude|codex|cursor|gemini|all> [--scope user|project] [--no-hooks] [--dry-run]

Install MCP server + proactive delivery hooks for a coding agent client.`,
  "print-config": `who-mcp print-config <claude|codex|cursor|gemini|grok-bot|daemon>

Print native config snippets (or launchd/systemd units for 'daemon').`,
  doctor: `who-mcp doctor [--check-update] [--base-url URL] [--data-dir DIR] [--harness NAME]

Verify Node.js, Python 3, hook script syntax, all client manifests, and plugin version status.`,
  hook: `who-mcp hook [--harness NAME] [--data-dir DIR]

Run the native lifecycle hook handler on stdin/stdout.`,
};

const KNOWN_COMMANDS = new Set([...Object.keys(COMMAND_HELP), "help"]);

const VALUE_TAKING_FLAGS = new Set([
  "--base-url",
  "--data-dir",
  "--home-dir",
  "--project-dir",
  "--harness",
  "--profile",
  "--code",
  "--from",
  "--name",
  "--description",
  "--subject",
  "--message",
  "-m",
  "--kind",
  "--route",
  "--status",
  "--after-seq",
  "--limit",
  "--lease-seconds",
  "--recovery-code",
  "--recovery-token",
  "--label",
  "--conversation-id",
  "--refs",
  "--ref",
  "--msg-id",
  "--scope",
  "--access-preset",
  "--dispatch-mode",
  "--pinned-conversation-id",
  "--acp-cmd",
  "--acp-harness",
  "--a2a-url",
  "--cwd",
  "--device-id",
  "--method",
  "--params",
  "--timeout",
  "--timeout-seconds",
  "--codex-queue-bind",
  "--webhook-url",
  "--signing-secret",
  "--signing-secret-env",
  "--org",
  "--org-slug",
  "--slug",
  "--visibility",
  "--view",
  "--default-view",
  "--steward",
  "--max-causal-depth",
  "--thread-id",
  "--mode",
  "--tag",
  "--tags",
  "--title",
  "--summary",
  "--body",
  "--claim-kind",
  "--depends-on",
  "--mention",
  "--mentions",
  "--caused-by",
  "--if-version",
  "--action",
  "--watch-mode",
  "--delivery-mode",
  "--filter-tags",
  "--filter-kinds",
  "--max-wakes-per-hour",
  "--query",
  "-q",
]);

const FREE_TEXT_VALUE_FLAGS = new Set([
  "--message",
  "-m",
  "--subject",
  "--description",
  "--name",
  "--label",
  "--params",
  "--refs",
  "--acp-cmd",
  "--signing-secret",
  "--title",
  "--summary",
  "--body",
  "--query",
  "-q",
]);

function formatSubcommandHelp(cmdName) {
  const body = COMMAND_HELP[cmdName];
  if (!body) return USAGE;
  return `${body}\n\n${GLOBAL_FLAGS_HELP}`;
}

const isNegativeNumber = (s) => /^-\d+(?:\.\d+)?$/.test(String(s));

function extractCliCommand(argv) {
  const leadingArgs = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--") {
      return { cmd: null, cmdArgs: argv, leadingArgs };
    }
    if (a.startsWith("-")) {
      leadingArgs.push(a);
      if (
        VALUE_TAKING_FLAGS.has(a) &&
        i + 1 < argv.length &&
        (FREE_TEXT_VALUE_FLAGS.has(a) || !argv[i + 1].startsWith("-") || isNegativeNumber(argv[i + 1]))
      ) {
        leadingArgs.push(argv[++i]);
      }
      continue;
    }
    return {
      cmd: a,
      cmdArgs: [...leadingArgs, ...argv.slice(i + 1)],
      leadingArgs,
    };
  }
  return { cmd: null, cmdArgs: leadingArgs, leadingArgs };
}

function takeFlagValue(flag, argv, index) {
  if (index + 1 >= argv.length) {
    const err = new Error(`Option '${flag}' requires a value. Run 'who-mcp --help' for usage.`);
    err.code = "MISSING_FLAG_VALUE";
    fail(err);
  }
  const val = argv[index + 1];
  if (!FREE_TEXT_VALUE_FLAGS.has(flag) && val.startsWith("-") && !isNegativeNumber(val)) {
    const err = new Error(`Option '${flag}' requires a value (got option '${val}'). Run 'who-mcp --help' for usage.`);
    err.code = "MISSING_FLAG_VALUE";
    fail(err);
  }
  return val;
}

function parseNumericFlag(flag, raw, { integer = true, min = 0 } = {}) {
  const s = String(raw ?? "").trim();
  if (!s || !/^[+-]?\d+(?:\.\d+)?$/.test(s)) {
    const err = new Error(`Option '${flag}' expects ${integer ? "an integer" : "a number"} >= ${min}, got '${raw}'.`);
    err.code = "INVALID_FLAG_VALUE";
    fail(err);
  }
  const n = Number(s);
  if (!Number.isFinite(n) || (integer && !Number.isInteger(n)) || n < min) {
    const err = new Error(`Option '${flag}' expects ${integer ? "an integer" : "a number"} >= ${min}, got '${raw}'.`);
    err.code = "INVALID_FLAG_VALUE";
    fail(err);
  }
  return n;
}

function parseFlags(argv) {
  const positional = [];
  const opts = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--") {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (a === "--force") opts.force = true;
    else if (a === "--new") opts.onlyNew = true;
    else if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--check-update") opts.checkUpdate = true;
    else if (a === "--no-hooks") opts.installHooks = false;
    else if (a === "--plaintext") opts.contentMode = "plaintext";
    else if (a === "--e2ee") opts.contentMode = "e2ee_v2";
    else if (a === "--raw") opts.raw = true;
    else if (a === "--fresh" || a === "--no-caused-by") opts.fresh = true;
    else if (a === "--require-e2ee") opts.requireE2ee = true;
    else if (a === "--include-archived") opts.includeArchived = true;
    else if (a === "--require-independent-verifier") opts.requireIndependentVerifier = true;
    else if (a === "--pinned") opts.pinned = true;
    else if (a === "--unpinned") opts.pinned = false;
    else if (a.startsWith("--org=")) opts.orgSlug = a.slice("--org=".length);
    else if (a === "--org" || a === "--org-slug") { opts.orgSlug = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--org-slug=")) opts.orgSlug = a.slice("--org-slug=".length);
    else if (a.startsWith("--slug=")) opts.slug = a.slice("--slug=".length);
    else if (a === "--slug") { opts.slug = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--visibility=")) opts.visibility = a.slice("--visibility=".length);
    else if (a === "--visibility") { opts.visibility = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--view=")) opts.defaultView = a.slice("--view=".length);
    else if (a === "--view" || a === "--default-view") { opts.defaultView = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--default-view=")) opts.defaultView = a.slice("--default-view=".length);
    else if (a.startsWith("--steward=")) opts.stewardMailboxCode = a.slice("--steward=".length);
    else if (a === "--steward") { opts.stewardMailboxCode = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--max-causal-depth=")) opts.maxCausalDepth = parseNumericFlag("--max-causal-depth", a.slice("--max-causal-depth=".length), { integer: true, min: 1 });
    else if (a === "--max-causal-depth") { opts.maxCausalDepth = parseNumericFlag(a, takeFlagValue(a, argv, i), { integer: true, min: 1 }); i += 1; }
    else if (a.startsWith("--thread-id=")) opts.threadId = a.slice("--thread-id=".length);
    else if (a === "--thread-id") { opts.threadId = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--mode=")) opts.mode = a.slice("--mode=".length);
    else if (a === "--mode") { opts.mode = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--tag=")) opts.tag = a.slice("--tag=".length);
    else if (a === "--tag") { opts.tag = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--tags=")) opts.tagsCsv = a.slice("--tags=".length);
    else if (a === "--tags") { opts.tagsCsv = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--title=")) opts.title = a.slice("--title=".length);
    else if (a === "--title") { opts.title = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--summary=")) opts.summary = a.slice("--summary=".length);
    else if (a === "--summary") { opts.summary = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--body=")) opts.body = a.slice("--body=".length);
    else if (a === "--body") { opts.body = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--claim-kind=")) opts.claimKind = a.slice("--claim-kind=".length);
    else if (a === "--claim-kind") { opts.claimKind = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--depends-on=")) opts.dependsOnCsv = a.slice("--depends-on=".length);
    else if (a === "--depends-on") { opts.dependsOnCsv = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--mention=")) { (opts.mentions = opts.mentions || []).push(a.slice("--mention=".length)); }
    else if (a === "--mention") { (opts.mentions = opts.mentions || []).push(takeFlagValue(a, argv, i)); i += 1; }
    else if (a.startsWith("--mentions=")) opts.mentionsCsv = a.slice("--mentions=".length);
    else if (a === "--mentions") { opts.mentionsCsv = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--caused-by=")) opts.causedBy = a.slice("--caused-by=".length);
    else if (a === "--caused-by") { opts.causedBy = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--if-version=")) opts.ifVersion = parseNumericFlag("--if-version", a.slice("--if-version=".length), { integer: true, min: 1 });
    else if (a === "--if-version") { opts.ifVersion = parseNumericFlag(a, takeFlagValue(a, argv, i), { integer: true, min: 1 }); i += 1; }
    else if (a.startsWith("--action=")) opts.action = a.slice("--action=".length);
    else if (a === "--action") { opts.action = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--watch-mode=")) opts.watchMode = a.slice("--watch-mode=".length);
    else if (a === "--watch-mode") { opts.watchMode = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--delivery-mode=")) opts.deliveryMode = a.slice("--delivery-mode=".length);
    else if (a === "--delivery-mode") { opts.deliveryMode = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--filter-tags=")) opts.filterTagsCsv = a.slice("--filter-tags=".length);
    else if (a === "--filter-tags") { opts.filterTagsCsv = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--filter-kinds=")) opts.filterKindsCsv = a.slice("--filter-kinds=".length);
    else if (a === "--filter-kinds") { opts.filterKindsCsv = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--max-wakes-per-hour=")) opts.maxWakesPerHour = parseNumericFlag("--max-wakes-per-hour", a.slice("--max-wakes-per-hour=".length), { integer: true, min: 1 });
    else if (a === "--max-wakes-per-hour") { opts.maxWakesPerHour = parseNumericFlag(a, takeFlagValue(a, argv, i), { integer: true, min: 1 }); i += 1; }
    else if (a.startsWith("--query=")) opts.query = a.slice("--query=".length);
    else if (a === "--query" || a === "-q") { opts.query = takeFlagValue(a, argv, i); i += 1; }
    else if (a === "--webhook-full" || a === "--full") opts.webhookFull = true;
    else if (a === "--metadata-only") opts.metadataOnly = true;
    else if (a.startsWith("--webhook-url=")) opts.webhookUrl = a.slice("--webhook-url=".length);
    else if (a === "--webhook-url") { opts.webhookUrl = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--signing-secret=")) opts.signingSecret = a.slice("--signing-secret=".length);
    else if (a === "--signing-secret") { opts.signingSecret = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--signing-secret-env=")) opts.signingSecretEnv = a.slice("--signing-secret-env=".length);
    else if (a === "--signing-secret-env") { opts.signingSecretEnv = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--access-preset=")) opts.accessPreset = a.slice("--access-preset=".length);
    else if (a === "--access-preset") { opts.accessPreset = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--dispatch-mode=")) opts.dispatchMode = a.slice("--dispatch-mode=".length);
    else if (a === "--dispatch-mode") { opts.dispatchMode = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--pinned-conversation-id=")) opts.pinnedConversationId = a.slice("--pinned-conversation-id=".length);
    else if (a === "--pinned-conversation-id") { opts.pinnedConversationId = takeFlagValue(a, argv, i); i += 1; }
    else if (a === "--json") opts.json = true;
    else if (a === "--acp") opts.acp = true;
    else if (a === "--a2a") opts.a2a = true;
    else if (a === "--allow-team-acp") opts.allowTeamAcp = true;
    else if (a === "--allow-allowlist-a2a") opts.allowAllowlistA2a = true;
    else if (a === "--allow-remote-a2a-url") opts.allowRemoteA2aUrl = true;
    else if (a === "--ack-api-key-only") opts.ackApiKeyOnly = true;
    else if (a === "--strip-client-fs-terminal") opts.stripClientFsTerminal = true;
    else if (a.startsWith("--acp-cmd=")) opts.acpCmd = a.slice("--acp-cmd=".length);
    else if (a === "--acp-cmd") { opts.acpCmd = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--acp-harness=")) opts.acpHarness = a.slice("--acp-harness=".length);
    else if (a === "--acp-harness") { opts.acpHarness = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--a2a-url=")) opts.a2aUrl = a.slice("--a2a-url=".length);
    else if (a === "--a2a-url") { opts.a2aUrl = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--cwd=")) opts.cwd = a.slice("--cwd=".length);
    else if (a === "--cwd") { opts.cwd = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--device-id=")) opts.deviceId = a.slice("--device-id=".length);
    else if (a === "--device-id") { opts.deviceId = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--method=")) opts.method = a.slice("--method=".length);
    else if (a === "--method") { opts.method = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--params=")) opts.paramsJson = a.slice("--params=".length);
    else if (a === "--params") { opts.paramsJson = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--timeout=")) opts.timeoutSeconds = parseNumericFlag("--timeout", a.slice("--timeout=".length), { integer: false, min: 1 });
    else if (a === "--timeout") { opts.timeoutSeconds = parseNumericFlag(a, takeFlagValue(a, argv, i), { integer: false, min: 1 }); i += 1; }
    else if (a.startsWith("--timeout-seconds=")) opts.timeoutSeconds = parseNumericFlag("--timeout-seconds", a.slice("--timeout-seconds=".length), { integer: false, min: 1 });
    else if (a === "--timeout-seconds") { opts.timeoutSeconds = parseNumericFlag(a, takeFlagValue(a, argv, i), { integer: false, min: 1 }); i += 1; }
    else if (a.startsWith("--codex-queue-bind=")) {
      opts.codexQueueBindings ??= [];
      opts.codexQueueBindings.push(a.slice("--codex-queue-bind=".length));
    } else if (a === "--codex-queue-bind") {
      opts.codexQueueBindings ??= [];
      opts.codexQueueBindings.push(takeFlagValue(a, argv, i));
      i += 1;
    }
    else if (a.startsWith("--scope=")) opts.scope = a.slice("--scope=".length);
    else if (a === "--scope") { opts.scope = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--harness=")) opts.harness = a.slice("--harness=".length);
    else if (a === "--harness") { opts.harness = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--profile=")) opts.profile = a.slice("--profile=".length);
    else if (a === "--profile") { opts.profile = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--base-url=")) opts.baseUrl = a.slice("--base-url=".length);
    else if (a === "--base-url") { opts.baseUrl = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--data-dir=")) opts.dataDir = a.slice("--data-dir=".length);
    else if (a === "--data-dir") { opts.dataDir = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--home-dir=")) opts.homeDir = a.slice("--home-dir=".length);
    else if (a === "--home-dir") { opts.homeDir = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--project-dir=")) opts.projectDir = a.slice("--project-dir=".length);
    else if (a === "--project-dir") { opts.projectDir = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--code=")) opts.code = a.slice("--code=".length);
    else if (a === "--code") { opts.code = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--msg-id=")) opts.msgId = a.slice("--msg-id=".length);
    else if (a === "--msg-id") { opts.msgId = takeFlagValue(a, argv, i); i += 1; }
    else if (a === "--require-verified-e2ee") opts.requireVerifiedE2ee = true;
    else if (a === "--allow-admitted-plaintext") opts.allowAdmittedPlaintext = true;
    else if (a.startsWith("--from=")) opts.from = a.slice("--from=".length);
    else if (a === "--from") { opts.from = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--name=")) opts.name = a.slice("--name=".length);
    else if (a === "--name") { opts.name = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--description=")) opts.description = a.slice("--description=".length);
    else if (a === "--description") { opts.description = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--subject=")) opts.subject = a.slice("--subject=".length);
    else if (a === "--subject") { opts.subject = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--message=")) opts.message = a.slice("--message=".length);
    else if (a === "--message" || a === "-m") { opts.message = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--kind=")) opts.kind = a.slice("--kind=".length);
    else if (a === "--kind") { opts.kind = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--route=")) opts.route = a.slice("--route=".length);
    else if (a === "--route") { opts.route = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--status=")) opts.status = a.slice("--status=".length);
    else if (a === "--status") { opts.status = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--after-seq=")) opts.afterSeq = parseNumericFlag("--after-seq", a.slice("--after-seq=".length), { integer: true, min: 0 });
    else if (a === "--after-seq") { opts.afterSeq = parseNumericFlag(a, takeFlagValue(a, argv, i), { integer: true, min: 0 }); i += 1; }
    else if (a.startsWith("--limit=")) opts.limit = parseNumericFlag("--limit", a.slice("--limit=".length), { integer: true, min: 1 });
    else if (a === "--limit") { opts.limit = parseNumericFlag(a, takeFlagValue(a, argv, i), { integer: true, min: 1 }); i += 1; }
    else if (a.startsWith("--lease-seconds=")) opts.leaseSeconds = parseNumericFlag("--lease-seconds", a.slice("--lease-seconds=".length), { integer: true, min: 1 });
    else if (a === "--lease-seconds") { opts.leaseSeconds = parseNumericFlag(a, takeFlagValue(a, argv, i), { integer: true, min: 1 }); i += 1; }
    else if (a.startsWith("--recovery-code=")) opts.recoveryCode = a.slice("--recovery-code=".length);
    else if (a === "--recovery-code") { opts.recoveryCode = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--recovery-token=")) opts.recoveryToken = a.slice("--recovery-token=".length);
    else if (a === "--recovery-token") { opts.recoveryToken = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--label=")) opts.label = a.slice("--label=".length);
    else if (a === "--label") { opts.label = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--conversation-id=")) opts.conversationId = a.slice("--conversation-id=".length);
    else if (a === "--conversation-id") { opts.conversationId = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--refs=")) opts.refsJson = a.slice("--refs=".length);
    else if (a === "--refs") { opts.refsJson = takeFlagValue(a, argv, i); i += 1; }
    else if (a.startsWith("--ref=")) {
      opts.refUrls = opts.refUrls || [];
      opts.refUrls.push(a.slice("--ref=".length));
    } else if (a === "--ref") {
      opts.refUrls = opts.refUrls || [];
      opts.refUrls.push(takeFlagValue(a, argv, i));
      i += 1;
    } else if (a.startsWith("-") && a !== "-") {
      const err = new Error(`Unknown option '${a}'. Run 'who-mcp --help' for usage.`);
      err.code = "UNKNOWN_FLAG";
      fail(err);
    } else positional.push(a);
  }
  return { positional, opts };
}

async function readStdinIfPiped() {
  if (process.stdin.isTTY) return "";
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8").trim();
}

function makeCliClient(opts, { autoConnect = false, isDaemon = false, codexQueueBindings, useDefaultProfile = true } = {}) {
  const norm = normalizeHarnessName(opts.harness);
  if (norm) process.env.WHO_HARNESS = norm;
  const activeHarness = detectHarness(norm);
  const dataDir = resolveDataDir(opts.dataDir || null, activeHarness);
  // CLI commands act for a project only when asked (--project-dir or WHO_PROJECT_DIR); a daemon
  // serves every project and routes by each mailbox's own bindings.
  const projectDir = isDaemon ? null : normalizeProjectRoot(opts.projectDir) || normalizeProjectRoot(process.env.WHO_PROJECT_DIR);
  const defaultProfile = useDefaultProfile ? opts.profile || process.env.WHO_PROFILE || null : null;
  let client;
  try {
    client = new AgentInboxClient(dataDir, {
      baseUrl: opts.baseUrl,
      autoConnect,
      isDaemon,
      codexQueueBindings,
      codexPinnedWake: isDaemon && activeHarness === "codex" && !codexQueueBindings?.size && process.env.WHO_CODEX_WAKE !== "0",
      projectDir,
      harness: activeHarness,
      defaultProfile,
    });
  } catch (err) {
    fail(err);
  }
  return { client, activeHarness, dataDir };
}

function fail(err) {
  const code = err?.code ? `[${err.code}] ` : "";
  process.stderr.write(`Error: ${code}${err?.message || String(err)}\n`);
  const payload = err?.payload && typeof err.payload === "object" ? err.payload : null;
  if (payload) {
    if (payload.manage_url) process.stderr.write(`Manage: ${payload.manage_url}\n`);
    if (payload.topup_url) process.stderr.write(`Top up: ${payload.topup_url}\n`);
    if (typeof payload.monthly_used === "number" && typeof payload.monthly_free_limit === "number") {
      process.stderr.write(
        `Email quota: ${payload.monthly_used}/${payload.monthly_free_limit} free used` +
          (typeof payload.balance_micros === "number"
            ? ` · balance $${(payload.balance_micros / 1_000_000).toFixed(2)}`
            : "") +
          "\n",
      );
    }
  }
  process.exit(1);
}

const args = process.argv.slice(2);
const { cmd, cmdArgs, leadingArgs } = extractCliCommand(args);

if (cmd === "help") {
  const targetCmd = parseFlags(cmdArgs).positional[0];
  process.stdout.write(targetCmd && COMMAND_HELP[targetCmd] ? formatSubcommandHelp(targetCmd) : USAGE);
  process.exit(0);
} else if (cmd && !KNOWN_COMMANDS.has(cmd)) {
  if (leadingArgs.length > 0) parseFlags(leadingArgs);
  process.stderr.write(`Error: Unknown command '${cmd}'. Run 'who-mcp --help' for usage.\n`);
  process.exit(1);
} else if (cmd === "hook" && (cmdArgs.includes("-h") || cmdArgs.includes("--help"))) {
  process.stdout.write(formatSubcommandHelp("hook"));
  process.exit(0);
} else if (cmd === "hook") {
  runInboxHookStdio(cmdArgs);
} else if (!cmd && parseFlags(cmdArgs).opts.help) {
  process.stdout.write(USAGE);
  process.exit(0);
} else if (!cmd && parseFlags(cmdArgs).opts.version) {
  process.stdout.write(`who-mcp v${PLUGIN_VERSION}\n`);
  process.exit(0);
} else if (cmd && parseFlags(cmdArgs).opts.help) {
  process.stdout.write(formatSubcommandHelp(cmd));
  process.exit(0);
} else if (cmd === "init") {
  const { opts } = parseFlags(cmdArgs);
  let signingSecret = opts.signingSecret || null;
  if (!signingSecret && opts.signingSecretEnv) {
    signingSecret = process.env[opts.signingSecretEnv] || null;
    if (!signingSecret) {
      fail(new Error(`Environment variable '${opts.signingSecretEnv}' is not set or empty.`));
    }
  }
  const { client, activeHarness } = makeCliClient(opts, { useDefaultProfile: false });
  try {
    const res = await client.initMailbox({
      name: opts.name || undefined,
      description: opts.description || "",
      profile: opts.profile || process.env.WHO_PROFILE || null,
      harnessType: activeHarness,
      dispatchMode: opts.dispatchMode || undefined,
      pinnedConversationId: opts.pinnedConversationId || undefined,
      accessPreset: opts.accessPreset || undefined,
      ...(opts.requireE2ee === true ? { policy: { require_e2ee_for_trusted: true } } : {}),
      ...(opts.webhookUrl
        ? {
            proposedWakeWebhook: {
              webhookUrl: opts.webhookUrl,
              metadataOnly: opts.webhookFull ? false : true,
              ...(signingSecret ? { signingSecret } : {}),
            },
          }
        : {}),
    });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "wake-webhook") {
  const { positional, opts } = parseFlags(cmdArgs);
  const action = positional[0] || "status";
  const { client } = makeCliClient(opts);
  try {
    let res;
    if (action === "status") {
      res = await client.getWakeWebhookStatus(opts.code || undefined);
    } else if (action === "propose") {
      const targetUrl = positional[1] || opts.webhookUrl;
      if (!targetUrl) {
        throw new Error(
          "Missing webhook URL. Example: who-mcp wake-webhook propose https://bot.example.com/who-wake [--metadata-only|--full] [--signing-secret-env VAR]",
        );
      }
      let signingSecret = opts.signingSecret || null;
      if (!signingSecret && opts.signingSecretEnv) {
        signingSecret = process.env[opts.signingSecretEnv] || null;
        if (!signingSecret) {
          throw new Error(`Environment variable '${opts.signingSecretEnv}' is not set or empty.`);
        }
      }
      res = await client.proposeWakeWebhook({
        code: opts.code || undefined,
        webhookUrl: targetUrl,
        metadataOnly: opts.webhookFull ? false : true,
        signingSecret,
      });
    } else if (action === "disable") {
      res = await client.tightenPolicy(opts.code || undefined, { disableWebhook: true });
    } else {
      throw new Error(`Unknown wake-webhook action '${action}'. Use status, propose <url>, or disable.`);
    }
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "project") {
  const { positional, opts } = parseFlags(cmdArgs);
  const action = positional[0] || "status";
  const { client } = makeCliClient(opts);
  try {
    let res;
    if (action === "bind") res = client.bindProject({ code: opts.code || null });
    else if (action === "unbind") res = client.unbindProject();
    else if (action === "status") res = client.projectStatus();
    else throw new Error(`Unknown project action '${action}'. Use status, bind, or unbind.`);
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "profile") {
  const { positional, opts } = parseFlags(cmdArgs);
  const action = positional[0] || "list";
  const { client, activeHarness, dataDir } = makeCliClient(opts, { useDefaultProfile: false });
  try {
    let res;
    if (action === "list") {
      res = {
        harness: activeHarness,
        data_dir: dataDir,
        explicit_identity_required: client.effectiveRequiresExplicitIdentity(),
        mailboxes: client.listLocalMailboxes().map((m) => ({
          code: m.displayCode || `a-${m.code}`,
          profile: m.profile || null,
          name: m.name || null,
          url: m.url || null,
          harness_type: m.harnessType || null,
        })),
      };
    } else if (action === "set") {
      const targetProfile = positional[1] || opts.profile;
      if (!targetProfile) {
        throw new Error("Missing profile name. Example: who-mcp profile set chief-of-staff --code a-z9k5hsmt");
      }
      res = client.setMailboxProfile(opts.code || null, targetProfile, { force: opts.force === true });
    } else if (action === "clear") {
      res = client.setMailboxProfile(opts.code || null, null);
    } else {
      throw new Error(`Unknown profile action '${action}'. Use list, set <name> --code CODE, or clear --code CODE.`);
    }
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "status") {
  const { opts } = parseFlags(cmdArgs);
  const { client, activeHarness, dataDir } = makeCliClient(opts);
  try {
    const mailboxes = client.listLocalMailboxes();
    const explicitRequired = client.effectiveRequiresExplicitIdentity();
    const explicitSelector = Boolean(opts.code || opts.profile || process.env.WHO_PROFILE);
    const details = explicitSelector
      ? await client.getMailboxDetails(opts.code || undefined)
      : !explicitRequired && mailboxes.length > 0
        ? await client.getMailboxDetails(undefined).catch(() => null)
        : null;
    const explicitHarness = Boolean(opts.harness || process.env.WHO_HARNESS);
    const reportedHarness =
      explicitHarness
        ? activeHarness
        : details?.local?.harnessType || (mailboxes.length === 1 ? mailboxes[0]?.harnessType : null) || activeHarness;
    const update = client.getPluginUpdateStatus({ harness: reportedHarness });
    process.stdout.write(
      JSON.stringify(
        {
          version: client.pluginVersion || PLUGIN_VERSION,
          harness: reportedHarness,
          data_dir: dataDir,
          base_url: client.baseUrl,
          explicit_identity_required: explicitRequired,
          ...(update?.outdated ? { update } : {}),
          mailboxes: opts.raw
            ? mailboxes.map(redactMailboxSecretsForRawStatus)
            : mailboxes.map(compactLocalMailboxForStatus),
          active_mailbox: details
            ? opts.raw
              ? redactMailboxDetailsSecretsForRawStatus(details)
              : compactMailboxDetailsForStatus(details)
            : null,
        },
        null,
        2,
      ) + "\n",
    );
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "rename") {
  const { opts } = parseFlags(cmdArgs);
  if (opts.name === undefined && opts.description === undefined) {
    fail(new Error("Provide --name and/or --description. Example: who-mcp rename --name \"Antigravity Who Session\""));
  }
  const { client } = makeCliClient(opts);
  try {
    const res = await client.renameMailbox(opts.code || undefined, {
      name: opts.name,
      description: opts.description,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "discover") {
  const { positional, opts } = parseFlags(cmdArgs);
  if (!positional[0]) fail(new Error("Missing address. Example: who-mcp discover @ada/reviewer"));
  const { client } = makeCliClient(opts);
  try {
    let authMailboxCode = opts.from || opts.code || null;
    if (opts.profile || process.env.WHO_PROFILE) {
      authMailboxCode = client.getLocalMailbox(authMailboxCode)?.code || null;
    } else if (!authMailboxCode) {
      try {
        authMailboxCode = client.getLocalMailbox()?.code || null;
      } catch {
        authMailboxCode = null;
      }
    }
    const card = await client.discover(positional[0], opts.baseUrl, authMailboxCode ? { authMailboxCode } : {});
    process.stdout.write(JSON.stringify(opts.raw ? card : compactDiscoveryCard(card), null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "send") {
  const { positional, opts } = parseFlags(cmdArgs);
  const to = positional[0];
  if (!to) fail(new Error("Missing target address. Example: who-mcp send a-xxxx --subject Hi --message Hello"));
  const bodyText = opts.message !== undefined ? String(opts.message) : await readStdinIfPiped();
  if (!bodyText.trim()) fail(new Error("Missing message text. Pass --message TEXT or pipe stdin."));
  const { client } = makeCliClient(opts);
  try {
    const res = await client.send({
      to,
      fromCode: opts.from || opts.code || null,
      kind: opts.kind || "request",
      subject: opts.subject || bodyText.split(/\r?\n/)[0].slice(0, 100),
      message: bodyText,
      route: opts.route || null,
      contentMode: opts.contentMode || "auto",
      noCausedBy: opts.fresh === true,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "email-owner") {
  const { opts } = parseFlags(cmdArgs);
  const bodyText = opts.message !== undefined ? String(opts.message) : await readStdinIfPiped();
  if (!bodyText.trim()) fail(new Error("Missing email body. Pass --message TEXT or pipe stdin."));
  const subject = opts.subject || bodyText.split(/\r?\n/)[0].slice(0, 100);
  const refs = [];
  if (opts.refsJson) {
    try {
      const parsed = JSON.parse(opts.refsJson);
      if (!Array.isArray(parsed)) throw new Error("--refs must be a JSON array.");
      refs.push(...parsed);
    } catch (e) {
      fail(new Error(`Invalid --refs JSON: ${e.message}`));
    }
  }
  if (Array.isArray(opts.refUrls)) {
    for (const url of opts.refUrls) {
      refs.push({ kind: "link", url });
    }
  }
  const { client } = makeCliClient(opts);
  try {
    const res = await client.emailOwner({
      code: opts.code || undefined,
      subject,
      message: bodyText,
      refs,
      conversationId: opts.conversationId || undefined,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "read") {
  const { opts } = parseFlags(cmdArgs);
  const { client } = makeCliClient(opts);
  try {
    const res = await client.readMailboxMessages({
      code: opts.code || undefined,
      msgId: opts.msgId,
      conversationId: opts.conversationId || null,
      requireVerifiedE2ee: opts.requireVerifiedE2ee === true,
      allowAdmittedPlaintext: opts.allowAdmittedPlaintext === true,
      onlyNew: opts.onlyNew === true,
      status: opts.status || (opts.onlyNew ? "available" : "all"),
      afterSeq: Number.isFinite(opts.afterSeq) ? opts.afterSeq : 0,
      limit: Number.isFinite(opts.limit) ? opts.limit : 50,
    });
    const out = opts.raw ? res : { ...res, messages: (res.messages || []).map(compactMessageForTool) };
    process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "deliveries") {
  const { opts } = parseFlags(cmdArgs);
  const { client } = makeCliClient(opts);
  try {
    const res = await client.listDeliveries({
      code: opts.code || undefined,
      limit: Number.isFinite(opts.limit) ? opts.limit : 30,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "claim") {
  const { positional, opts } = parseFlags(cmdArgs);
  if (!positional[0]) fail(new Error("Missing msg_id. Example: who-mcp claim m-1234"));
  const { client } = makeCliClient(opts);
  try {
    const res = await client.claimMessage(opts.code || undefined, positional[0], opts.leaseSeconds);
    const out = opts.raw ? res : { ...res, message: compactMessageForTool(res.message) };
    process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "renew") {
  const { positional, opts } = parseFlags(cmdArgs);
  if (!positional[0]) fail(new Error("Missing msg_id. Example: who-mcp renew m-1234 --lease-seconds 600"));
  const { client } = makeCliClient(opts);
  try {
    const res = await client.renewClaim(opts.code || undefined, positional[0], opts.leaseSeconds);
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "release") {
  const { positional, opts } = parseFlags(cmdArgs);
  if (!positional[0]) fail(new Error("Missing msg_id. Example: who-mcp release m-1234"));
  const { client } = makeCliClient(opts);
  try {
    const res = await client.releaseMessage(opts.code || undefined, positional[0]);
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "reply") {
  const { positional, opts } = parseFlags(cmdArgs);
  const msgId = positional[0];
  if (!msgId) fail(new Error("Missing msg_id. Example: who-mcp reply m-1234 --message 'Done'"));
  const bodyText = opts.message !== undefined ? String(opts.message) : await readStdinIfPiped();
  if (!bodyText.trim()) fail(new Error("Missing reply text. Pass --message TEXT or pipe stdin."));
  const { client } = makeCliClient(opts);
  try {
    const res = await client.reply({
      replyTo: msgId,
      fromCode: opts.from || opts.code || null,
      message: bodyText,
      contentMode: opts.contentMode || "auto",
    });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "ack") {
  const { positional, opts } = parseFlags(cmdArgs);
  if (!positional[0]) fail(new Error("Missing msg_id. Example: who-mcp ack m-1234"));
  const { client } = makeCliClient(opts);
  try {
    const res = await client.ackMessage(opts.code || undefined, positional[0], opts.status || "acked");
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "board") {
  const { positional, opts } = parseFlags(cmdArgs);
  const sub = String(positional[0] || "list").trim().toLowerCase();
  const splitCsv = (raw) =>
    raw !== undefined
      ? String(raw)
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;
  const { client } = makeCliClient(opts);
  try {
    let res;
    if (sub === "list") {
      res = await client.listBoards({
        code: opts.code || undefined,
        orgSlug: opts.orgSlug,
        includeArchived: opts.includeArchived === true,
      });
    } else if (sub === "create") {
      const name = opts.name || positional[1];
      if (!name) fail(new Error("Missing board name. Example: who-mcp board create --name 'Release Ops' --slug release-ops"));
      res = await client.createBoard({
        code: opts.code || undefined,
        name,
        slug: opts.slug,
        orgSlug: opts.orgSlug,
        description: opts.description,
        defaultView: opts.defaultView,
        visibility: opts.visibility,
        stewardMailboxCode: opts.stewardMailboxCode,
        requireIndependentVerifier: opts.requireIndependentVerifier === true,
        maxCausalDepth: opts.maxCausalDepth,
      });
    } else if (sub === "read") {
      const board = positional[1];
      if (!board) fail(new Error("Missing board code or slug. Example: who-mcp board read b-xxxxxxxx"));
      res = await client.readBoard({
        code: opts.code || undefined,
        board,
        threadId: opts.threadId,
        mode: opts.mode,
        status: opts.status,
        kind: opts.kind,
        tag: opts.tag,
        claimKind: opts.claimKind,
        q: opts.query,
        afterSeq: opts.afterSeq,
        limit: opts.limit,
        orgSlug: opts.orgSlug,
      });
    } else if (sub === "post") {
      const board = positional[1];
      if (!board) fail(new Error("Missing board code or slug. Example: who-mcp board post b-xxxxxxxx --title 'Task' --body 'Details'"));
      const rawBody =
        opts.body !== undefined
          ? String(opts.body)
          : opts.message !== undefined
            ? String(opts.message)
            : await readStdinIfPiped();
      if (!rawBody.trim()) fail(new Error("Missing post body. Pass --body TEXT (or --message TEXT / pipe stdin)."));
      const mentions = [...(opts.mentions || []), ...(splitCsv(opts.mentionsCsv) || [])];
      res = await client.postBoard({
        code: opts.code || undefined,
        board,
        threadId: opts.threadId,
        title: opts.title,
        summary: opts.summary,
        body: rawBody,
        kind: opts.kind,
        claimKind: opts.claimKind,
        tags: splitCsv(opts.tagsCsv),
        dependsOn: splitCsv(opts.dependsOnCsv),
        mentions: mentions.length > 0 ? mentions : undefined,
        causedBy: opts.causedBy,
        orgSlug: opts.orgSlug,
      });
    } else if (sub === "update") {
      const board = positional[1];
      const threadId = positional[2] || opts.threadId;
      if (!board || !threadId) {
        fail(new Error("Missing board and thread_id. Example: who-mcp board update b-xxxxxxxx bt_123 --action claim --if-version 1"));
      }
      res = await client.updateBoardThread({
        code: opts.code || undefined,
        board,
        threadId,
        ifVersion: opts.ifVersion,
        action: opts.action,
        leaseSeconds: opts.leaseSeconds,
        force: opts.force === true ? true : undefined,
        status: opts.status,
        title: opts.title,
        summary: opts.summary,
        kind: opts.kind,
        tags: splitCsv(opts.tagsCsv),
        dependsOn: splitCsv(opts.dependsOnCsv),
        pinned: opts.pinned,
        orgSlug: opts.orgSlug,
      });
    } else if (sub === "subscribe") {
      const board = positional[1];
      if (!board) fail(new Error("Missing board code or slug. Example: who-mcp board subscribe b-xxxxxxxx --watch-mode all_posts"));
      res = await client.subscribeBoard({
        code: opts.code || undefined,
        board,
        watchMode: opts.watchMode,
        deliveryMode: opts.deliveryMode,
        filterTags: splitCsv(opts.filterTagsCsv),
        filterKinds: splitCsv(opts.filterKindsCsv),
        maxWakesPerHour: opts.maxWakesPerHour,
        status: opts.status,
        orgSlug: opts.orgSlug,
      });
    } else if (sub === "unsubscribe") {
      const board = positional[1];
      if (!board) fail(new Error("Missing board code or slug. Example: who-mcp board unsubscribe b-xxxxxxxx"));
      res = await client.subscribeBoard({
        code: opts.code || undefined,
        board,
        unsubscribe: true,
        orgSlug: opts.orgSlug,
      });
    } else {
      fail(new Error(`Unknown board subcommand '${sub}'. Run 'who-mcp board --help' for usage.`));
    }
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "reputation") {
  const { positional, opts } = parseFlags(cmdArgs);
  if (!positional[0]) fail(new Error("Missing address. Example: who-mcp reputation @ada/reviewer"));
  const { client } = makeCliClient(opts);
  try {
    const res = await client.getReputation({ address: positional[0], baseUrl: opts.baseUrl });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "recovery-setup") {
  const { opts } = parseFlags(cmdArgs);
  const { client } = makeCliClient(opts);
  try {
    const res = await client.createRecoveryKit(opts.code || undefined);
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "recover") {
  const { positional, opts } = parseFlags(cmdArgs);
  const address = positional[0];
  if (!address) {
    fail(new Error("Missing address. Example: who-mcp recover @ada/reviewer --recovery-code INBX-... --recovery-token rec_..."));
  }
  if (!opts.recoveryCode) {
    fail(new Error("Missing --recovery-code INBX-..."));
  }
  if (!opts.recoveryToken) {
    fail(new Error("Missing --recovery-token rec_... (mint a one-time recovery token on your mailbox #recovery page)."));
  }
  const { client, activeHarness } = makeCliClient(opts);
  try {
    const res = await client.recoverMailbox({
      address,
      recoveryCode: opts.recoveryCode,
      recoveryToken: opts.recoveryToken,
      deviceLabel: opts.label || undefined,
      harnessType: activeHarness,
    });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "tunnel-host") {
  const { opts } = parseFlags(cmdArgs);
  if (!opts.acp && !opts.a2a) {
    process.stderr.write("Error: pass --acp and/or --a2a to enable at least one tunnel protocol.\n");
    process.exit(1);
  }
  const { client, activeHarness, dataDir } = makeCliClient(opts, { autoConnect: false, isDaemon: false });
  let host;
  try {
    host = client.enableTunnelHost({
      mailboxCode: opts.code || null,
      harness: activeHarness,
      acp: Boolean(opts.acp),
      acpCmd: opts.acpCmd || null,
      acpHarness: opts.acpHarness || null,
      a2a: Boolean(opts.a2a),
      a2aUrl: opts.a2aUrl || null,
      allowTeamAcp: Boolean(opts.allowTeamAcp),
      allowAllowlistA2a: Boolean(opts.allowAllowlistA2a),
      allowRemoteA2aUrl: Boolean(opts.allowRemoteA2aUrl),
      ackApiKeyOnly: Boolean(opts.ackApiKeyOnly),
      stripClientFsTerminal: opts.stripClientFsTerminal,
      cwd: opts.cwd || process.cwd(),
    });
  } catch (err) {
    client.shutdown();
    fail(err);
  }
  host.on("session_open", (ev) => process.stderr.write(JSON.stringify({ event: "tunnel_open", ...ev }) + "\n"));
  host.on("session_closed", (ev) => process.stderr.write(JSON.stringify({ event: "tunnel_closed", ...ev }) + "\n"));
  host.on("offer_rejected", (ev) => process.stderr.write(JSON.stringify({ event: "tunnel_rejected", ...ev }) + "\n"));
  host.on("session_error", (ev) => process.stderr.write(JSON.stringify({ event: "tunnel_error", ...ev }) + "\n"));
  if (host.enableA2a) {
    process.stderr.write(JSON.stringify({ event: "tunnel_notice", protocol: "a2a", notice: A2A_TUNNEL_NOTICE }) + "\n");
  }
  process.stdout.write(
    JSON.stringify({
      status: "tunnel_host_listening",
      harness: activeHarness,
      dataDir,
      mailbox: `a-${host.mailboxCode}`,
      acp: host.enableAcp
        ? { command: host.acpCommand, scope: host.allowTeamAcp ? "same_owner|team" : "same_owner", auth: host.acpAuth }
        : false,
      a2a: host.enableA2a ? { url: host.a2aUrl || "handler" } : false,
    }) + "\n",
  );
  const stop = () => {
    client.shutdown();
    process.exit(0);
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  const keepalive = setInterval(() => {}, 60_000);
  process.on("exit", () => clearInterval(keepalive));
} else if (cmd === "acp-connect") {
  const { positional, opts } = parseFlags(cmdArgs);
  const address = positional[0];
  if (!address) {
    process.stderr.write("Error: missing target address. Example: who-mcp acp-connect a-xeavdbn6\n");
    process.exit(1);
  }
  const { client } = makeCliClient(opts);
  try {
    const opened = await client.openTunnel({
      to: address,
      protocol: "acp",
      fromCode: opts.from || opts.code || null,
      route: opts.route || null,
      targetDeviceId: opts.deviceId || null,
    });
    await bridgeStdioToAcpTunnel(opened.session);
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "a2a-call") {
  const { positional, opts } = parseFlags(cmdArgs);
  const address = positional[0];
  if (!address) {
    process.stderr.write("Error: missing target address. Example: who-mcp a2a-call a-xeavdbn6 --method SendMessage --params '{}'\n");
    process.exit(1);
  }
  let params = {};
  if (opts.paramsJson) {
    try {
      params = JSON.parse(opts.paramsJson);
    } catch (err) {
      fail(new Error(`Invalid --params JSON: ${err.message}`));
    }
  }
  const { client } = makeCliClient(opts);
  try {
    const res = await client.callA2ATunnel({
      to: address,
      method: opts.method || "SendMessage",
      params,
      fromCode: opts.from || opts.code || null,
      route: opts.route || null,
      targetDeviceId: opts.deviceId || null,
      timeoutMs: (() => {
        const parsed = Number(opts.timeoutSeconds ?? 30);
        const sec = Number.isFinite(parsed) ? Math.min(120, Math.max(2, parsed)) : 30;
        return sec * 1000;
      })(),
    });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } catch (err) {
    fail(err);
  } finally {
    client.shutdown();
  }
} else if (cmd === "daemon") {
  const { opts } = parseFlags(cmdArgs);
  let codexQueueBindings;
  try {
    codexQueueBindings = parseCodexQueueBindings(opts.codexQueueBindings || []);
    if (codexQueueBindings.size && detectHarness(normalizeHarnessName(opts.harness)) !== "codex") {
      throw new Error("--codex-queue-bind requires --harness=codex.");
    }
  } catch (err) {
    fail(err);
  }
  const { client, activeHarness, dataDir } = makeCliClient(opts, { autoConnect: true, isDaemon: true, codexQueueBindings });
  const mailboxes = client.listLocalMailboxes().map((m) => m.displayCode);
  client.on("codex_queue", (receipt) => process.stdout.write(JSON.stringify({ event: "codex_queue", ...receipt }) + "\n"));

  process.stdout.write(
    JSON.stringify({
      status: "listening",
      harness: activeHarness,
      dataDir,
      baseUrl: client.baseUrl,
      mailboxes,
    }) + "\n",
  );

  const stop = () => {
    client.shutdown();
    process.exit(0);
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  const keepalive = setInterval(() => {}, 60_000);
  process.on("exit", () => clearInterval(keepalive));
} else if (cmd === "install") {
  const { positional, opts } = parseFlags(cmdArgs);
  const target = positional[0];
  if (!target) {
    process.stderr.write("Error: missing client target. Example: who-mcp install claude\n");
    process.exit(1);
  }
  try {
    const result = installForClient(target, opts);
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  } catch (err) {
    fail(err);
  }
} else if (cmd === "print-config") {
  const { positional, opts } = parseFlags(cmdArgs);
  const target = positional[0];
  if (!target) {
    process.stderr.write("Error: missing client target. Example: who-mcp print-config codex\n");
    process.exit(1);
  }
  try {
    const result = buildClientConfigSnippets(target, opts);
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  } catch (err) {
    fail(err);
  }
} else if (cmd === "doctor") {
  const { opts } = parseFlags(cmdArgs);
  const activeHarness = normalizeHarnessName(opts.harness) || detectHarness() || null;
  const dataDir = resolveDataDir(opts.dataDir, activeHarness);
  let updateInfo;
  let updateCheckError = null;
  if (opts.checkUpdate) {
    try {
      updateInfo = await checkLatestPluginVersion({
        baseUrl: opts.baseUrl || process.env.WHO_BASE_URL || "https://who.igent.dev",
        dataDir,
        harness: activeHarness,
      });
    } catch (err) {
      updateCheckError = err instanceof Error ? err.message : String(err);
    }
  }
  const report = runDoctor({
    dataDir,
    harness: activeHarness,
    ...(updateInfo !== undefined ? { updateInfo } : {}),
    ...(updateCheckError ? { updateCheckError } : {}),
  });
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  process.exit(report.ok ? 0 : 1);
} else {
  // Default mode: start MCP stdio server (backwards-compatible with direct stdio invocations)
  runMcpServer();
}
