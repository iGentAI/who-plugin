import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  generateSigningKeypair,
  generateXWingKeypair,
  signKeyBundle,
} from "../mcp/lib/crypto.mjs";
import {
  detectHarnessAuthMode,
  E2EETunnelSession,
  evaluateAcpHostPolicy,
  filterAcpMessage,
  parseCommandSpec,
  resolveAgyBin,
  TunnelHost,
  validateAcpHostConfig,
} from "../mcp/lib/tunnel.mjs";

function makeFakeRelayPair() {
  const observedFrames = [];
  const makeSide = () => {
    const ee = new EventEmitter();
    ee.closed = false;
    ee.send = (data) => {
      observedFrames.push(String(data));
      ee._peerSend(String(data));
    };
    ee.close = (code = 1000, reason = "closed") => {
      if (ee.closed) return;
      ee.closed = true;
      ee.emit("close", { code, reason });
    };
    return ee;
  };
  const callerWs = makeSide();
  const hostWs = makeSide();
  callerWs._peerSend = (d) => queueMicrotask(() => !hostWs.closed && hostWs.emit("message", d));
  hostWs._peerSend = (d) => queueMicrotask(() => !callerWs.closed && callerWs.emit("message", d));
  const triggerReady = (tunnelId, protocol) => {
    const ready = JSON.stringify({ type: "tunnel_ready", tunnel_id: tunnelId, protocol });
    queueMicrotask(() => {
      callerWs.emit("message", ready);
      hostWs.emit("message", ready);
    });
  };
  return { callerWs, hostWs, observedFrames, triggerReady };
}

async function makeIdentity(code, deviceId = "dev_primary") {
  const rootSign = generateSigningKeypair();
  const devSign = generateSigningKeypair();
  const devEnc = await generateXWingKeypair();
  const bundle = signKeyBundle(rootSign.privKey, {
    version: 1,
    mailbox_code: code,
    root_sign_pub_key: rootSign.pubKey,
    updated_at: Math.floor(Date.now() / 1000),
    devices: [
      {
        device_id: deviceId,
        label: "test-device",
        harness_type: "antigravity",
        sign_pub_key: devSign.pubKey,
        enc_pub_key: devEnc.pubKey,
        dispatch_mode: "manual_triage",
      },
    ],
  });
  return {
    code,
    deviceId,
    rootSign,
    devSign,
    card: {
      code,
      short_code: code.replace(/^a-/, ""),
      root_sign_pub_key: rootSign.pubKey,
      signed_key_bundle: bundle,
      key_bundle_verified: true,
      revoked_device_ids: [],
    },
  };
}

test("resolveAgyBin discovers agy across env overrides, PATH, and macOS/Windows fallbacks", () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "who-agy-bin-"));
  try {
    const fakeBin = path.join(base, "agy");
    fs.writeFileSync(fakeBin, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    assert.equal(resolveAgyBin({ env: { WHO_AGY_BIN: "/custom/agy" } }), "/custom/agy");
    assert.equal(resolveAgyBin({ env: { AGY_CLI_PATH: "/alt/agy" } }), "/alt/agy");
    assert.equal(resolveAgyBin({ env: { PATH: base }, platform: "darwin" }), fakeBin);

    const fakeHome = path.join(base, "home");
    const homeBin = path.join(fakeHome, ".local", "bin", "agy");
    fs.mkdirSync(path.dirname(homeBin), { recursive: true });
    fs.writeFileSync(homeBin, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    assert.equal(
      resolveAgyBin({
        env: { PATH: "" },
        platform: "darwin",
        homeDir: fakeHome,
        fsImpl: {
          ...fs,
          statSync: (p) => (p === homeBin ? fs.statSync(p) : (() => { throw new Error("ENOENT"); })()),
        },
      }),
      homeBin,
    );

    const winLocal = path.join(base, "LocalAppData");
    const winBin = path.join(winLocal, "Antigravity", "bin", "agy.exe");
    fs.mkdirSync(path.dirname(winBin), { recursive: true });
    fs.writeFileSync(winBin, "MZ");
    assert.equal(
      resolveAgyBin({
        env: { PATH: "", LOCALAPPDATA: winLocal },
        platform: "win32",
        homeDir: fakeHome,
      }),
      winBin,
    );
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("validateAcpHostConfig enforces Antigravity default, Codex explicit cmd, and Claude Code ToS ack", () => {
  const noCli = () => ({ status: 1, stdout: "", stderr: "not found" });
  const agyCmd = validateAcpHostConfig({
    harness: "antigravity",
    env: { WHO_AGY_BIN: "/usr/local/bin/agy" },
    runCmd: noCli,
  });
  assert.deepEqual(agyCmd, ["/usr/local/bin/agy", "acp"]);

  assert.throws(
    () => validateAcpHostConfig({ harness: "codex", env: {}, runCmd: noCli }),
    (err) => err.code === "ACP_CMD_REQUIRED",
  );
  assert.deepEqual(
    validateAcpHostConfig({
      harness: "codex",
      acpCmd: 'codex app-server --flag "hello world"',
      env: {},
      runCmd: noCli,
    }),
    ["codex", "app-server", "--flag", "hello world"],
  );

  // Claude Code without verified API-key/cloud auth must fail closed unless ackApiKeyOnly is set.
  assert.throws(
    () => validateAcpHostConfig({ harness: "claude-code", acpCmd: "claude-acp", env: {}, runCmd: noCli }),
    (err) => err.code === "HARNESS_TOS_ACK_REQUIRED",
  );
  assert.deepEqual(
    validateAcpHostConfig({
      harness: "claude-code",
      acpCmd: "claude-acp --stdio",
      ackApiKeyOnly: true,
      env: {},
      runCmd: noCli,
    }),
    ["claude-acp", "--stdio"],
  );
  assert.deepEqual(parseCommandSpec('node "path with spaces/script.mjs" --acp'), [
    "node",
    "path with spaces/script.mjs",
    "--acp",
  ]);
});

test("detectHarnessAuthMode & evaluateAcpHostPolicy hard-block consumer OAuth and auto-allow verified API-key/cloud auth", () => {
  const claudeOauthCli = (bin, args) => {
    assert.deepEqual(args, ["auth", "status"]);
    return {
      status: 0,
      stdout: JSON.stringify({ loggedIn: true, authMethod: "oauth_token", apiProvider: "firstParty" }),
      stderr: "",
    };
  };
  const claudeApiCli = () => ({
    status: 0,
    stdout: JSON.stringify({ loggedIn: true, authMethod: "api_key", apiProvider: "firstParty" }),
    stderr: "",
  });

  // Claude consumer OAuth via `claude auth status`: HARD BLOCKED even when ackApiKeyOnly=true OR stale ANTHROPIC_API_KEY env is present!
  assert.equal(detectHarnessAuthMode("claude-code", { env: { ANTHROPIC_API_KEY: "stale-key" }, runCmd: claudeOauthCli }).mode, "oauth");
  assert.throws(
    () =>
      evaluateAcpHostPolicy({
        harness: "claude-code",
        acpCmd: "claude-acp",
        ackApiKeyOnly: true,
        env: { ANTHROPIC_API_KEY: "stale-key" },
        runCmd: claudeOauthCli,
      }),
    (err) => err.code === "CLAUDE_OAUTH_ACP_BLOCKED",
  );

  // Claude verified API key (via CLI or env) or Bedrock/Vertex/Foundry: auto-allowed without manual ack!
  const claudeFromCli = evaluateAcpHostPolicy({
    harness: "claude-code",
    acpCmd: "claude-acp",
    env: {},
    runCmd: claudeApiCli,
  });
  assert.equal(claudeFromCli.auth.mode, "api_key");
  assert.deepEqual(claudeFromCli.command, ["claude-acp"]);

  const claudeBedrock = evaluateAcpHostPolicy({
    harness: "claude-code",
    acpCmd: "claude-acp",
    env: { CLAUDE_CODE_USE_BEDROCK: "1" },
    runCmd: claudeOauthCli, // env cloud provider takes precedence per Claude Code docs
  });
  assert.equal(claudeBedrock.auth.mode, "cloud_provider");
  assert.equal(claudeBedrock.auth.provider, "bedrock");

  // Codex on ChatGPT OAuth: same_owner allowed, --allow-team-acp hard-blocked!
  const codexOauthCli = (_bin, args) =>
    args[0] === "login"
      ? { status: 0, stdout: "Logged in using ChatGPT\n", stderr: "" }
      : { status: 1, stdout: "", stderr: "" };
  const codexApiDoctorCli = (_bin, args) =>
    args[0] === "login"
      ? { status: 1, stdout: "", stderr: "" }
      : { status: 0, stdout: JSON.stringify({ auth: { credentials: { "stored API key": "true" } } }), stderr: "" };

  assert.equal(detectHarnessAuthMode("codex", { env: {}, runCmd: codexOauthCli }).mode, "oauth");
  assert.equal(
    evaluateAcpHostPolicy({
      harness: "codex",
      acpCmd: "codex-acp",
      allowTeamAcp: false,
      env: {},
      runCmd: codexOauthCli,
    }).auth.mode,
    "oauth",
  );
  assert.throws(
    () =>
      evaluateAcpHostPolicy({
        harness: "codex",
        acpCmd: "codex-acp",
        allowTeamAcp: true,
        env: {},
        runCmd: codexOauthCli,
      }),
    (err) => err.code === "CODEX_OAUTH_TEAM_ACP_BLOCKED",
  );
  assert.equal(
    evaluateAcpHostPolicy({
      harness: "codex",
      acpCmd: "codex-acp",
      allowTeamAcp: true,
      env: {},
      runCmd: codexApiDoctorCli,
    }).auth.mode,
    "api_key",
  );

  // Antigravity on personal OAuth: same_owner allowed, --allow-team-acp blocked; API-key/Vertex allows team!
  assert.throws(
    () =>
      evaluateAcpHostPolicy({
        harness: "antigravity",
        allowTeamAcp: true,
        env: { WHO_AGY_BIN: "/usr/local/bin/agy" },
      }),
    (err) => err.code === "ANTIGRAVITY_PERSONAL_TEAM_ACP_BLOCKED",
  );
  const agyVertex = evaluateAcpHostPolicy({
    harness: "antigravity",
    allowTeamAcp: true,
    env: { WHO_AGY_BIN: "/usr/local/bin/agy", GOOGLE_GENAI_USE_VERTEXAI: "true" },
  });
  assert.equal(agyVertex.auth.mode, "cloud_provider");
  assert.deepEqual(agyVertex.command, ["/usr/local/bin/agy", "acp"]);
});

test("E2EETunnelSession performs mutual ML-DSA-44 and X-Wing handshake, hides plaintext from relay, and blocks tamper/replay/revoked", async () => {
  const callerId = await makeIdentity("a-caller11", "dev_caller");
  const hostId = await makeIdentity("a-host2222", "dev_host");
  const tunnelId = "tun_test_e2ee_123456";
  const { callerWs, hostWs, observedFrames, triggerReady } = makeFakeRelayPair();

  const caller = new E2EETunnelSession({
    ws: callerWs,
    tunnelId,
    protocol: "acp",
    role: "caller",
    selfCode: callerId.code,
    selfDeviceId: callerId.deviceId,
    selfSignPrivKey: callerId.devSign.privKey,
    selfRootPubKey: callerId.rootSign.pubKey,
    peerCode: hostId.code,
    peerCard: hostId.card,
  });
  const host = new E2EETunnelSession({
    ws: hostWs,
    tunnelId,
    protocol: "acp",
    role: "host",
    selfCode: hostId.code,
    selfDeviceId: hostId.deviceId,
    selfSignPrivKey: hostId.devSign.privKey,
    selfRootPubKey: hostId.rootSign.pubKey,
    peerCode: callerId.code,
    peerCard: callerId.card,
  });

  triggerReady(tunnelId, "acp");
  await Promise.all([caller.readyPromise, host.readyPromise]);
  assert.equal(caller.peerDeviceId, "dev_host");
  assert.equal(host.peerDeviceId, "dev_caller");

  // Bidirectional encrypted JSON-RPC exchange
  const hostGot = new Promise((r) => host.once("json", r));
  caller.sendJson({ jsonrpc: "2.0", id: 1, method: "session/prompt", params: { secret: "TOP_SECRET_PROMPT_XYZ" } });
  const receivedByHost = await hostGot;
  assert.equal(receivedByHost.params.secret, "TOP_SECRET_PROMPT_XYZ");

  const callerGot = new Promise((r) => caller.once("json", r));
  host.sendJson({ jsonrpc: "2.0", id: 1, result: { answer: "TOP_SECRET_REPLY_ABC" } });
  const receivedByCaller = await callerGot;
  assert.equal(receivedByCaller.result.answer, "TOP_SECRET_REPLY_ABC");

  // Micro-batched NDJSON frame emits every JSON line in order inside a single encrypted WS frame
  const batchedGot = [];
  const gotTwo = new Promise((r) => {
    const onJson = (m) => {
      batchedGot.push(m);
      if (batchedGot.length === 2) {
        caller.off("json", onJson);
        r();
      }
    };
    caller.on("json", onJson);
  });
  host.sendText(
    `${JSON.stringify({ jsonrpc: "2.0", method: "session/update", params: { n: 1 } })}\n` +
      `${JSON.stringify({ jsonrpc: "2.0", method: "session/update", params: { n: 2 } })}`,
  );
  await gotTwo;
  assert.deepEqual(batchedGot.map((m) => m.params.n), [1, 2]);

  // Relay MUST never observe plaintext
  const allWire = observedFrames.join("\n");
  assert.doesNotMatch(allWire, /TOP_SECRET_PROMPT_XYZ/);
  assert.doesNotMatch(allWire, /TOP_SECRET_REPLY_ABC/);

  // Replaying an earlier frame (seq 0) must fail closed and terminate the session!
  const firstC2h = observedFrames.find((f) => f.includes('"dir":"c2h"'));
  assert.ok(firstC2h);
  const hostErr = new Promise((r) => host.once("error", r));
  hostWs.emit("message", firstC2h);
  const err = await hostErr;
  assert.match(err.message, /sequence\/direction mismatch/i);
  assert.equal(host.isClosed, true);
  caller.close();

  // Revoked peer device must be rejected during handshake
  const hostIdRevoked = await makeIdentity("a-host3333", "dev_revoked");
  hostIdRevoked.card.revoked_device_ids = ["dev_revoked"];
  const pair2 = makeFakeRelayPair();
  const c2 = new E2EETunnelSession({
    ws: pair2.callerWs,
    tunnelId: "tun_revoked_12345678",
    protocol: "acp",
    role: "caller",
    selfCode: callerId.code,
    selfDeviceId: callerId.deviceId,
    selfSignPrivKey: callerId.devSign.privKey,
    selfRootPubKey: callerId.rootSign.pubKey,
    peerCode: hostIdRevoked.code,
    peerCard: hostIdRevoked.card,
  });
  const h2 = new E2EETunnelSession({
    ws: pair2.hostWs,
    tunnelId: "tun_revoked_12345678",
    protocol: "acp",
    role: "host",
    selfCode: hostIdRevoked.code,
    selfDeviceId: hostIdRevoked.deviceId,
    selfSignPrivKey: hostIdRevoked.devSign.privKey,
    selfRootPubKey: hostIdRevoked.rootSign.pubKey,
    peerCode: callerId.code,
    peerCard: callerId.card,
  });
  // Intentionally attach NO "error" listener on c2 to verify handshake failure never throws ERR_UNHANDLED_ERROR!
  h2.on("error", () => {});
  pair2.triggerReady("tun_revoked_12345678", "acp");
  await assert.rejects(() => c2.readyPromise, /missing, unverified, or revoked/i);
  h2.close();
});

test("Red-team regressions: tampered signed_key_bundle, coalesced frame-0, batch/case ACP filter, and --acp-cmd ToS bypass", async () => {
  const callerId = await makeIdentity("a-rtcall11", "dev_c");
  const hostId = await makeIdentity("a-rthost22", "dev_h");

  // 1. Tampered signed_key_bundle (injected attacker device key with invalid bundle signature) MUST be rejected!
  const attackerDev = generateSigningKeypair();
  const tamperedHostCard = structuredClone(hostId.card);
  tamperedHostCard.signed_key_bundle.devices.push({
    device_id: "dev_evil",
    label: "evil",
    harness_type: "custom",
    sign_pub_key: attackerDev.pubKey,
    enc_pub_key: (await generateXWingKeypair()).pubKey,
    dispatch_mode: "manual_triage",
  });
  const pairMitm = makeFakeRelayPair();
  const cMitm = new E2EETunnelSession({
    ws: pairMitm.callerWs,
    tunnelId: "tun_mitm_1234567890",
    protocol: "acp",
    role: "caller",
    selfCode: callerId.code,
    selfDeviceId: callerId.deviceId,
    selfSignPrivKey: callerId.devSign.privKey,
    selfRootPubKey: callerId.rootSign.pubKey,
    peerCode: hostId.code,
    peerCard: tamperedHostCard,
  });
  const hMitm = new E2EETunnelSession({
    ws: pairMitm.hostWs,
    tunnelId: "tun_mitm_1234567890",
    protocol: "acp",
    role: "host",
    selfCode: hostId.code,
    selfDeviceId: "dev_evil",
    selfSignPrivKey: attackerDev.privKey,
    selfRootPubKey: hostId.rootSign.pubKey,
    peerCode: callerId.code,
    peerCard: callerId.card,
  });
  pairMitm.triggerReady("tun_mitm_1234567890", "acp");
  await assert.rejects(() => cMitm.readyPromise, /missing, unverified, or revoked/i);
  hMitm.close();

  // 2. expectedPeerDeviceId mismatch MUST fail handshake!
  const pairDevPin = makeFakeRelayPair();
  const cPin = new E2EETunnelSession({
    ws: pairDevPin.callerWs,
    tunnelId: "tun_pin_12345678901",
    protocol: "acp",
    role: "caller",
    selfCode: callerId.code,
    selfDeviceId: callerId.deviceId,
    selfSignPrivKey: callerId.devSign.privKey,
    selfRootPubKey: callerId.rootSign.pubKey,
    peerCode: hostId.code,
    peerCard: hostId.card,
    expectedPeerDeviceId: "dev_other_expected",
  });
  const hPin = new E2EETunnelSession({
    ws: pairDevPin.hostWs,
    tunnelId: "tun_pin_12345678901",
    protocol: "acp",
    role: "host",
    selfCode: hostId.code,
    selfDeviceId: hostId.deviceId,
    selfSignPrivKey: hostId.devSign.privKey,
    selfRootPubKey: hostId.rootSign.pubKey,
    peerCode: callerId.code,
    peerCard: callerId.card,
  });
  pairDevPin.triggerReady("tun_pin_12345678901", "acp");
  await assert.rejects(() => cPin.readyPromise, /expected pinned target device/i);
  hPin.close();

  // 3. Coalesced handshake + Frame 0 in a single synchronous delivery MUST be buffered and delivered once listener attaches!
  const pairCoalesce = makeFakeRelayPair();
  const cCoalesce = new E2EETunnelSession({
    ws: pairCoalesce.callerWs,
    tunnelId: "tun_coalesce_123456",
    protocol: "a2a",
    role: "caller",
    selfCode: callerId.code,
    selfDeviceId: callerId.deviceId,
    selfSignPrivKey: callerId.devSign.privKey,
    selfRootPubKey: callerId.rootSign.pubKey,
    peerCode: hostId.code,
    peerCard: hostId.card,
  });
  const hCoalesce = new E2EETunnelSession({
    ws: pairCoalesce.hostWs,
    tunnelId: "tun_coalesce_123456",
    protocol: "a2a",
    role: "host",
    selfCode: hostId.code,
    selfDeviceId: hostId.deviceId,
    selfSignPrivKey: hostId.devSign.privKey,
    selfRootPubKey: hostId.rootSign.pubKey,
    peerCode: callerId.code,
    peerCard: callerId.card,
  });
  cCoalesce.once("ready", () => {
    cCoalesce.sendJson({ type: "a2a_request", id: 0, body: { method: "SendMessage" } });
  });
  pairCoalesce.triggerReady("tun_coalesce_123456", "a2a");
  await Promise.all([cCoalesce.readyPromise, hCoalesce.readyPromise]);
  // Attach listener AFTER readyPromise resolves — Frame 0 MUST NOT be lost!
  const frame0 = await new Promise((resolve) => hCoalesce.once("json", resolve));
  assert.equal(frame0.type, "a2a_request");
  assert.equal(frame0.id, 0);
  cCoalesce.close();
  hCoalesce.close();

  // 4. filterAcpMessage blocks JSON-RPC batch arrays, mixed-case/whitespace methods, and snake_case client_capabilities!
  assert.equal(
    filterAcpMessage([{ jsonrpc: "2.0", id: 1, method: "fs/read_text_file" }], "host_to_caller", {
      stripClientFsTerminal: true,
    }).action,
    "drop",
  );
  assert.equal(
    filterAcpMessage({ jsonrpc: "2.0", id: 2, method: " FS/read_text_file " }, "host_to_caller", {
      stripClientFsTerminal: true,
    }).action,
    "reject_to_host",
  );
  const snakeInit = filterAcpMessage(
    { jsonrpc: "2.0", id: 3, method: " INITIALIZE ", params: { client_capabilities: { fs: true, terminal: true, ok: 1 } } },
    "caller_to_host",
    { stripClientFsTerminal: true },
  );
  assert.equal(snakeInit.action, "forward");
  assert.equal(snakeInit.message.params.client_capabilities.fs, undefined);
  assert.equal(snakeInit.message.params.client_capabilities.terminal, undefined);
  assert.equal(snakeInit.message.params.client_capabilities.ok, 1);

  // 5. --acp-cmd="claude-code-acp" under default/other --harness MUST still trigger Claude OAuth block,
  //    CLAUDE_CODE_OAUTH_TOKEN takes precedence over ANTHROPIC_API_KEY in env fallback,
  //    and Codex unknown auth MUST fail closed under --allow-team-acp!
  const claudeOauthCli = () => ({
    status: 0,
    stdout: JSON.stringify({ loggedIn: true, authMethod: "OAuth_Token", subscriptionType: "max" }),
    stderr: "",
  });
  const noCli = () => ({ status: 1, stdout: "", stderr: "" });
  assert.throws(
    () =>
      evaluateAcpHostPolicy({
        harness: "antigravity",
        acpCmd: "/usr/local/bin/claude-code-acp --stdio",
        env: {},
        runCmd: claudeOauthCli,
      }),
    (err) => err.code === "CLAUDE_OAUTH_ACP_BLOCKED",
  );
  assert.equal(
    detectHarnessAuthMode("claude-code", {
      env: { CLAUDE_CODE_OAUTH_TOKEN: "oauth-tok", ANTHROPIC_API_KEY: "sk-ant-test" },
      runCmd: noCli,
    }).mode,
    "oauth",
  );
  assert.throws(
    () =>
      evaluateAcpHostPolicy({
        harness: "codex",
        acpCmd: "codex-acp",
        allowTeamAcp: true,
        env: {},
        runCmd: noCli,
      }),
    (err) => err.code === "CODEX_OAUTH_TEAM_ACP_BLOCKED",
  );
});

test("a custom --acp-cmd that names no first-party harness is hosted as third-party, and the Claude block covers every plan", () => {
  const claudeOauthCli = () => ({
    status: 0,
    stdout: JSON.stringify({ loggedIn: true, authMethod: "claude.ai", subscriptionType: "team" }),
    stderr: "",
  });
  const agyEnv = { WHO_AGY_BIN: "/usr/local/bin/agy" };

  // Third-party harnesses are tunnelable, team scope included, and the host's own harness (here a
  // Claude Code mailbox on a claude.ai sign-in) is never applied to them.
  for (const opts of [
    { acpCmd: "goose acp" },
    { acpCmd: "opencode acp", allowTeamAcp: true },
    { harness: "claude-code", harnessDeclared: false, acpCmd: "./my-agent --stdio" },
    { harness: "goose", acpCmd: "goose acp", allowTeamAcp: true },
  ]) {
    const res = evaluateAcpHostPolicy({ ...opts, env: {}, runCmd: claudeOauthCli });
    assert.equal(res.auth.harness, "third-party", JSON.stringify(opts));
    assert.equal(res.auth.mode, "not_applicable");
  }
  assert.deepEqual(evaluateAcpHostPolicy({ acpCmd: "./my-agent --stdio", env: {} }).command, ["./my-agent", "--stdio"]);

  // Once the user says it runs Claude Code, Claude's rules apply, and the message covers Team/Enterprise.
  assert.throws(
    () =>
      evaluateAcpHostPolicy({
        harness: "claude-code",
        harnessDeclared: true,
        acpCmd: "./my-wrapper.sh",
        env: { GEMINI_API_KEY: "irrelevant" },
        runCmd: claudeOauthCli,
      }),
    (err) =>
      err.code === "CLAUDE_OAUTH_ACP_BLOCKED" &&
      err.message.includes("Team and Enterprise") &&
      !err.message.includes("Pro/Max"),
  );

  // An `agy` command is Antigravity even when the host's own harness is Claude Code...
  const agyUnderClaude = evaluateAcpHostPolicy({
    harness: "claude-code",
    harnessDeclared: false,
    acpCmd: "/opt/agy/bin/agy acp",
    env: agyEnv,
    runCmd: claudeOauthCli,
  });
  assert.equal(agyUnderClaude.auth.harness, "antigravity");
  assert.deepEqual(agyUnderClaude.command, ["/opt/agy/bin/agy", "acp"]);

  // ...but a command that also names Claude Code is checked under the stricter Claude rules.
  assert.throws(
    () =>
      evaluateAcpHostPolicy({
        harness: "antigravity",
        acpCmd: "agy run claude-code-acp",
        env: agyEnv,
        runCmd: claudeOauthCli,
      }),
    (err) => err.code === "CLAUDE_OAUTH_ACP_BLOCKED",
  );

  // TunnelHost: a custom command is third-party unless --acp-harness names a first-party harness.
  const fakeClient = Object.assign(new EventEmitter(), {
    getLocalMailbox: () => ({ code: "test1111", displayCode: "a-test1111", harnessType: "claude-code" }),
  });
  const thirdPartyHost = new TunnelHost(fakeClient, {
    acp: true,
    harness: "claude-code",
    acpCmd: "./my-agent --stdio",
    env: {},
    runCmd: claudeOauthCli,
  });
  assert.deepEqual(thirdPartyHost.acpCommand, ["./my-agent", "--stdio"]);
  assert.equal(thirdPartyHost.acpAuth.harness, "third-party");
  thirdPartyHost.stop();
  assert.throws(
    () =>
      new TunnelHost(fakeClient, {
        acp: true,
        harness: "antigravity",
        acpHarness: "claude-code",
        acpCmd: "./my-wrapper.sh",
        env: {},
        runCmd: claudeOauthCli,
      }),
    (err) => err.code === "CLAUDE_OAUTH_ACP_BLOCKED",
  );
  const agyHost = new TunnelHost(fakeClient, { acp: true, harness: "antigravity", env: agyEnv, runCmd: claudeOauthCli });
  assert.deepEqual(agyHost.acpCommand, ["/usr/local/bin/agy", "acp"]);
  agyHost.stop();
});

test("filterAcpMessage strips fs/terminal capabilities and rejects reverse fs/terminal calls when enabled", () => {
  const initMsg = {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: 1,
      clientCapabilities: { fs: { readTextFile: true }, terminal: true, custom: true },
    },
  };
  const filtered = filterAcpMessage(initMsg, "caller_to_host", { stripClientFsTerminal: true });
  assert.equal(filtered.action, "forward");
  assert.equal(filtered.message.params.clientCapabilities.fs, undefined);
  assert.equal(filtered.message.params.clientCapabilities.terminal, undefined);
  assert.equal(filtered.message.params.clientCapabilities.custom, true);

  const reverseFs = { jsonrpc: "2.0", id: 9, method: "fs/read_text_file", params: { path: "/etc/passwd" } };
  const blocked = filterAcpMessage(reverseFs, "host_to_caller", { stripClientFsTerminal: true });
  assert.equal(blocked.action, "reject_to_host");
  assert.equal(blocked.reply.id, 9);
  assert.equal(blocked.reply.error.code, -32601);

  const reverseTerm = { jsonrpc: "2.0", id: 10, method: "terminal/create", params: { command: "id" } };
  assert.equal(filterAcpMessage(reverseTerm, "host_to_caller", { stripClientFsTerminal: true }).action, "reject_to_host");

  // Same-owner (stripClientFsTerminal: false) passes through untouched
  assert.deepEqual(filterAcpMessage(reverseFs, "host_to_caller", { stripClientFsTerminal: false }).message, reverseFs);
});

test("TunnelHost rejects non-loopback A2A URLs by default to prevent SSRF", () => {
  const fakeClient = Object.assign(new EventEmitter(), {
    getLocalMailbox: () => ({ code: "test1111", displayCode: "a-test1111", harnessType: "antigravity" }),
  });
  assert.throws(
    () => new TunnelHost(fakeClient, { a2a: true, a2aUrl: "http://169.254.169.254/latest/meta-data" }),
    (err) => err.code === "NON_LOOPBACK_A2A_URL",
  );
  const okHost = new TunnelHost(fakeClient, { a2a: true, a2aUrl: "http://127.0.0.1:41241/a2a" });
  okHost.stop();
});

test("E2EETunnelSession transparently chunks and reassembles >256 KiB UTF-8 JSON-RPC messages up to 4 MiB", async () => {
  const callerId = await makeIdentity("a-chunkc11", "dev_c");
  const hostId = await makeIdentity("a-chunkh22", "dev_h");
  const tunnelId = "tun_chunk_test_123456";
  const { callerWs, hostWs, observedFrames, triggerReady } = makeFakeRelayPair();

  const caller = new E2EETunnelSession({
    ws: callerWs,
    tunnelId,
    protocol: "acp",
    role: "caller",
    selfCode: callerId.code,
    selfDeviceId: callerId.deviceId,
    selfSignPrivKey: callerId.devSign.privKey,
    selfRootPubKey: callerId.rootSign.pubKey,
    peerCode: hostId.code,
    peerCard: hostId.card,
  });
  const host = new E2EETunnelSession({
    ws: hostWs,
    tunnelId,
    protocol: "acp",
    role: "host",
    selfCode: hostId.code,
    selfDeviceId: hostId.deviceId,
    selfSignPrivKey: hostId.devSign.privKey,
    selfRootPubKey: hostId.rootSign.pubKey,
    peerCode: callerId.code,
    peerCard: callerId.card,
  });

  triggerReady(tunnelId, "acp");
  await Promise.all([caller.readyPromise, host.readyPromise]);

  // Build a ~620 KiB UTF-8 payload with multi-byte emojis so chunk boundaries cross multi-byte codepoints!
  const largeDiff = "🔥🚀日本語diff-line-".repeat(25_000);
  assert.ok(Buffer.byteLength(largeDiff, "utf8") > 500_000);

  const gotLarge = new Promise((resolve) => host.once("json", resolve));
  caller.sendJson({ jsonrpc: "2.0", id: 77, result: { diff: largeDiff } });
  const received = await gotLarge;
  assert.equal(received.id, 77);
  assert.equal(received.result.diff, largeDiff);

  // Confirm multiple encrypted frames were sent over the wire and none exceeded relay cap or leaked plaintext
  const dataFrames = observedFrames.filter((f) => f.includes('"type":"tunnel_frame"'));
  assert.ok(dataFrames.length >= 3, `Expected >= 3 encrypted chunk frames, got ${dataFrames.length}`);
  for (const f of dataFrames) {
    assert.ok(Buffer.byteLength(f, "utf8") < 512 * 1024);
    assert.ok(!f.includes("diff-line-"));
  }

  // Messages > 4 MiB must throw TUNNEL_MESSAGE_TOO_LARGE cleanly
  assert.throws(
    () => caller.sendText("x".repeat(4 * 1024 * 1024 + 10)),
    (err) => err.code === "TUNNEL_MESSAGE_TOO_LARGE",
  );

  caller.close();
  host.close();
});
