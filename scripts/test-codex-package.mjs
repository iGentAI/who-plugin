import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { checkThreads } from "./check-codex-threads.mjs";

const PLUGIN_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json";
const MCP_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json";
const ALLOWED_PLUGIN_ROOT_KEYS = new Set([
  "$schema",
  "name",
  "version",
  "description",
  "author",
  "homepage",
  "repository",
  "license",
  "keywords",
  "extensions",
]);
const ALLOWED_STDIO_KEYS = new Set(["type", "command", "args", "env", "cwd"]);

const root = path.resolve(process.argv[2]);
const manifest = JSON.parse(fs.readFileSync(path.join(root, "plugin.json"), "utf8"));
const mcpDoc = JSON.parse(fs.readFileSync(path.join(root, "mcp.json"), "utf8"));

assert.equal(manifest.$schema, PLUGIN_SCHEMA, "root plugin.json must use Agent Plugins 1.0.0 schema");
for (const key of Object.keys(manifest)) {
  assert.ok(ALLOWED_PLUGIN_ROOT_KEYS.has(key), `Unexpected root plugin.json field: ${key}`);
}
assert.equal(mcpDoc.$schema, MCP_SCHEMA, "root mcp.json must use Agent Plugins 1.0.0 MCP schema");

const openai = manifest.extensions?.["com.openai"];
assert.ok(openai && typeof openai === "object", "extensions['com.openai'] must be present");
const iface = openai.interface;
assert.ok(iface && typeof iface === "object", "extensions['com.openai'].interface must be present");
assert.ok(iface.displayName.length > 0 && iface.displayName.length <= 30, "displayName must be <= 30 chars");
assert.ok(iface.shortDescription.length > 0 && iface.shortDescription.length <= 30, "shortDescription must be <= 30 chars");
assert.ok(iface.longDescription.length > 0 && iface.longDescription.length <= 4000, "longDescription must be <= 4000 chars");
assert.ok(iface.defaultPrompt.length <= 3 && iface.defaultPrompt.every((p) => p.length <= 128 && !p.includes("@")));
for (const urlField of ["websiteURL", "supportURL", "privacyPolicyURL", "termsOfServiceURL"]) {
  assert.equal(new URL(iface[urlField]).protocol, "https:", `${urlField} must be HTTPS`);
}
for (const assetField of ["composerIcon", "logo"]) {
  assert.match(iface[assetField], /^\.\//, `${assetField} must start with ./`);
  assert.ok(fs.existsSync(path.join(root, iface[assetField])), `Missing ${iface[assetField]}`);
}
assert.match(openai.onboardingSkill, /^\.\//);
assert.ok(fs.existsSync(path.join(root, openai.onboardingSkill)), `Missing onboardingSkill ${openai.onboardingSkill}`);
assert.ok(fs.existsSync(path.join(root, "skills/who/SKILL.md")), "Missing skills/who/SKILL.md");

const who = mcpDoc.mcpServers?.who;
assert.ok(who && typeof who === "object", "mcpServers.who must be present");

if (who.type === "streamable-http") {
  assert.equal(who.url, "https://who.igent.dev/mcp");
  assert.equal(fs.existsSync(path.join(root, "hooks")), false, "Remote directory packages must not contain hooks");
  assert.equal(fs.existsSync(path.join(root, "bin")), false, "Remote directory packages must not contain local binaries");
  assert.equal(openai.hooks, undefined, "Remote directory packages must not declare hooks");
  const auth = who.extensions?.["com.openai"]?.auth;
  assert.equal(auth?.type, "mixed");
  assert.equal(auth?.authorizationUrl, "https://who.igent.dev/oauth/authorize");
  assert.equal(auth?.tokenUrl, "https://who.igent.dev/oauth/token");
  assert.deepEqual(auth?.client, { mode: "cimd" });
  assert.equal(openai.review?.test_cases?.positive?.length, 5);
  assert.equal(openai.review?.test_cases?.negative?.length, 3);
  assert.equal(openai.review?.commerce, false);
  console.log("Packaged Who remote Agent Plugins 1.0.0 bundle passed validation.");
  process.exit(0);
}

assert.equal(who.type, "stdio");
for (const key of Object.keys(who)) {
  assert.ok(ALLOWED_STDIO_KEYS.has(key), `Disallowed Agent Plugins 1.0.0 stdio key: ${key}`);
}
assert.match(who.cwd, /^(?:\.\/|\$\{PLUGIN_ROOT\}(?:\/|$)|\$\{PLUGIN_DATA\}(?:\/|$))/, "cwd must match Agent Plugins 1.0.0 schema");

const executable = path.join(root, who.command);
const hasHooks = Boolean(openai.hooks);
if (!hasHooks) {
  assert.equal(openai.review?.test_cases?.positive?.length, 5);
  assert.equal(openai.review?.test_cases?.negative?.length, 3);
  assert.equal(openai.review?.commerce, false);
}
const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "who-codex-package-"));
try {
  const emptyPath = path.join(temporary, "empty-path");
  fs.mkdirSync(emptyPath);
  const env = {
    PATH: emptyPath,
    HOME: temporary,
    USERPROFILE: temporary,
    ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
    WHO_DISABLE_KEYCHAIN: "1",
    WHO_DATA_DIR: path.join(temporary, "data"),
  };
  fs.writeFileSync(path.join(temporary, ".env"), "WHO_DATA_DIR=wrong-data-dir\n");
  fs.writeFileSync(path.join(temporary, "bunfig.toml"), 'preload = ["./invalid-preload.mjs"]\n');
  const requests = [
    { id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "package-smoke", version: "1" } } },
    { method: "notifications/initialized" },
    { id: 2, method: "resources/read", params: { uri: "ui://who/dashboard.html" } },
    { id: 3, method: "tools/list", params: {} },
  ];
  const wire = (request) => JSON.stringify({ jsonrpc: "2.0", ...request }) + "\n";
  let replies;
  if (hasHooks) {
    const marketplace = JSON.parse(fs.readFileSync(path.join(root, ".agents/plugins/marketplace.json"), "utf8"));
    assert.equal(marketplace.plugins.find((p) => p.name === manifest.name)?.source.path, "./");
    const run = spawnSync(executable, who.args, {
      cwd: temporary,
      env,
      encoding: "utf8",
      timeout: 15_000,
      input: requests.map(wire).join(""),
    });
    assert.equal(run.status, 0, run.error?.message || run.stderr);
    replies = run.stdout
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        try {
          return JSON.parse(line);
        } catch {
          throw new Error(`Packaged Who emitted invalid JSON-RPC output (${line.length} characters).`);
        }
      });
  } else {
    assert.equal(fs.existsSync(path.join(root, "hooks")), false);
    assert.equal(fs.existsSync(path.join(root, ".agents")), false);
    assert.ok(fs.statSync(executable).size <= 100 * 1024 * 1024);
    const child = spawn(executable, who.args, { cwd: temporary, env, windowsHide: true });
    const close = once(child, "close");
    child.stderr.resume();
    const stream = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
    const lines = stream[Symbol.asyncIterator]();
    const timer = setTimeout(() => child.kill(), 15_000);
    const request = async (msg) => {
      child.stdin.write(wire(msg));
      for (;;) {
        const { done, value } = await lines.next();
        if (done) break;
        const result = JSON.parse(value);
        if (result.id === msg.id) return result;
      }
      throw new Error(`Packaged Who did not answer ${msg.method}.`);
    };
    try {
      const started = await request(requests[0]);
      child.stdin.write(wire(requests[1]));
      replies = [started, await request(requests[2]), await request(requests[3])];
      const status = await request({ id: 4, method: "tools/call", params: { name: "inbox_status", arguments: {} } });
      assert.equal(status.result?.structuredContent?.runtime, "go");
    } finally {
      clearTimeout(timer);
      child.stdin.end();
      child.kill();
      await close;
    }
  }
  const info = replies.find((reply) => reply.id === 1)?.result?.serverInfo;
  assert.equal(info?.name, "who");
  assert.match(info.icons[0].src, /^data:image\/png;base64,/);
  const dashboard = replies.find((reply) => reply.id === 2)?.result?.contents[0];
  assert.match(dashboard?.text ?? "", /<title>Who/);
  assert.ok(dashboard.text.length > 10_000, "The executable should include the full dashboard.");
  const tools = replies.find((reply) => reply.id === 3)?.result?.tools ?? [];
  assert.ok(tools.length >= 10, "Packaged MCP server must expose tools");
  assert.ok(tools.some((t) => t.name === "inbox_pin_here"));
  for (const tc of openai.review?.test_cases?.positive ?? []) {
    for (const name of tc.tools_triggered.split(", ")) {
      assert.ok(tools.some((t) => t.name === name), "Review case uses unavailable tool " + name);
    }
  }
  await checkThreads(executable, who.args, temporary);
  for (const t of tools) {
    assert.equal(typeof t.annotations?.readOnlyHint, "boolean", `${t.name} missing readOnlyHint`);
    assert.equal(typeof t.annotations?.destructiveHint, "boolean", `${t.name} missing destructiveHint`);
    assert.equal(typeof t.annotations?.openWorldHint, "boolean", `${t.name} missing openWorldHint`);
  }

  if (hasHooks) {
    const hook = spawnSync(executable, ["hook", "--harness=codex"], {
      cwd: temporary,
      env,
      encoding: "utf8",
      timeout: 10_000,
      input: JSON.stringify({ hook_event_name: "Stop", session_id: "package-smoke", stop_hook_active: false }),
    });
    assert.equal(hook.status, 0, hook.error?.message || hook.stderr);
    assert.deepEqual(JSON.parse(hook.stdout), {});
  }
  console.log(`Packaged Who MCP and dashboard passed with an empty PATH (${hasHooks ? "manual hooks passed" : "hook-free Go package"}).`);
} finally {
  fs.rmSync(temporary, { recursive: true, force: true });
}
