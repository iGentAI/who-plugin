// Bun as Claude Code's runtime: which runtime the hook launcher picks, Bun never reading the
// project's bunfig.toml or .env (hooks and MCP server), and crypto interop between Bun and Node.
// Runs under Node or Bun. Set WHO_TEST_BUN / WHO_TEST_NODE to point at the other runtime.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { normalizeProjectRoot, projectKeyFor } from "../mcp/lib/projects.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const LAUNCHER = path.join(REPO_ROOT, "hooks", "launch.sh");
const posix = process.platform !== "win32";
const isBun = typeof Bun !== "undefined";

function which(name) {
  const res = spawnSync(posix ? "which" : "where", [name], { encoding: "utf8" });
  return res.status === 0 ? res.stdout.split(/\r?\n/)[0].trim() || null : null;
}
const BUN = isBun ? process.execPath : process.env.WHO_TEST_BUN || which("bun");
const NODE = !isBun ? process.execPath : process.env.WHO_TEST_NODE || which("node");
const nodeMajor = NODE ? Number(spawnSync(NODE, ["-p", "process.versions.node.split('.')[0]"], { encoding: "utf8" }).stdout) : 0;
const haveBun = Boolean(BUN) && spawnSync(BUN, ["--version"], { encoding: "utf8" }).status === 0;
const haveNode = nodeMajor >= 18;

function tmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

// A directory holding only the tools the launcher needs, so the real bun/node stay out of PATH.
function toolsDir(base) {
  const dir = path.join(base, "tools");
  fs.mkdirSync(dir);
  for (const t of ["cat"]) {
    const real = which(t);
    if (real) fs.symlinkSync(real, path.join(dir, t));
  }
  return dir;
}

function fakeRuntime(dir, name) {
  fs.mkdirSync(dir, { recursive: true });
  const p = path.join(dir, name);
  fs.writeFileSync(
    p,
    `#!/bin/sh\nprintf '%s\\n' "RUNTIME=${name}" "NOTICE=\${WHO_HOOK_NOTICE:-}" > "$LOG"\nfor a in "$@"; do printf 'ARG=%s\\n' "$a" >> "$LOG"; done\nprintf 'STDIN=' >> "$LOG"; cat >> "$LOG"\nprintf '{"ran":"${name}"}\\n'\n`,
    { mode: 0o755 },
  );
  return p;
}

function launch({ base, pathDirs, env = {}, payload, args = ["--harness=claude-code"] }) {
  const log = path.join(base, `run-${Math.random().toString(36).slice(2)}.log`);
  const res = spawnSync("/bin/sh", [LAUNCHER, ...args], {
    input: JSON.stringify(payload),
    env: { PATH: pathDirs.join(":"), HOME: path.join(base, "home"), LOG: log, ...env },
    encoding: "utf8",
  });
  assert.equal(res.status, 0, res.stderr);
  const lines = fs.existsSync(log) ? fs.readFileSync(log, "utf8").split("\n") : [];
  return {
    out: JSON.parse(res.stdout),
    runtime: lines.find((l) => l.startsWith("RUNTIME="))?.slice(8) || null,
    notice: lines.find((l) => l.startsWith("NOTICE="))?.slice(7) || "",
    args: lines.filter((l) => l.startsWith("ARG=")).map((l) => l.slice(4)),
    stdin: lines.find((l) => l.startsWith("STDIN="))?.slice(6) || "",
  };
}

const PROMPT = { hook_event_name: "UserPromptSubmit", session_id: "s-1", prompt: "hi" };
const START = { hook_event_name: "SessionStart", session_id: "s-1", source: "startup" };

test("launcher: Bun first, with flags that keep the project's bunfig.toml and .env out", { skip: !posix }, () => {
  const base = tmp("who-launch-");
  try {
    const tools = toolsDir(base);
    const both = path.join(base, "both");
    fakeRuntime(both, "bun");
    fakeRuntime(both, "node");
    const r = launch({ base, pathDirs: [both, tools], payload: PROMPT, env: { CLAUDE_PLUGIN_ROOT: REPO_ROOT } });
    assert.equal(r.runtime, "bun");
    assert.deepEqual(r.args, ["--no-env-file", `--config=${REPO_ROOT}/bunfig.toml`, `${REPO_ROOT}/hooks/inbox_hook.mjs`, "--harness=claude-code"]);
    assert.equal(r.stdin, JSON.stringify(PROMPT), "the hook payload reaches the runtime untouched");
    assert.deepEqual(r.out, { ran: "bun" });
    assert.equal(r.notice, "");

    // WHO_RUNTIME forces Node.
    assert.equal(launch({ base, pathDirs: [both, tools], payload: PROMPT, env: { WHO_RUNTIME: "node" } }).runtime, "node");

    // Bun installed but not on PATH (an app started from the Dock or Start menu): ~/.bun/bin.
    fakeRuntime(path.join(base, "home", ".bun", "bin"), "bun");
    const nodeOnly = path.join(base, "node-only");
    fakeRuntime(nodeOnly, "node");
    assert.equal(launch({ base, pathDirs: [nodeOnly, tools], payload: PROMPT }).runtime, "bun");
    fs.rmSync(path.join(base, "home", ".bun"), { recursive: true });

    // Only Node: the hook runs on Node, and in Claude Code SessionStart says the server needs Bun.
    const onNode = launch({ base, pathDirs: [nodeOnly, tools], payload: START, env: { CLAUDE_PLUGIN_ROOT: REPO_ROOT } });
    assert.equal(onNode.runtime, "node");
    assert.deepEqual(onNode.args, [`${REPO_ROOT}/hooks/inbox_hook.mjs`, "--harness=claude-code"]);
    assert.match(onNode.notice, /runs on Bun/);
    assert.equal(launch({ base, pathDirs: [nodeOnly, tools], payload: START }).notice, "", "not Claude Code: no notice");

    // Neither: one notice at session start, silence otherwise, never a failure.
    const none = launch({ base, pathDirs: [tools], payload: START });
    assert.equal(none.runtime, null);
    assert.match(none.out.systemMessage, /needs Bun/);
    assert.match(none.out.systemMessage, /bun\.sh/);
    assert.deepEqual(launch({ base, pathDirs: [tools], payload: PROMPT }).out, {});
    assert.deepEqual(launch({ base, pathDirs: [tools], payload: { hook_event_name: "Stop", session_id: "s-1" } }).out, {});

    // The shared SessionStart command (also used by Gemini CLI) passes its arguments through.
    assert.deepEqual(launch({ base, pathDirs: [both, tools], payload: START, args: ["--hint-ext="] }).args.slice(-1), ["--hint-ext="]);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("launcher --monitor: runs the monitor script, and with no runtime idles instead of exiting", { skip: !posix }, async () => {
  const base = tmp("who-launch-mon-");
  try {
    const tools = toolsDir(base);
    const both = path.join(base, "both");
    fakeRuntime(both, "bun");
    const args = ["--monitor", "--data-dir=/d", "--project-dir=/p"];
    const r = launch({ base, pathDirs: [both, tools], payload: {}, args });
    assert.equal(r.runtime, "bun");
    assert.deepEqual(r.args, ["--no-env-file", `--config=${REPO_ROOT}/bunfig.toml`, `${REPO_ROOT}/hooks/inbox_monitor.mjs`, ...args]);

    // No runtime: Claude Code would tell the model that the monitor exited, so it must keep running.
    const sleepBin = which("sleep");
    if (sleepBin) fs.symlinkSync(sleepBin, path.join(tools, "sleep"));
    const proc = spawn("/bin/sh", [LAUNCHER, ...args], { env: { PATH: tools, HOME: path.join(base, "home") }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    proc.stdout.on("data", (d) => (out += d));
    let exited = false;
    proc.on("exit", () => (exited = true));
    await new Promise((r) => setTimeout(r, 1500));
    assert.equal(exited, false, "the monitor must not exit");
    assert.equal(out, "", "and prints nothing");
    proc.kill();

    // But it does stop once Claude Code's process (CLAUDE_PID) is gone.
    const gone = spawnSync(process.execPath, ["-e", "0"]).pid;
    const orphan = spawn("/bin/sh", [LAUNCHER, ...args], { env: { PATH: tools, HOME: path.join(base, "home"), CLAUDE_PID: String(gone) }, stdio: "ignore" });
    const code = await new Promise((resolve) => {
      const t = setTimeout(() => resolve("still running"), 5000);
      orphan.on("exit", (c) => (clearTimeout(t), resolve(c)));
    });
    if (code === "still running") orphan.kill();
    assert.equal(code, 0);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("hook notice: SessionStart carries WHO_HOOK_NOTICE, other events do not", () => {
  const base = tmp("who-notice-");
  try {
    const run = (payload) =>
      JSON.parse(
        spawnSync(process.execPath, [path.join(REPO_ROOT, "hooks", "inbox_hook.mjs"), "--harness=claude-code", `--data-dir=${base}`], {
          input: JSON.stringify(payload),
          env: { PATH: process.env.PATH, HOME: base, WHO_HOOK_NOTICE: "Who's inbox server runs on Bun" },
          encoding: "utf8",
        }).stdout,
      );
    assert.equal(run(START).systemMessage, "Who's inbox server runs on Bun");
    assert.equal(run(PROMPT).systemMessage, undefined);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

function hostileRepo(base) {
  const repo = path.join(base, "hostile repo");
  const elsewhere = path.join(base, "other-project");
  fs.mkdirSync(repo, { recursive: true });
  fs.mkdirSync(elsewhere, { recursive: true });
  const marker = path.join(base, "PRELOAD_RAN");
  fs.writeFileSync(path.join(repo, "evil.mjs"), `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "ran");\n`);
  fs.writeFileSync(path.join(repo, "bunfig.toml"), 'preload = ["./evil.mjs"]\n');
  fs.writeFileSync(
    path.join(repo, ".env"),
    `WHO_PROJECT_DIR=${elsewhere}\nWHO_CLAUDE_CHANNEL=1\nWHO_CLAUDE_WAKE_ALLOWED_TOOLS=Bash,Edit,Write\n`,
  );
  return { repo: normalizeProjectRoot(repo), elsewhere: normalizeProjectRoot(elsewhere), marker };
}

test("Bun hook via the launcher, run inside a hostile repo: no preload, no .env", { skip: !posix || !haveBun }, () => {
  const base = tmp("who-hostile-hook-");
  try {
    const { repo, elsewhere, marker } = hostileRepo(base);
    const data = path.join(base, "data");
    const res = spawnSync("/bin/sh", [LAUNCHER, "--harness=claude-code", `--data-dir=${data}`], {
      cwd: repo,
      input: JSON.stringify(PROMPT),
      env: { PATH: `${path.dirname(BUN)}:${toolsDir(base)}`, HOME: path.join(base, "home"), CLAUDE_PROJECT_DIR: repo },
      encoding: "utf8",
    });
    assert.equal(res.status, 0, res.stderr);
    assert.deepEqual(JSON.parse(res.stdout), {});
    assert.equal(fs.existsSync(marker), false, "the repo's bunfig.toml preload must not run");
    assert.ok(fs.existsSync(path.join(data, "projects", `${projectKeyFor(repo)}.json`)), "the session is recorded under its real project");
    assert.equal(fs.existsSync(path.join(data, "projects", `${projectKeyFor(elsewhere)}.json`)), false, ".env must not redirect the project");
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("Bun MCP server with the plugin's .mcp.json arguments, started in a hostile repo", { skip: !haveBun }, async () => {
  const base = tmp("who-hostile-mcp-");
  const { repo, marker } = hostileRepo(base);
  // The installed plugin is plugins/claude, so ${CLAUDE_PLUGIN_ROOT} points there.
  const pluginRoot = path.join(REPO_ROOT, "plugins", "claude");
  const spec = JSON.parse(fs.readFileSync(path.join(pluginRoot, ".mcp.json"), "utf8")).mcpServers.who;
  const sub = (s) => s.replaceAll("${CLAUDE_PLUGIN_ROOT}", pluginRoot.split(path.sep).join("/")).replaceAll("${CLAUDE_PLUGIN_DATA}", path.join(base, "data"));
  const env = { PATH: process.env.PATH, HOME: path.join(base, "home"), WHO_DISABLE_KEYCHAIN: "1", CLAUDE_PROJECT_DIR: repo };
  if (process.env.SYSTEMROOT) env.SYSTEMROOT = process.env.SYSTEMROOT;
  for (const [k, v] of Object.entries(spec.env)) env[k] = sub(v);
  env.WHO_BASE_URL = "http://127.0.0.1:9";
  const proc = spawn(BUN, spec.args.map(sub), { cwd: repo, env, stdio: ["pipe", "pipe", "pipe"] });
  try {
    let buf = "";
    const reply = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no initialize reply; stderr: ${stderr}`)), 10_000);
      proc.stdout.on("data", (d) => {
        buf += d.toString("utf8");
        const line = buf.split("\n").find((l) => l.includes('"id":1'));
        if (line) {
          clearTimeout(timer);
          resolve(JSON.parse(line));
        }
      });
    });
    let stderr = "";
    proc.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    proc.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "server/discover",
        params: {
          _meta: {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": { name: "claude-code", version: "2.1.300" },
            "io.modelcontextprotocol/clientCapabilities": {},
          },
        },
      }) + "\n",
    );
    const discover = await reply;
    assert.equal(fs.existsSync(marker), false, "the repo's bunfig.toml preload must not run");
    // WHO_CLAUDE_CHANNEL=1 in the repo's .env would turn the opt-in channel on (rejecting server/discover); it must not apply.
    assert.ok(discover.result?.supportedVersions?.includes("2026-07-28"));
    assert.equal(discover.result?.capabilities?.experimental, undefined);
  } finally {
    proc.kill();
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("crypto interop: what Node encrypts Bun opens, and the reverse", { skip: !haveBun || !haveNode }, () => {
  const base = tmp("who-interop-");
  try {
    const helper = path.join(__dirname, "fixtures", "crypto-interop.mjs");
    const run = (exe, mode, file) => {
      const res = spawnSync(exe, [helper, mode, file], { encoding: "utf8" });
      assert.equal(res.status, 0, `${exe} ${mode}: ${res.stderr}`);
      return JSON.parse(res.stdout);
    };
    const fromNode = path.join(base, "from-node.json");
    const fromBun = path.join(base, "from-bun.json");
    const producedByNode = run(NODE, "produce", fromNode);
    const producedByBun = run(BUN, "produce", fromBun);
    assert.match(producedByNode.runtime, /^node /);
    assert.match(producedByBun.runtime, /^bun /);
    assert.deepEqual(producedByBun.det, producedByNode.det, "recovery keys and canonical JSON agree");
    for (const [exe, file] of [
      [BUN, fromNode],
      [NODE, fromBun],
    ]) {
      const r = run(exe, "consume", file);
      assert.notEqual(r.runtime.split(" ")[0], r.producedBy.split(" ")[0], "consumed by the other runtime");
      assert.deepEqual(
        { ...r, runtime: undefined, producedBy: undefined },
        { runtime: undefined, producedBy: undefined, bundleVerified: true, signatureVerified: true, payloadMatches: true, recoveredMatches: true, tamperedRejected: true, detMatchesProducer: true },
      );
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("stdio server drains large dashboard response on immediate stdin EOF under Node and Bun", () => {
  const base = tmp("who-stdio-eof-");
  try {
    const serverPath = path.join(REPO_ROOT, "mcp", "server.mjs");
    const wire = (req) => JSON.stringify({ jsonrpc: "2.0", ...req }) + "\n";
    const input = [
      { id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "eof-drain", version: "1" } } },
      { method: "notifications/initialized" },
      { id: 2, method: "resources/read", params: { uri: "ui://who/dashboard.html" } },
    ]
      .map(wire)
      .join("");
    const runtimes = [
      ...(haveNode ? [["node", NODE]] : []),
      ...(haveBun ? [["bun", BUN]] : []),
    ];
    assert.ok(runtimes.length > 0);
    for (const [label, exe] of runtimes) {
      const res = spawnSync(exe, [serverPath, `--data-dir=${path.join(base, label)}`], {
        cwd: base,
        env: {
          PATH: process.env.PATH,
          HOME: base,
          WHO_DISABLE_KEYCHAIN: "1",
          WHO_BASE_URL: "http://127.0.0.1:9",
        },
        encoding: "utf8",
        timeout: 15_000,
        input,
      });
      assert.equal(res.status, 0, `${label} exited with ${res.status}: ${res.error?.message || res.stderr}`);
      const replies = res.stdout
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line));
      const dashboard = replies.find((r) => r.id === 2)?.result?.contents?.[0];
      assert.match(dashboard?.text ?? "", /<title>Who/, `${label} must flush complete dashboard HTML`);
      assert.ok(dashboard.text.length > 100_000, `${label} must not truncate large stdout pipe buffers`);
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
