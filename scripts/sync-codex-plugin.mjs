#!/usr/bin/env node
// Codex copies only the marketplace source directory. Package the existing mcp/ runtime
// with the Codex metadata it needs, without a second copy of the server or its bundles.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { buildCodexHooks } from "../mcp/lib/installer.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const read = (file) => fs.readFileSync(path.join(root, file), "utf8");
const json = (value) => JSON.stringify(value, null, 2) + "\n";

export function codexFiles() {
  const manifest = JSON.parse(read(".codex-plugin/plugin.json"));
  const config = JSON.parse(read(manifest.mcpServers));
  manifest.mcpServers = "./.mcp.json";
  for (const key of ["composerIcon", "logo"]) {
    manifest.interface[key] = manifest.interface[key].replace(/^\.\/mcp\//, "./");
  }
  config.mcpServers.who.args[0] = config.mcpServers.who.args[0].replace(/^\.\/mcp\//, "./");

  return {
    ".codex-plugin/plugin.json": json(manifest),
    ".mcp.json": json(config),
    "hooks/codex-hooks.json": json({ hooks: buildCodexHooks() }),
    "skills/who/SKILL.md": read("skills/who/SKILL.md"),
    "skills/who-setup/SKILL.md": read("skills/who-setup/SKILL.md"),
    LICENSE: read("LICENSE"),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const files = codexFiles();
  fs.writeFileSync(path.join(root, "hooks/codex-hooks.json"), files["hooks/codex-hooks.json"]);
  for (const [relative, content] of Object.entries(files)) {
    const dest = path.join(root, "mcp", relative);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, content);
  }
}
