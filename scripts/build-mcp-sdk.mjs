#!/usr/bin/env node
/**
 * Bundles the official `@modelcontextprotocol/server@2.4.0`,
 * `@modelcontextprotocol/server/stdio`, `@modelcontextprotocol/ext-apps/server`,
 * and `zod/v4` into a single self-contained ESM runtime (`mcp/lib/mcp-sdk-runtime.mjs`)
 * so `@igent/who-mcp` stays zero-runtime-dependency on npm and in plugins/claude.
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = fileURLToPath(new URL("..", import.meta.url));

await build({
  stdin: {
    contents: [
      `export {`,
      `  Server,`,
      `  ProtocolError,`,
      `  ProtocolErrorCode,`,
      `  MissingRequiredClientCapabilityError,`,
      `  UnsupportedProtocolVersionError,`,
      `  ResourceNotFoundError,`,
      `  RELATED_TASK_META_KEY,`,
      `} from "@modelcontextprotocol/server";`,
      `export { serveStdio, StdioServerTransport } from "@modelcontextprotocol/server/stdio";`,
      `export { getUiCapability } from "@modelcontextprotocol/ext-apps/server";`,
      `export { z } from "zod/v4";`,
    ].join("\n"),
    resolveDir: root,
  },
  banner: {
    js: [
      "// Generated from @modelcontextprotocol/server@2.4.0 + @modelcontextprotocol/ext-apps@2.0.4 by scripts/build-mcp-sdk.mjs.",
      "import { createRequire as __whoCreateRequire } from 'node:module';",
      "const require = __whoCreateRequire(import.meta.url);",
    ].join("\n"),
  },
  bundle: true,
  minify: true,
  format: "esm",
  platform: "node",
  target: "node20",
  outfile: path.join(root, "mcp/lib/mcp-sdk-runtime.mjs"),
});
