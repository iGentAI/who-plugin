// Prints where the client and hook would keep their data for a harness, as a fresh process sees it.
// Usage: print-data-dir.mjs <harness> [explicitDataDir]
// Tests run this as a child with HOME set, because Bun reads the home directory once at startup
// (Node re-reads HOME), so changing process.env.HOME inside a test does not move Bun's homedir.
import { claudePluginDataDir, resolveDataDir } from "../../mcp/lib/crypto.mjs";

const [harness = "claude-code", explicit = null] = process.argv.slice(2);
process.stdout.write(JSON.stringify({ dataDir: resolveDataDir(explicit, harness), claudePluginDataDir: claudePluginDataDir() }));
