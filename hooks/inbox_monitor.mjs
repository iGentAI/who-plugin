#!/usr/bin/env node
// Who's Claude Code monitor (started by hooks/launch.sh --monitor). See mcp/lib/monitor.mjs.
import { runInboxMonitor } from "../mcp/lib/monitor.mjs";

runInboxMonitor(process.argv.slice(2), process.env);
