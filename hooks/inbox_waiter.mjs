#!/usr/bin/env node
// Who's waiter for Claude Code sessions without a plugin monitor (started by hooks/launch.sh --waiter
// as an asyncRewake hook). See mcp/lib/waiter.mjs.
import { runInboxWaiter } from "../mcp/lib/waiter.mjs";

runInboxWaiter(process.argv.slice(2), process.env);
