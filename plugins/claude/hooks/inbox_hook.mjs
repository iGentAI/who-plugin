#!/usr/bin/env node
// Who lifecycle hook (Node). Reads the hook payload on stdin and prints one JSON object.
// Logic lives in mcp/lib/hook.mjs; behaviour matches hooks/inbox_hook.py.
import { runInboxHookStdio } from "../mcp/lib/hook.mjs";

runInboxHookStdio(process.argv.slice(2));
