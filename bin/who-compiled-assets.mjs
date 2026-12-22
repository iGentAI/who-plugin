import dashboard from "../mcp/ui/dashboard.html" with { type: "file" };
import icon from "../mcp/assets/icon-120.png" with { type: "file" };
import { useEmbeddedMcpAssets } from "../mcp/lib/assets.mjs";

useEmbeddedMcpAssets({ dashboard, icon });
