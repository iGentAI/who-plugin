#!/bin/sh
# Who hook launcher: runs hooks/inbox_hook.mjs with Bun, or with Node when Bun is missing.
# With --monitor it runs hooks/inbox_monitor.mjs instead, Claude Code's plugin monitor; with
# --waiter, hooks/inbox_waiter.mjs, the asyncRewake hook that wakes sessions where no monitor runs.
#
# - Bun always gets `--no-env-file --config=<plugin>/bunfig.toml`. Hooks run in the user's
#   project directory, where plain `bun` would read the project's bunfig.toml (which can preload
#   code) and .env (which could change Who's settings).
# - It never fails the host. With no runtime at all, SessionStart prints one notice and every
#   other event prints `{}`, instead of an error on every prompt. When only Node is found, the hook
#   runs on Node and SessionStart notes that Who's server still needs Bun (Claude Code only).
# - WHO_RUNTIME (bun, node, or a path to either) overrides the choice.
#
# Plain POSIX sh: works under sh, dash, bash, and Git Bash on Windows. The plugin root comes from
# this script's own path, so Claude Code (${CLAUDE_PLUGIN_ROOT}) and Gemini CLI (${extensionPath})
# both work.

self=$0
case "$self" in
  *\\*)
    _norm=""
    while :; do
      case "$self" in
        *\\*) _norm="${_norm}${self%%\\*}/"; self="${self#*\\}" ;;
        *) _norm="${_norm}${self}"; break ;;
      esac
    done
    self=$_norm
    ;;
esac
hooks_dir=${self%/*}
[ "$hooks_dir" = "$self" ] && hooks_dir=.
root=${hooks_dir%/*}
[ "$root" = "$hooks_dir" ] && root=.
script="$hooks_dir/inbox_hook.mjs"
monitor=""
waiter=""
for arg in "$@"; do
  [ "$arg" = "--monitor" ] && { monitor=1; script="$hooks_dir/inbox_monitor.mjs"; }
  [ "$arg" = "--waiter" ] && { waiter=1; script="$hooks_dir/inbox_waiter.mjs"; }
done

find_on_path() {
  command -v "$1" 2>/dev/null
}

find_bun() {
  find_on_path bun && return 0
  for candidate in "$HOME/.bun/bin/bun" "$HOME/.bun/bin/bun.exe"; do
    [ -x "$candidate" ] && { printf '%s\n' "$candidate"; return 0; }
  done
  return 1
}

runtime=""
case "${WHO_RUNTIME:-}" in
  "") ;;
  bun) runtime=$(find_bun) ;;
  node) runtime=$(find_on_path node) ;;
  *) [ -x "$WHO_RUNTIME" ] && runtime=$WHO_RUNTIME ;;
esac
bun=""
[ -n "$runtime" ] || { bun=$(find_bun) && runtime=$bun; }
[ -n "$runtime" ] || runtime=$(find_on_path node)

case "$runtime" in
  "")
    if [ -n "$waiter" ]; then
      # Nothing can watch without a runtime. Leave at once: exit 0 wakes nothing, and Claude Code
      # never waits for it (SessionStart already showed the install notice).
      cat >/dev/null 2>&1
      exit 0
    fi
    if [ -n "$monitor" ]; then
      # Claude Code tells the model when a monitor exits, so idle quietly while Claude Code runs
      # (SessionStart already showed the install notice). On Windows a monitor can outlive its
      # session, so stop once Claude Code's process (CLAUDE_PID) is gone.
      claude_alive() {
        [ -n "${CLAUDE_PID:-}" ] || return 0
        kill -0 "$CLAUDE_PID" 2>/dev/null && return 0
        # Git Bash: Windows process ids are not shell process ids; ps -W lists them (column 4).
        ps -W 2>/dev/null | awk -v p="$CLAUDE_PID" '$4 == p { f = 1 } END { exit !f }'
      }
      while claude_alive; do sleep 15; done
      exit 0
    fi
    input=$(cat)
    case "$input" in
      *'"SessionStart"'*)
        printf '%s\n' '{"systemMessage":"Who (who.igent.dev) needs Bun: its inbox server and hooks stay off until Bun is installed. Install it from https://bun.sh (macOS/Linux: curl -fsSL https://bun.sh/install | bash; Windows: powershell -c \"irm bun.sh/install.ps1 | iex\"), then start a new session."}'
        ;;
      *) printf '{}\n' ;;
    esac
    exit 0
    ;;
  *bun | *bun.exe | *bun.EXE)
    exec "$runtime" --no-env-file "--config=$root/bunfig.toml" "$script" "$@"
    ;;
  *)
    # Running on Node. In Claude Code, Who's MCP server is started with Bun, so say so once.
    if [ -n "${CLAUDE_PLUGIN_ROOT:-}" ] && [ -z "$bun" ] && ! find_bun >/dev/null; then
      WHO_HOOK_NOTICE="Who's inbox server runs on Bun, which was not found, so its MCP tools are unavailable. Install Bun from https://bun.sh, then start a new session."
      export WHO_HOOK_NOTICE
    fi
    exec "$runtime" "$script" "$@"
    ;;
esac
