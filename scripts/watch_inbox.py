#!/usr/bin/env python3
"""Sandbox-safe reactive watcher for Who wake signals (`/tmp/agy-inbox-wake-<uid>/`)."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_WAKE_FILE_BYTES = 65_536


def safe_key(raw: str | None) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]", "_", str(raw or "default"))[:120]
    return clean or "default"


def wake_dir() -> Path:
    custom = os.environ.get("WHO_WAKE_DIR")
    if custom:
        return Path(custom).expanduser().resolve()
    uid = os.getuid() if hasattr(os, "getuid") else "user"
    return Path(tempfile.gettempdir()) / f"agy-inbox-wake-{uid}"


def verify_safe_wake_dir(wdir: Path) -> bool:
    """Verify wake directory is NOT a symlink and is owned by the current user."""
    try:
        st = os.lstat(str(wdir))
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        return False
    return True


def parse_seq(raw: Any) -> int | None:
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if isinstance(raw, str) and raw.strip().isdigit():
        return int(raw.strip())
    return None


def read_wake(p: Path) -> dict[str, Any] | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(str(p), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_WAKE_FILE_BYTES:
            return None
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return None
        raw = os.read(fd, MAX_WAKE_FILE_BYTES).decode("utf-8", errors="replace").strip()
        if not raw:
            return None
        # Safely parse first valid JSON object even if extra lines exist
        first_line = raw.splitlines()[0].strip()
        d = json.loads(first_line)
        return d if isinstance(d, dict) else None
    except Exception:
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Wait for a Who wake signal with zero token spend.")
    parser.add_argument("--conversation-id", default="default")
    parser.add_argument("--mailbox-code", default=None)
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--poll-ms", type=int, default=200)
    parser.add_argument("--since-seq", type=int, default=None)
    args = parser.parse_args()

    wdir = wake_dir()
    if not verify_safe_wake_dir(wdir):
        sys.stderr.write(json.dumps({"error": "UNSAFE_WAKE_DIR", "path": str(wdir)}) + "\n")
        return 2

    keys = [safe_key(args.conversation_id)]
    if "default" not in keys:
        keys.append("default")
    paths = [wdir / f"{k}.json" for k in keys]

    baselines: dict[Path, int] = {}
    last_sigs: dict[Path, tuple[str | None, str | None]] = {}
    for p in paths:
        ex = read_wake(p)
        ex_seq = parse_seq(ex.get("seq")) if ex else None
        if args.since_seq is not None:
            baselines[p] = args.since_seq
        else:
            baselines[p] = ex_seq if ex_seq is not None else 0
        last_sigs[p] = (
            str(ex.get("msgId")) if ex and ex.get("msgId") is not None else None,
            str(ex.get("ts")) if ex and ex.get("ts") is not None else None,
        )

    poll_s = max(0.05, args.poll_ms / 1000.0)
    started = time.monotonic()
    deadline = started + max(0.1, args.timeout)

    while True:
        if not verify_safe_wake_dir(wdir):
            sys.stderr.write(json.dumps({"error": "UNSAFE_WAKE_DIR", "path": str(wdir)}) + "\n")
            return 2

        for p in paths:
            data = read_wake(p)
            if not data:
                continue
            seq = parse_seq(data.get("seq"))
            if seq is None:
                continue
            sig = (
                str(data.get("msgId")) if data.get("msgId") is not None else None,
                str(data.get("ts")) if data.get("ts") is not None else None,
            )
            # Normal monotonic advance OR clean restart/reset detection (seq dropped with new msgId/ts)
            advanced = seq > baselines[p]
            restarted_new = seq < baselines[p] and sig != last_sigs[p] and (sig[0] is not None or sig[1] is not None)
            if not advanced and not restarted_new:
                continue

            if args.mailbox_code and data.get("mailboxCode") != args.mailbox_code:
                baselines[p] = seq
                last_sigs[p] = sig
                continue
            sys.stdout.write(
                json.dumps(
                    {
                        "status": "woken",
                        "conversationId": args.conversation_id,
                        "waitedSeconds": round(time.monotonic() - started, 3),
                        "event": data,
                    }
                )
                + "\n"
            )
            sys.stdout.flush()
            return 0
        if time.monotonic() >= deadline:
            sys.stdout.write(
                json.dumps(
                    {
                        "status": "timeout",
                        "conversationId": args.conversation_id,
                        "waitedSeconds": round(time.monotonic() - started, 3),
                    }
                )
                + "\n"
            )
            sys.stdout.flush()
            return 0
        time.sleep(min(poll_s, max(0.01, deadline - time.monotonic())))


if __name__ == "__main__":
    raise SystemExit(main())
