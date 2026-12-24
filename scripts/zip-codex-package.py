"""Zip one tested Who build at the archive root, preserving executable bits."""
import hashlib
import json
from pathlib import Path
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


def package(root: Path) -> Path:
    manifest = json.loads((root / "plugin.json").read_text(encoding="utf-8"))
    mcp = json.loads((root / "mcp.json").read_text(encoding="utf-8"))["mcpServers"]["who"]
    expected = {
        "plugin.json", "mcp.json", "LICENSE", "assets/icon.png", "assets/icon.svg",
        "mcp/assets/icon-120.png", "mcp/assets/icon-256.png",
        "skills/who/SKILL.md", "skills/who-setup/SKILL.md",
    }
    if mcp["type"] == "stdio":
        binary = mcp["command"].removeprefix("./")
        if binary not in ("bin/who-mcp", "bin/who-mcp.exe"):
            raise ValueError("Unexpected binary")
        expected.add(binary)
        if "hooks" in manifest["extensions"]["com.openai"]:
            expected.update({".agents/plugins/marketplace.json", "hooks/codex-hooks.json"})
        else:
            expected.add("assets/dashboard.html")
    elif mcp["type"] != "streamable-http" or mcp["url"] != "https://who.igent.dev/mcp":
        raise ValueError("Unexpected remote server")

    # Avoid including local app state or credentials from a previously used build.
    paths = set()
    for path in root.rglob("*"):
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
            raise ValueError("Package contains a link")
        if path.is_file():
            paths.add(path.relative_to(root).as_posix())
    if paths != expected:
        raise ValueError(f"Unexpected or missing package files: {sorted(paths ^ expected)}")

    archive = root.with_name(f"{root.name}-{manifest['version']}.zip")
    with ZipFile(archive, "x") as output:
        for name in sorted(paths):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (0o100755 if name.startswith("bin/") else 0o100644) << 16
            output.writestr(entry, (root / name).read_bytes(), compress_type=ZIP_DEFLATED)
    with ZipFile(archive) as check:
        if check.testzip() or set(check.namelist()) != expected:
            raise ValueError("Invalid ZIP")
    return archive


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python scripts/zip-codex-package.py <tested-package-directory>")
    result = package(Path(sys.argv[1]).resolve())
    print(hashlib.sha256(result.read_bytes()).hexdigest(), " ", result.name, sep="")
