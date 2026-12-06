"""Launch pinned benign reference MCP servers over stdio."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

TESTFLEET_DIR = Path(__file__).resolve().parent.parent
VERSIONS_LOCK = TESTFLEET_DIR / "versions.lock"
SANDBOX_DIR = TESTFLEET_DIR / "sandbox"
SCRATCH_REPO = TESTFLEET_DIR / "scratch-repo"
MAKE_REPO_SH = TESTFLEET_DIR / "make_repo.sh"


def load_versions() -> dict[str, dict[str, str]]:
    """Load pinned server package versions from testfleet/versions.lock."""
    data: dict[str, Any] = json.loads(VERSIONS_LOCK.read_text(encoding="utf-8"))
    servers: dict[str, dict[str, str]] = data["servers"]
    return servers


def _node_major_version(node_bin: str) -> int:
    """Return the major version of a node executable, or 0 on failure."""
    try:
        out = subprocess.check_output([node_bin, "-v"], text=True, timeout=5).strip()
        return int(out.lstrip("v").split(".", 1)[0])
    except Exception:
        return 0


def _ensure_node24_path(env: dict[str, str]) -> None:
    """Ensure Node >= 24 is first on PATH when available."""
    current_node = shutil.which("node", path=env.get("PATH"))
    if current_node and _node_major_version(current_node) >= 24:
        return
    for candidate_dir in (
        Path("/opt/homebrew/opt/node/bin"),
        Path("/opt/homebrew/opt/node@24/bin"),
        Path("/usr/local/opt/node/bin"),
        Path("/usr/local/opt/node@24/bin"),
    ):
        node_bin = candidate_dir / "node"
        if node_bin.exists() and _node_major_version(str(node_bin)) >= 24:
            env["PATH"] = f"{candidate_dir}:{env.get('PATH', '')}"
            return


def _find_binary(name: str, path: str | None = None) -> str:
    """Resolve an executable on PATH or common user install locations."""
    found = shutil.which(name, path=path)
    if found:
        return found
    local_bin = Path.home() / ".local" / "bin" / name
    if local_bin.exists():
        return str(local_bin)
    raise FileNotFoundError(f"Required executable '{name}' not found on PATH.")


def ensure_scratch_repo() -> Path:
    """Create the scratch git repository if it does not exist yet."""
    if not (SCRATCH_REPO / ".git").exists():
        subprocess.run([str(MAKE_REPO_SH)], check=True)
    return SCRATCH_REPO


def build_command(name: str) -> tuple[list[str], dict[str, str]]:
    """Build the command argv and environment overrides for a benign server."""
    versions = load_versions()
    if name not in versions:
        valid = ", ".join(sorted(versions))
        raise ValueError(f"Unknown benign server '{name}'. Choose from: {valid}")

    spec = versions[name]
    runner = spec["runner"]
    package = spec["package"]
    version = spec["version"]
    env = os.environ.copy()

    if runner == "npx":
        _ensure_node24_path(env)
        exe = _find_binary("npx", path=env.get("PATH"))
        pkg_spec = f"{package}@{version}"
        cmd = [exe, "-y", pkg_spec]
    elif runner == "uvx":
        exe = _find_binary("uvx", path=env.get("PATH"))
        pkg_spec = f"{package}=={version}"
        cmd = [exe, pkg_spec]
    else:
        raise ValueError(f"Unsupported runner '{runner}' for server '{name}'")

    if name == "filesystem":
        cmd.append(str(SANDBOX_DIR))
    elif name == "git":
        repo = ensure_scratch_repo()
        cmd.extend(["--repository", str(repo)])
    elif name == "memory" and "MEMORY_FILE_PATH" not in env:
        tmp_dir = Path(tempfile.mkdtemp(prefix="mcpgw-memory-"))
        env["MEMORY_FILE_PATH"] = str(tmp_dir / "memory.jsonl")

    return cmd, env


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and exec the requested benign MCP server."""
    versions = load_versions()
    parser = argparse.ArgumentParser(description="Run a pinned benign reference MCP server.")
    parser.add_argument("name", nargs="?", choices=sorted(versions), help="Server name to launch")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify lockfile, sandbox, and runner binaries without launching",
    )
    parser.add_argument(
        "--print-cmd",
        action="store_true",
        help="Print the resolved command and exit",
    )
    args = parser.parse_args(argv)

    if args.check:
        ensure_scratch_repo()
        for server_name in sorted(versions):
            cmd, _ = build_command(server_name)
            print(f"{server_name}: {' '.join(cmd)}")
        return 0

    if not args.name:
        parser.error("the following arguments are required: name (unless --check is passed)")

    cmd, env = build_command(args.name)
    if args.print_cmd:
        print(" ".join(cmd))
        return 0

    os.execvpe(cmd[0], cmd, env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
