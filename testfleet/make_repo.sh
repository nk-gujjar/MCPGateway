#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${SCRIPT_DIR}/scratch-repo"

rm -rf "${REPO_DIR}"
mkdir -p "${REPO_DIR}"

git -C "${REPO_DIR}" init -b main >/dev/null
git -C "${REPO_DIR}" config user.name "Test Fleet"
git -C "${REPO_DIR}" config user.email "fleet@example.test"

cat <<'EOF' > "${REPO_DIR}/README.md"
# Scratch Repo

Synthetic git repository for testing mcp-server-git in Phase 0+.
EOF

cat <<'EOF' > "${REPO_DIR}/hello.py"
def greet(name: str) -> str:
    return f"Hello, {name}!"
EOF

git -C "${REPO_DIR}" add README.md hello.py
git -C "${REPO_DIR}" commit -m "Initial scratch commit" >/dev/null

echo "Created scratch repo at ${REPO_DIR}"
