# PyPI & TestPyPI Release Guide (`mcp-verigate`)

This guide documents how [`mcp-verigate`](../pyproject.toml) is built and published to **TestPyPI** and **PyPI** via GitHub Actions OIDC Trusted Publishing using [`.github/workflows/release.yml`](../.github/workflows/release.yml).

## Package Coordinates

| Item | Value |
| --- | --- |
| Distribution name | `mcp-verigate` |
| Python import package | `mcpgw` |
| CLI entrypoints | `mcp-verigate`, `mcpgw` (`mcpgw.cli:main`) |
| Version source of truth | [`pyproject.toml`](../pyproject.toml) (`[project].version`) & [`src/mcpgw/__init__.py`](../src/mcpgw/__init__.py) (`__version__`) |
| TestPyPI project | <https://test.pypi.org/project/mcp-verigate/> |
| PyPI project (production) | <https://pypi.org/project/mcp-verigate/> |
| Release workflow | [`.github/workflows/release.yml`](../.github/workflows/release.yml) |

> **Important:** TestPyPI (`test.pypi.org`) and PyPI (`pypi.org`) are completely separate services with separate accounts and Trusted Publisher registries. Configure each one independently.

---

## Release Workflow Overview (`.github/workflows/release.yml`)

The workflow has three jobs with least-privilege permissions (`contents: read` at the top level; `id-token: write` only on publish jobs):

1. **`build`** — Runs on both `v*.*.*` tag pushes and manual `workflow_dispatch`:
   - Installs dependencies (`uv sync --locked`).
   - Verifies `mcpgw.__version__ == pyproject.toml["project"]["version"]` (and matches the `vX.Y.Z` tag when triggered by a tag).
   - Runs `ruff check`, `ruff format --check`, `mypy`, and fast unit tests.
   - Builds sdist + wheel (`uv build`) and checks metadata (`twine check --strict dist/*`).
   - Uploads `dist/` as the `python-package-distributions` artifact.
2. **`publish-testpypi`** — Runs only on manual `workflow_dispatch` when `publish_testpypi` is `true`, using GitHub Environment `testpypi`.
3. **`publish-pypi`** — Runs only when `github.ref` starts with `refs/tags/v`, using GitHub Environment `pypi`.

### Key YAML Mapping to Trusted Publisher Claims

```yaml
jobs:
  publish-testpypi:
    needs: build
    if: github.event_name == 'workflow_dispatch' && inputs.publish_testpypi == true
    runs-on: ubuntu-latest
    environment:
      name: testpypi                                 # Must match TestPyPI "Environment name"
      url: https://test.pypi.org/p/mcp-verigate
    permissions:
      id-token: write                                # Required for GitHub OIDC token
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: python-package-distributions
          path: dist/
      - name: Publish to TestPyPI (OIDC Trusted Publisher)
        uses: pypa/gh-action-pypi-publish@release/v1
        with:
          repository-url: https://test.pypi.org/legacy/

  publish-pypi:
    needs: build
    if: startsWith(github.ref, 'refs/tags/v')
    runs-on: ubuntu-latest
    environment:
      name: pypi                                     # Must match PyPI "Environment name"
      url: https://pypi.org/p/mcp-verigate
    permissions:
      id-token: write
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: python-package-distributions
          path: dist/
      - name: Publish to PyPI (OIDC Trusted Publisher)
        uses: pypa/gh-action-pypi-publish@release/v1
```

Do **not** rename `.github/workflows/release.yml` or change the environment names without updating the corresponding Trusted Publisher entries on TestPyPI and PyPI.

---

## Trusted Publisher Configuration

### 1. TestPyPI

- If `mcp-verigate` does not exist on TestPyPI yet: <https://test.pypi.org/manage/account/publishing/> (**Add a new pending publisher**)
- If it already exists: <https://test.pypi.org/manage/project/mcp-verigate/settings/publishing/> (**Add a new publisher**)

| Field | Exact Value |
| --- | --- |
| **PyPI Project Name** | `mcp-verigate` |
| **Owner** | `nk-gujjar` |
| **Repository name** | `MCPGateway` |
| **Workflow name** | `release.yml` *(filename only — no `.github/workflows/` prefix)* |
| **Environment name** | `testpypi` |

### 2. PyPI (Production)

- If `mcp-verigate` does not exist on PyPI yet: <https://pypi.org/manage/account/publishing/> (**Add a new pending publisher**)
- If it already exists: <https://pypi.org/manage/project/mcp-verigate/settings/publishing/> (**Add a new publisher**)

| Field | Exact Value |
| --- | --- |
| **PyPI Project Name** | `mcp-verigate` |
| **Owner** | `nk-gujjar` |
| **Repository name** | `MCPGateway` |
| **Workflow name** | `release.yml` *(filename only — no `.github/workflows/` prefix)* |
| **Environment name** | `pypi` |

### 3. GitHub Environments

In GitHub repository **Settings → Environments**, ensure both environments exist (optional protection rules recommended for production):

- `testpypi` — used by manual test releases
- `pypi` — recommended to restrict deployment tags to `v*.*.*` and/or require manual reviewer approval

---

## How to Publish

### Publish a Test Release to TestPyPI

1. Open the repository's **Actions → Release** workflow.
2. Click **Run workflow**.
3. Select branch `main` and check **`publish_testpypi`**.
4. Wait for `build` and `publish-testpypi` to succeed.
5. Smoke-test installation from TestPyPI:
   ```bash
   uv pip install \
     --default-index https://test.pypi.org/simple/ \
     --extra-index-url https://pypi.org/simple/ \
     --index-strategy unsafe-best-match \
     mcp-verigate

   mcp-verigate --help
   python -c "import mcpgw; print(mcpgw.__version__)"
   ```

*(Note: TestPyPI and PyPI reject re-uploading an identical version filename. Bump the version or use a pre-release such as `1.0.1rc1` when testing repeated uploads.)*

### Publish a Production Release to PyPI

1. Update the version in both:
   - [`pyproject.toml`](../pyproject.toml) (`version = "X.Y.Z"`)
   - [`src/mcpgw/__init__.py`](../src/mcpgw/__init__.py) (`__version__ = "X.Y.Z"`)
2. Update [`CHANGELOG.md`](../CHANGELOG.md) and merge the release commit to `main`.
3. Optionally validate via **TestPyPI** (`workflow_dispatch`, `publish_testpypi: true`).
4. Create and push the matching tag:
   ```bash
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```
5. GitHub Actions runs `build` and `publish-pypi`, uploading the sdist and wheel to PyPI via OIDC.
6. Smoke-test installation from PyPI:
   ```bash
   uv pip install mcp-verigate==X.Y.Z
   mcp-verigate --help
   python -c "import mcpgw; print(mcpgw.__version__)"
   ```

---

## Troubleshooting `invalid-publisher`

If `pypa/gh-action-pypi-publish` fails with:

```text
invalid-publisher: valid token, but no corresponding publisher (Publisher with matching claims was not found)
```

Compare the OIDC debug claims printed in the job summary against your publisher entry:

1. **Wrong site:** Confirm TestPyPI runs are registered on `test.pypi.org` and PyPI tag runs on `pypi.org`.
2. **Environment mismatch:** The `environment` field must be `testpypi` (TestPyPI) or `pypi` (PyPI) — never blank.
3. **Workflow name includes path:** Use `release.yml`, not `.github/workflows/release.yml`.
4. **Owner/repo casing:** Must be `nk-gujjar` and `MCPGateway` verbatim.
5. **Old package name:** Replace any pending publisher still configured for `mcpgw` with `mcp-verigate`.
6. **Version mismatch:** If `build` fails before publishing, ensure `pyproject.toml`, `src/mcpgw/__init__.py`, and the git tag (`vX.Y.Z`) match.
