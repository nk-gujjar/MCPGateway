# Contributing to `mcpgw`

Thank you for contributing to `mcpgw`! This project follows a deterministic, verifiable security architecture.

## Development Setup

Prerequisites: Python 3.12+, [`uv`](https://docs.astral.sh/uv/), and Node.js `>=24` (for reference npm MCP servers).

```bash
uv sync --locked
./testfleet/make_repo.sh
make lint typecheck test
```

## Engineering Rules

1. **Pure Security Core:** Keep `src/mcpgw/policy/`, `src/mcpgw/provenance/` (excluding `store.py`), `src/mcpgw/inspect/`, and `src/mcpgw/evidence/canonical.py` **pure functions with zero I/O** (`mypy` strict mode is enforced on `policy` and `provenance`).
2. **Explicit Reason Codes:** Every policy decision must emit `allow`, `deny`, or `ask` with an explicit reason code (`deny.trifecta`, `deny.pin_mismatch`, etc.) and `rule_id`.
3. **Secret Hygiene:** Never log secrets, raw bearer tokens, or canary values; never forward inbound client `Authorization` or `X-MCPGW-Run-Token` headers to upstreams.
4. **Stdio Cleanliness:** In `stdio` transport mode, `stdout` carries MCP protocol JSON-RPC frames only; all logs go to `stderr`.
5. **Keep `FILE_STRUCTURE.md` in Sync:** Whenever files or directories are added, deleted, moved, or renamed, update `FILE_STRUCTURE.md` in the same pull request.

## Pull Request Checklist

- [ ] Added or updated unit, integration, or adversarial tests covering your change.
- [ ] `make lint` (`ruff check` + `ruff format --check`) passes.
- [ ] `make typecheck` (`mypy src testfleet bench tests`) passes with 0 errors.
- [ ] `make test-cov` meets coverage targets (`>= 85%` overall).
- [ ] Security-relevant changes update [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) / [`docs/KNOWN_BYPASSES.md`](docs/KNOWN_BYPASSES.md) and preserve benchmark reproducibility (`mcpgw bench run --fast`).
