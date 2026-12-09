# Workspace Agent Guidelines

- Whenever any file or directory in this repository is created, deleted, moved, renamed, or meaningfully changed in purpose or exports, update `FILE_STRUCTURE.md` in the same task so it stays accurate and in sync with the repository.
- Follow all engineering rules in `docs/README.md` and `docs/ARCHITECTURE.md` (pure policy/provenance/inspection/hashing core, explicit reason codes, never log secrets or forward client tokens, stderr-only logging in stdio mode).
