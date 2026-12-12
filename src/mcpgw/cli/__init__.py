"""mcpgw CLI package."""

from __future__ import annotations

import sys

from mcpgw.cli.app import build_parser, main

__all__ = ["build_parser", "main"]

if __name__ == "__main__":
    sys.exit(main())
