"""Module entrypoint for `python -m mcpgw.cli`."""

from __future__ import annotations

import sys

from mcpgw.cli.app import main

if __name__ == "__main__":
    sys.exit(main())
