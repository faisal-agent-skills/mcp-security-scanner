"""Allow ``python -m mcp_security_scanner <path>``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
