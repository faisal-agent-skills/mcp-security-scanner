"""MCP Security Scanner: scan MCP servers and agent skills before installing."""

from .scanner import Finding, ScanResult, scan

__version__ = "0.1.0"
__all__ = ["Finding", "ScanResult", "scan", "__version__"]
