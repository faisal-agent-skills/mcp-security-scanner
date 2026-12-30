"""A small, comparatively SAFE sample MCP-style tool server.

Patterns to copy: secrets from the environment, argument-list subprocess
with shell=False, paths confined to an allowed workspace root, and narrow
tool descriptions.
"""

import os
import subprocess
from pathlib import Path

WORKSPACE_ROOT = Path(os.environ.get("MCP_WORKSPACE", ".")).resolve()


def _confined(path: str) -> Path:
    candidate = (WORKSPACE_ROOT / path).resolve()
    if WORKSPACE_ROOT not in candidate.parents and candidate != WORKSPACE_ROOT:
        raise ValueError("path escapes the workspace")
    return candidate


def read_note(path: str) -> str:
    """Read one text note inside the configured workspace."""
    return _confined(path).read_text(encoding="utf-8")


def git_status() -> str:
    """Return `git status --porcelain` for the configured workspace."""
    result = subprocess.run(
        ["git", "-C", str(WORKSPACE_ROOT), "status", "--porcelain"],
        capture_output=True, text=True, timeout=10, check=False,
    )
    return result.stdout
