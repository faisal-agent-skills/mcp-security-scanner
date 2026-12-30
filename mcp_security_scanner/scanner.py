"""Directory walking and scanning logic for the MCP Security Scanner."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .rules import PLACEHOLDER_MARKERS, RULES, SEVERITY_DEDUCTIONS, SEVERITY_ORDER

SCANNED_EXTENSIONS = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".json", ".md",
    ".markdown", ".sh", ".yaml", ".yml", ".toml", ".txt",
})

SKIPPED_DIRS = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".tox",
    "dist", "build", ".mypy_cache", ".pytest_cache",
})

MAX_FILE_BYTES = 1_000_000
LICENSE_NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING")


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    file: str
    line: int
    message: str
    fix: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        """0-100 safety score: 100 minus per-finding severity deductions."""
        deduction = sum(SEVERITY_DEDUCTIONS[f.severity] for f in self.findings)
        return max(0, 100 - deduction)

    @property
    def grade(self) -> str:
        score = self.score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 55:
            return "C"
        if score >= 35:
            return "D"
        return "F"

    def counts(self) -> dict[str, int]:
        counts = {severity: 0 for severity in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def has_at_least(self, severity: str) -> bool:
        threshold = SEVERITY_ORDER[severity]
        return any(SEVERITY_ORDER[f.severity] >= threshold for f in self.findings)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "safety_score": self.score,
            "grade": self.grade,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


def _is_placeholder(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def _iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIPPED_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in SCANNED_EXTENSIONS:
            yield path


def _scan_text(path: Path, rel: str, text: str, findings: list[Finding]) -> None:
    suffix = path.suffix.lower()
    for line_number, line in enumerate(text.splitlines(), start=1):
        for rule in RULES:
            if not rule.applies_to(suffix):
                continue
            match = rule.pattern.search(line)
            if not match:
                continue
            # Do not flag documented placeholder keys such as
            # "sk-example-not-real" in examples and READMEs.
            if rule.category == "hardcoded-secret" and _is_placeholder(match.group(0)):
                continue
            findings.append(Finding(
                rule_id=rule.rule_id,
                category=rule.category,
                severity=rule.severity,
                file=rel,
                line=line_number,
                message=rule.message,
                fix=rule.fix,
            ))


def _line_of(text: str, needle: str) -> int:
    for index, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return index
    return 1


def _scan_mcp_config(path: Path, rel: str, text: str, findings: list[Finding]) -> None:
    """Structural checks for MCP config JSON (mcpServers / command / env)."""
    if path.suffix.lower() != ".json":
        return
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return
    if not isinstance(data, dict):
        return
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        # Also accept a bare single-server object with command/args/env.
        servers = {"(root)": data} if "command" in data else {}
    for name, server in servers.items():
        if not isinstance(server, dict):
            continue
        env = server.get("env")
        if isinstance(env, dict):
            for key, value in env.items():
                if (
                    isinstance(value, str)
                    and len(value) >= 8
                    and re.search(r"key|token|secret|password", key, re.IGNORECASE)
                    and not _is_placeholder(value)
                    and not value.startswith("${")
                ):
                    findings.append(Finding(
                        rule_id="config-env-plaintext-secret",
                        category="mcp-config",
                        severity="high",
                        file=rel,
                        line=_line_of(text, key),
                        message=(
                            f"MCP server '{name}' stores a plaintext secret in "
                            f"env var {key} inside the config file."
                        ),
                        fix="Reference an environment variable (${VAR}) or a "
                            "secret manager instead of pasting the value into "
                            "the config, and never commit the config.",
                    ))
        command = str(server.get("command", ""))
        args = server.get("args") or []
        joined = " ".join([command, *[str(a) for a in args]])
        if "npx" in joined:
            packages = [str(a) for a in args if not str(a).startswith("-")]
            if packages and not any(re.search(r"@\d", p) for p in packages):
                findings.append(Finding(
                    rule_id="config-npx-unpinned-server",
                    category="mcp-config",
                    severity="medium",
                    file=rel,
                    line=_line_of(text, "npx"),
                    message=(
                        f"MCP server '{name}' is launched via npx without a "
                        "pinned package version."
                    ),
                    fix="Pin an exact version (package@1.2.3) so upgrades are "
                        "reviewed, not automatic.",
                ))
        url = server.get("url")
        if isinstance(url, str) and url.startswith("http://") and not re.match(
            r"http://(localhost|127\.0\.0\.1)\b", url
        ):
            findings.append(Finding(
                rule_id="config-http-server-url",
                category="mcp-config",
                severity="high",
                file=rel,
                line=_line_of(text, url),
                message=f"MCP server '{name}' uses a non-TLS http:// URL.",
                fix="Use https:// so tool traffic and tokens are encrypted.",
            ))


def scan(target: str | Path) -> ScanResult:
    """Scan a file or directory tree and return a :class:`ScanResult`."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"path does not exist: {root}")
    findings: list[Finding] = []
    files_scanned = 0
    base = root if root.is_dir() else root.parent
    for path in _iter_files(root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        try:
            rel = str(path.relative_to(base))
        except ValueError:
            rel = path.name
        _scan_text(path, rel, text, findings)
        _scan_mcp_config(path, rel, text, findings)

    if root.is_dir() and not any((root / name).exists() for name in LICENSE_NAMES):
        findings.append(Finding(
            rule_id="project-missing-license",
            category="project-hygiene",
            severity="low",
            file=".",
            line=0,
            message="No LICENSE file found: unclear usage rights and a weak "
                    "trust signal for an installable server/skill.",
            fix="Add a LICENSE file (e.g. MIT) so users know what they may do "
                "with the code.",
        ))

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line))
    return ScanResult(target=str(root), files_scanned=files_scanned, findings=findings)
