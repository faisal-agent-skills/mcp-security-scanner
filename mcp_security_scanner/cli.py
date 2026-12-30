"""Command-line interface for the MCP Security Scanner."""

from __future__ import annotations

import argparse
import json
import sys

from .scanner import ScanResult, scan

SEVERITY_LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}


def format_report(result: ScanResult) -> str:
    lines = [
        "MCP Security Scanner",
        f"Target: {result.target}",
        f"Files scanned: {result.files_scanned}",
        f"Safety score: {result.score}/100 (grade {result.grade})",
        "",
    ]
    counts = result.counts()
    lines.append(
        "Findings: "
        + ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low"))
    )
    if not result.findings:
        lines += ["", "No findings. Still review the code before installing — "
                      "a clean scan is not a guarantee of safety."]
        return "\n".join(lines)
    for finding in result.findings:
        location = finding.file if finding.line == 0 else f"{finding.file}:{finding.line}"
        lines += [
            "",
            f"[{SEVERITY_LABELS[finding.severity]}] {location} "
            f"({finding.rule_id} / {finding.category})",
            f"  {finding.message}",
            f"  Fix: {finding.fix}",
        ]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-security-scanner",
        description=(
            "Scan an MCP server or agent skill directory for security risks "
            "before you install it."
        ),
    )
    parser.add_argument("path", help="File or directory to scan")
    parser.add_argument(
        "--json", action="store_true",
        help="Output machine-readable JSON instead of the human report",
    )
    parser.add_argument(
        "--fail-on", default="high",
        choices=["critical", "high", "medium", "low", "never"],
        help="Exit non-zero when a finding at or above this severity exists "
             "(default: high)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = scan(args.path)
    except FileNotFoundError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(format_report(result))
    if args.fail_on != "never" and result.has_at_least(args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
