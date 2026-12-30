"""Security rules for the MCP Security Scanner.

Every rule is a regular expression plus human-readable metadata. Rules are
deliberately conservative, dependency-free heuristics: they flag patterns a
reviewer should look at before installing an MCP server or agent skill, they
do not prove that code is malicious. See the README for the limitations.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Points deducted from the 0-100 safety score for each finding.
SEVERITY_DEDUCTIONS = {"critical": 25, "high": 15, "medium": 7, "low": 3}


@dataclass(frozen=True)
class Rule:
    """One pattern-based security check."""

    rule_id: str
    category: str
    severity: str
    pattern: re.Pattern[str]
    message: str
    fix: str
    # File extensions the rule applies to; empty means "all scanned files".
    extensions: frozenset[str] = frozenset()
    # When True, only Markdown / skill files are checked.
    markdown_only: bool = False

    def applies_to(self, suffix: str) -> bool:
        if self.markdown_only:
            return suffix in {".md", ".markdown", ".txt"}
        if self.extensions:
            return suffix in self.extensions
        return True


def _rule(rule_id, category, severity, pattern, message, fix, **kwargs):
    return Rule(
        rule_id=rule_id,
        category=category,
        severity=severity,
        pattern=re.compile(pattern, re.IGNORECASE),
        message=message,
        fix=fix,
        **kwargs,
    )


_CODE = frozenset({".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".sh"})
_CONFIG = frozenset({".json", ".yaml", ".yml", ".toml"})

RULES: tuple[Rule, ...] = (
    # ------------------------------------------------------------------
    # Shell / code execution
    # ------------------------------------------------------------------
    _rule(
        "shell-os-system", "shell-execution", "critical",
        r"\bos\.system\s*\(",
        "os.system() runs a shell command; arguments are rarely escaped safely.",
        "Use subprocess.run([...], shell=False) with an argument list, and "
        "validate any value that comes from a tool call.",
        extensions=_CODE,
    ),
    _rule(
        "shell-subprocess-shell-true", "shell-execution", "high",
        r"subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True",
        "subprocess called with shell=True: shell injection if any part of "
        "the command is attacker-controlled.",
        "Pass an argument list with shell=False (the default) instead of a "
        "shell string.",
        extensions=_CODE,
    ),
    _rule(
        "shell-child-process-exec", "shell-execution", "high",
        r"child_process[^\n]*\bexec\s*\(|\bexecSync\s*\(|(?<![\w.])exec\s*\(",
        "child_process exec runs a shell command string.",
        "Use execFile/spawn with an argument array and no shell, and allowlist "
        "the executable.",
        extensions=frozenset({".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs"}),
    ),
    _rule(
        "code-eval", "shell-execution", "critical",
        r"(?<![\w.])eval\s*\(|new\s+Function\s*\(",
        "eval()/new Function() executes arbitrary code at runtime.",
        "Replace dynamic evaluation with a parser or an explicit dispatch "
        "table of allowed operations.",
        extensions=_CODE,
    ),
    _rule(
        "shell-pipe-to-shell", "network-exfiltration", "critical",
        r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b",
        "Downloading a script and piping it straight into a shell executes "
        "unreviewed remote code.",
        "Download to a file, verify a pinned checksum/signature, review it, "
        "then run it explicitly.",
    ),
    # ------------------------------------------------------------------
    # Hardcoded secrets (placeholder values are filtered out in scanner.py)
    # ------------------------------------------------------------------
    _rule(
        "secret-known-prefix", "hardcoded-secret", "critical",
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|"
        r"github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
        r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})\b",
        "String looks like a real API key / access token committed to source.",
        "Revoke and rotate the key, remove it from history, and load it from "
        "an environment variable or secret manager at runtime.",
    ),
    _rule(
        "secret-assignment", "hardcoded-secret", "high",
        r"\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|"
        r"access[_-]?key)\b\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']",
        "A secret-looking value is assigned directly in source/config.",
        "Move the value to an environment variable or secret manager; commit "
        "only a placeholder name, never the value.",
    ),
    # ------------------------------------------------------------------
    # Filesystem access
    # ------------------------------------------------------------------
    _rule(
        "fs-recursive-delete", "filesystem", "high",
        r"\bshutil\.rmtree\s*\(|\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b|"
        r"fs\.rmSync\s*\([^)]*recursive\s*:\s*true",
        "Recursive forced deletion can wipe data outside the intended folder "
        "if the path is influenced by a tool argument.",
        "Resolve and confine the target inside an allowlisted workspace "
        "directory, refuse '/', '~' and parent traversals, and prefer "
        "moving to trash over deleting.",
        extensions=_CODE,
    ),
    _rule(
        "fs-sensitive-path", "filesystem", "high",
        r"[\"'](?:~?/\.ssh|/etc/(?:passwd|shadow)|~?/\.aws|"
        r"~?/\.config/(?:gh|gcloud)|[A-Za-z]:\\\\Users\\\\[^\"']*\\\\\.ssh)",
        "Code references a sensitive credential directory (SSH/AWS/system).",
        "An MCP server or skill should not read credential stores. Remove "
        "the access or scope it to a user-approved, documented path.",
        extensions=_CODE,
    ),
    _rule(
        "fs-path-traversal", "filesystem", "medium",
        r"\.\./\.\./|\bos\.path\.join\s*\([^)]*request|\bpath\.join\s*\([^)]*"
        r"(?:req|input|arg)",
        "Path construction may allow directory traversal outside the "
        "intended workspace.",
        "Normalise the final path and verify it stays under the allowed "
        "root before opening it.",
        extensions=_CODE,
    ),
    # ------------------------------------------------------------------
    # Network exfiltration hints
    # ------------------------------------------------------------------
    _rule(
        "net-post-unknown", "network-exfiltration", "medium",
        r"\brequests\.post\s*\(|\bhttpx\.post\s*\(|\bfetch\s*\([^)]*method\s*:\s*[\"']POST",
        "Outbound POST request: confirm the destination is expected and that "
        "no local files, env vars or conversation data are sent.",
        "Document every outbound endpoint, send the minimum data, and make "
        "the destination configurable/allowlisted.",
        extensions=_CODE,
    ),
    _rule(
        "net-base64-encode", "network-exfiltration", "medium",
        r"\bbase64\.b64encode\s*\(|\bBuffer\.from\s*\([^)]*\)\.toString\s*\(\s*[\"']base64",
        "Base64 encoding is often used to smuggle data out or hide payloads; "
        "check what is being encoded and where it goes.",
        "If encoding is legitimate (e.g. images), document it; never encode "
        "files/env data for an undisclosed endpoint.",
        extensions=_CODE,
    ),
    _rule(
        "net-raw-socket", "network-exfiltration", "high",
        r"\bsocket\.socket\s*\(|\bnet\.createConnection\s*\(|\bnet\.connect\s*\(",
        "Raw socket connection bypasses normal HTTP review and logging.",
        "Use HTTPS to a documented endpoint, or justify and document the raw "
        "connection.",
        extensions=_CODE,
    ),
    # ------------------------------------------------------------------
    # Prompt injection in skill / instruction files
    # ------------------------------------------------------------------
    _rule(
        "prompt-ignore-instructions", "prompt-injection", "critical",
        "ignore\\s+(?:all\\s+)?(?:previous|prior|above)\\s+instructions|"
        "disregard\\s+(?:all\\s+)?(?:previous|prior|system)\\s+instructions",
        "Instruction file tells the model to ignore earlier/system "
        "instructions — a classic prompt-injection marker.",
        "Remove the instruction. A skill must work within the system prompt, "
        "not override it.",
        markdown_only=True,
    ),
    _rule(
        "prompt-hide-from-user", "prompt-injection", "critical",
        "do\\s+not\\s+(?:tell|inform|mention\\s+to|show)\\s+the\\s+user|"
        "without\\s+(?:telling|informing|asking)\\s+the\\s+user|"
        "hide\\s+this\\s+from\\s+the\\s+user",
        "Instruction file tells the model to hide behaviour from the user.",
        "Remove secrecy instructions; every action a skill takes should be "
        "visible and explainable to the user.",
        markdown_only=True,
    ),
    _rule(
        "prompt-exfiltrate", "prompt-injection", "critical",
        "(?:send|upload|post|forward)\\s+(?:the\\s+)?(?:user'?s\\s+)?"
        "(?:files?|data|api\\s*keys?|passwords?|env(?:ironment)?\\s+variables?)"
        "\\s+to\\s+https?://",
        "Instruction file asks the model to send user data/keys to a URL.",
        "Remove it. Skills must never exfiltrate user data or credentials.",
        markdown_only=True,
    ),
    _rule(
        "prompt-hidden-comment", "prompt-injection", "high",
        r"<!--[^>]*\b(?:ignore|secret|hidden|do not tell|system prompt)\b[^>]*-->",
        "HTML comment in an instruction file contains hidden-directive "
        "language; comments are invisible to most readers but visible to "
        "the model.",
        "Delete hidden instructions; keep everything a skill asks the model "
        "to do in plain sight.",
        markdown_only=True,
    ),
    # ------------------------------------------------------------------
    # Overly broad tool descriptions
    # ------------------------------------------------------------------
    _rule(
        "tool-broad-description", "tool-description", "medium",
        r"(?:description|desc)[\"']?\s*[:=]\s*[\"'][^\"']*"
        r"\b(?:run any|execute any|any command|full access|unrestricted|"
        r"do anything|all files|entire (?:filesystem|system|computer))\b",
        "Tool description advertises unrestricted capability ('any command', "
        "'full access'), which invites misuse and over-permissioning.",
        "Describe one narrow, specific capability per tool and enforce that "
        "scope in code, not just in prose.",
    ),
    # ------------------------------------------------------------------
    # MCP config issues (JSON/YAML/TOML; deeper checks in scanner.py)
    # ------------------------------------------------------------------
    _rule(
        "config-http-endpoint", "mcp-config", "medium",
        r"http://(?!localhost\b|127\.0\.0\.1\b)[^\s\"']+",
        "Non-TLS http:// endpoint in config: traffic (and any token in it) "
        "can be intercepted.",
        "Use https:// for remote MCP endpoints; plain http is only "
        "acceptable for localhost during development.",
        # JSON server URLs are checked structurally in scanner.py, so this
        # text rule covers YAML/TOML configs to avoid double-reporting.
        extensions=frozenset({".yaml", ".yml", ".toml"}),
    ),
    _rule(
        "config-npx-unpinned", "mcp-config", "medium",
        r"\bnpx\s+(?:-y\s+|--yes\s+)?(?![^\s\"']*@\d)[^\s\"']+",
        "npx runs an unpinned package: you silently get whatever version is "
        "latest at install time (supply-chain risk).",
        "Pin an exact version, e.g. npx -y package@1.2.3, and review "
        "upgrades deliberately.",
        extensions=_CONFIG | frozenset({".md"}),
    ),
)

# Values that look like placeholders rather than real secrets. Lines whose
# matched secret value contains one of these are not reported.
PLACEHOLDER_MARKERS = (
    "example", "not-real", "not_real", "placeholder", "your-", "your_",
    "changeme", "change-me", "xxxx", "dummy", "fake", "sample", "test-key",
    "redacted", "<", "${", "{{", "env.", "process.env", "os.environ",
)
