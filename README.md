# MCP Security Scanner — Scan MCP Servers & Agent Skills for Security Risks Before You Install Them

**MCP security · MCP server scanner · agent skills security · Claude Code · Cursor · Model Context Protocol**

A zero-dependency Python tool that scans a [Model Context Protocol (MCP)](https://modelcontextprotocol.io)
server or agent skill directory for security risks **before** you install it into
Claude Code, Cursor, or any other MCP client. MCP servers and skills run with
your permissions and can read your files, run commands, and talk to the network —
this scanner gives you a fast, readable risk report and a 0–100 safety score
before you trust one.

## What it checks

| Category | Examples |
|---|---|
| Shell / code execution | `os.system`, `subprocess(..., shell=True)`, `child_process` `exec`, `eval`, `curl … \| sh` |
| Hardcoded secrets | API-key-shaped strings (`sk-…`, `ghp_…`, `AKIA…`, …) and `token = "…"` assignments (documented placeholders like `sk-example-not-real` are ignored) |
| Filesystem access | `shutil.rmtree`, `rm -rf`, references to `~/.ssh` / `~/.aws`, path-traversal hints |
| Network exfiltration | Outbound `requests.post` / `fetch` POST, base64 encoding of data, raw sockets |
| Prompt injection | `SKILL.md`/README phrases telling the model to ignore earlier instructions or hide behaviour from the user, hidden HTML-comment directives, or to send user files to an external URL |
| Overly broad tools | Tool descriptions advertising "run any command", "full access", "unrestricted" |
| MCP config issues | Plaintext secrets in `env`, unpinned `npx -y <package>` launches, non-TLS `http://` server URLs |
| Project hygiene | Missing `LICENSE` file |

Every finding includes severity (**critical / high / medium / low**), `file:line`,
an explanation, and a concrete fix suggestion.

## Install

Requires Python 3.10+. No third-party dependencies.

```bash
git clone https://github.com/faisal-agent-skills/mcp-security-scanner.git
cd mcp-security-scanner
pip install .          # provides the mcp-security-scanner command
# …or skip installing and run it straight from the clone:
python -m mcp_security_scanner <path-to-scan>
```

## Usage

```bash
# Scan a downloaded MCP server or skill before installing it
mcp-security-scanner ./some-mcp-server

# Machine-readable output for CI
mcp-security-scanner ./some-mcp-server --json

# Fail CI on medium findings and above (default: high; also: critical, low, never)
mcp-security-scanner ./some-mcp-server --fail-on medium
```

Exit codes: `0` = no finding at/above `--fail-on`, `1` = findings at/above the
threshold, `2` = usage error (e.g. path does not exist).

### Sample output

Scanning the deliberately risky sample in [`examples/risky_mcp_server.py`](examples/risky_mcp_server.py):

```text
$ python -m mcp_security_scanner examples/risky_mcp_server.py
MCP Security Scanner
Target: examples/risky_mcp_server.py
Files scanned: 1
Safety score: 13/100 (grade F)

Findings: 2 critical, 2 high, 1 medium, 0 low

[CRITICAL] risky_mcp_server.py:18 (shell-os-system / shell-execution)
  os.system() runs a shell command; arguments are rarely escaped safely.
  Fix: Use subprocess.run([...], shell=False) with an argument list, and validate any value that comes from a tool call.
...
```

The companion [`examples/safe_mcp_server.py`](examples/safe_mcp_server.py) scores
100/100, and [`examples/risky-mcp-config.json`](examples/risky-mcp-config.json)
shows the MCP-config checks (unpinned `npx`, non-TLS URL).

### Safety score

Starts at 100 and deducts per finding: critical −25, high −15, medium −7,
low −3 (floor 0). Grades: A ≥ 90, B ≥ 75, C ≥ 55, D ≥ 35, otherwise F.

## Limitations — read this

This is a **heuristic, pattern-based** scanner, not a proof of safety or danger:

- A clean scan does **not** guarantee a server/skill is safe; obfuscated or
  novel attacks will pass.
- Some findings are false positives (e.g. a legitimate `requests.post` to a
  documented API). Treat findings as a review checklist, not a verdict.
- Always skim the code and the `SKILL.md` yourself, pin versions, and prefer
  servers/skills from sources you trust.

## Development

```bash
python -m unittest discover -s tests -v
```

Rules live in `mcp_security_scanner/rules.py` (one module, easy to extend);
scanning logic is in `scanner.py`, the CLI in `cli.py`. Pull requests adding
well-tested rules are welcome.

## Support & custom work

- **Custom MCP security audit / hardening:** want your MCP server or agent
  skill reviewed and hardened before release (or a third-party one checked
  before your team installs it)? Open an issue describing the project, or
  reach out via GitHub.
- **Bug reports & rule requests:** open an issue with a minimal example
  (please never paste a real secret — use a placeholder).
- **GitHub Sponsors:** if this scanner saved you from a bad install, consider
  sponsoring via the Sponsor button to support more open agent tooling.

## License

MIT — see [LICENSE](LICENSE).
