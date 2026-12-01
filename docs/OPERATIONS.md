# Operator runbook — isolated VPS profile

Companion to [ISOLATION.md](ISOLATION.md) (security model and policy). Every
command here is run by a human: `root` only where marked **(admin, root)**,
everything else as the dedicated non-root broker account (`OPERATOR` below).
`HOST`, `OPERATOR` and `oc-tunnel` are placeholders. Steps marked
**validate on host** were implemented and unit-tested with fakes, but could not
be exercised against a real Podman, systemd, sshd or VPS by the maintainers.

## 1. Dependencies and supply chain

| File | Used by | Contents |
|---|---|---|
| `requirements-security.txt` / `requirements-mcp.txt` | humans, `tools/compile-locks.sh` | Ranged direct dependencies (inputs only) |
| `requirements-security.lock` | `deploy/Containerfile.secure` | `cryptography` and its dependencies, every file sha256-pinned |
| `requirements-mcp.lock` | CI, operator workstation (MCP bridge) | MCP SDK + `cryptography`, superset of the security lock |
| `tools/requirements-audit.lock` | CI audit job | `pip-audit` and its dependencies |

The two runtime locks are **universal**: one file covers CPython 3.10+ on
Linux, Windows and macOS, with environment markers for the pins that differ
(`pywin32` on Windows only; older `starlette`, `uvicorn`, `rpds-py`,
`pydantic-settings`, `python-multipart`, `sse-starlette`, `pycparser` and the
`exceptiongroup`/`typing-extensions` backports on Python 3.10, because the
current releases dropped 3.10). `pip-compile` was not used for these because it
resolves for the running interpreter only: a lock compiled on Linux/Python 3.13
silently lacks `pywin32` and the 3.10 backports, so `--require-hashes` would
fail on the Windows and 3.10 CI jobs. The universal resolution was cross-checked
against `pip-compile --generate-hashes` on Linux/Python 3.13 (identical pins).

Install (any platform):
```bash
python -m pip install --require-hashes --only-binary=:all: -r requirements-mcp.lock
```

Regenerate after changing a `*.txt` input (needs network and `uv`), then audit:
```bash
bash tools/compile-locks.sh
python -m pip install --require-hashes -r tools/requirements-audit.lock
python tools/audit_locks.py
```
`tools/audit_locks.py` audits **every** pin of every lock regardless of
markers (a plain `pip-audit -r requirements-mcp.lock` would only audit the pins
selected for the running interpreter) and exits non-zero on any finding. CI runs
it in the `audit` job.

### Audit record

| Date | Locks | Tool | Result |
|---|---|---|---|
| 01/12/2026 | `requirements-security.lock`, `requirements-mcp.lock` (38 distinct pins across all markers), `tools/requirements-audit.lock` (29 pins) | pip-audit 2.10.1 (PyPI advisory / OSV data of that day) | No known vulnerabilities |

Also verified on 01/12/2026: `pip download --require-hashes --only-binary=:all:`
of the marker-selected pins succeeds for Windows x86-64 (3.10, 3.12), Linux
x86-64 (3.10, 3.12, 3.13) and, for the security lock, Linux x86-64 and aarch64
on 3.12 (the image). Re-run the audit before every deployment; advisories are
published continuously.
