#!/usr/bin/env bash
# Regenerate the hash-locked requirement files from the ranged *.txt inputs.
# Maintainer tool; needs network access to PyPI and uv (a resolver used only
# here, never at runtime). pip-compile resolves for the running interpreter and
# platform only, so a lock made on Linux would miss pywin32 (Windows) and the
# Python 3.10 backports; uv's --universal mode resolves every supported target
# at once and writes environment markers for the per-version/per-platform pins.
# After regenerating: python3 tools/audit_locks.py, run the tests, commit.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
UV="${UV:-uv}"
command -v "$UV" >/dev/null || { echo "uv not found (pip install uv, or set UV=/path/to/uv)"; exit 1; }
STAMP="$(date -u +%Y-%m-%d)"
VERSION="$("$UV" --version)"

# compile OUT "PURPOSE" "TARGET DESCRIPTION" "TARGET FLAGS" INPUT...
compile() {
  local out="$1" purpose="$2" target="$3" flags="$4"; shift 4
  local tmp
  tmp="$(mktemp "$out.XXXXXX")"
  # shellcheck disable=SC2086  # $flags is a deliberate list of options
  "$UV" pip compile --quiet $flags --generate-hashes --no-header --no-annotate "$@" -o "$tmp"
  {
    echo "# $purpose"
    echo "# Generated $STAMP with $VERSION by tools/compile-locks.sh:"
    echo "#   uv pip compile $flags --generate-hashes $*"
    echo "# Target: $target. Do not edit by hand."
    echo "# Install: python -m pip install --require-hashes --only-binary=:all: -r $out"
    cat "$tmp"
  } > "$out"
  rm -f "$tmp"
}

UNIVERSAL="--universal --python-version 3.10"
UNIVERSAL_TARGET="universal resolution, CPython 3.10+ on Linux, Windows and macOS (environment markers select the per-version/per-platform pins)"

compile requirements-security.lock "Broker image dependencies (deploy/Containerfile.secure)." \
  "$UNIVERSAL_TARGET" "$UNIVERSAL" requirements-security.txt
compile requirements-mcp.lock "MCP bridge + test dependencies (CI, operator workstation); superset of requirements-security.lock." \
  "$UNIVERSAL_TARGET" "$UNIVERSAL" requirements-mcp.txt requirements-security.txt
compile tools/requirements-audit.lock "pip-audit for the CI audit job only (never installed with the broker)." \
  "CPython 3.12 on Linux (the CI audit job)" "--python-version 3.12 --python-platform linux" tools/requirements-audit.in
echo "Locks regenerated. Next: python3 tools/audit_locks.py"
