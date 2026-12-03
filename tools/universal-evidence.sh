#!/usr/bin/env bash
# Reproducible evidence run for the universal tools layer (real FFmpeg, no mocks).
# Usage: bash tools/universal-evidence.sh OUTPUT_FILE
# Needs: ffmpeg/ffprobe; for the container steps, podman and the image built from
# deploy/Containerfile.tools-ffmpeg. Runs as root for the local sandbox's network
# namespace (or as a user allowed to create user namespaces). Prints no tokens.
set -euo pipefail
OUT="${1:?output file}"
E="$(mktemp -d /tmp/oc-evid.XXXXXX)"
chmod 711 "$E"
trap 'rm -rf "$E"' EXIT
cp examples/tools-grants.example.json "$E/grants.json"
run() {
  echo
  echo "\$ python -m universal_tools $*"
  python3 -m universal_tools --home "$E/home" --grants "$E/grants.json" "$@" 2>&1 | sed "s|$E|\$EVID|g" || true
}
{
  echo "OpenConsensus universal tools - evidence run (real programs, no mocks)"
  echo "date: $(date -u +%FT%TZ)  kernel: $(uname -sr)  $(python3 --version)"
  echo "ffmpeg: $(ffmpeg -hide_banner -version | head -1)"
  if command -v podman >/dev/null; then
    echo "podman: $(podman --version)  image: $(podman image inspect localhost/openconsensus-tools-ffmpeg:1 --format '{{.Id}}' 2>/dev/null || echo not-built)"
  fi
  run --sandbox local catalog
  run --sandbox local discover ffmpeg | python3 -c '
import json, sys
text = sys.stdin.read()
head, body = text[:text.index("{")], json.loads(text[text.index("{"):])
body.pop("detail", None)
print(head + json.dumps(body, indent=1))'
  run --sandbox local run studio claude ffmpeg test_pattern --params '{"seconds": 3, "size": "640x360"}'
} > "$OUT"
REF="$(grep -o 'artifact:sha256:[0-9a-f]*' "$OUT" | head -1)"
IN="{\"input\": \"$REF\"}"
{
  run --sandbox local run studio claude ffmpeg probe --inputs "$IN"
  run --sandbox local run studio claude ffmpeg thumbnail --params '{"at_seconds": 1.5, "width": 320}' --inputs "$IN"
  run --sandbox container run studio claude ffmpeg gif --params '{"duration": 2, "width": 240}' --inputs "$IN"
  echo; echo "# transcode is marked require_approval for claude in the grants: it must wait"
  run --sandbox container run studio claude ffmpeg transcode --params '{"height": 240}' --inputs "$IN"
  echo; echo "# codex is only granted probe and thumbnail: transcode must be refused"
  run --sandbox local run studio codex ffmpeg transcode --inputs "$IN"
} >> "$OUT"
APR="$(python3 -m universal_tools --home "$E/home" --grants "$E/grants.json" approvals | grep -o '"id": "apr_[0-9a-f]*"' | head -1 | cut -d'"' -f4)"
{
  run approvals | grep -v '"nonce"'
  echo; echo "# the human operator approves on the CLI (the panel offers the same button)"
  run --sandbox container approve "$APR" --reason "evidence run: approved by the operator"
  run jobs
  run usage
  echo; echo "# audit log: identifiers, hashes and statuses only (no parameters, no contents, no tokens)"
  run audit
} >> "$OUT"
echo "written $OUT"
