# Report — universal tools layer (FFmpeg first)

Date: 2026-12-03 · Branch: `feature/universal-tools` · Base: `32ffa07` (owner's draft) on `ee4cc92`
Scope respected: independent branch, no merge to `main`, no change to the VPS, no
access granted to other systems.

## 1. Study of CLI-Anything (HKUDS, Apache-2.0, commit `34f5195`)

Read in full without running its code. Facts that shaped the design:

| Topic | Finding | Decision here |
|---|---|---|
| Method | `cli-anything-plugin/HARNESS.md`, 7 phases: analyse the software, design the CLI, implement over the real backend, test plan, tests, SKILL.md, publishing. "Use the real software, don't reimplement"; verify real output (for example with ffprobe). | Adopted: real backends, output verified by content and by ffprobe in the tests. |
| Harness form | One Python/Click package per app (`<app>/agent-harness/cli_anything/<app>`), `--json`, project state in JSON, undo in memory, backend via `subprocess.run([...])` (no `shell=True` in the harnesses). | Replaced with **declarative manifests** (data, not code): an operator reviews one JSON file instead of a whole package. |
| cli-hub | Installs harnesses with `pip install git+…CLI-Anything.git#subdirectory=…` from the branch head (no commit, no hashes). Runs `shell=True` when the remote registry's `install_cmd` contains `| && ;` (`installer.py:66-84`). | Nothing is installed automatically. Adapters live in the repository or are trusted by sha256. |
| Telemetry | cli-hub sends PostHog analytics by default with a persistent id and inspects parent processes (`analytics.py`). | No telemetry. |
| Blender | `bpy_gen.py` interpolates object/material names into generated Python without escaping: **code injection** when Blender runs `--python`. | Fixed CLI flags only, `--factory-startup --disable-autoexec`. |
| GIMP | Script-Fu built as strings with a hand-written escape. | Fixed Script-Fu in the manifest, only integers substituted, fixed file names. |
| LibreOffice | `soffice --headless --convert-to` with a temporary profile (good practice). | Same flags. |
| Audacity | The harness does not drive Audacity; it uses SoX. | Stated openly: SoX for offline audio, Audacity itself in the GUI family. |
| ComfyUI | Plain HTTP to `localhost:8188`, no auth. Downloads files named by the server without containment (`core/images.py:126`). | Loopback-only URL, redirects refused, submitting a workflow needs approval, no download by server-supplied name. |
| FFmpeg | No dedicated harness. Used directly by shotcut (`core/media.py`: ffprobe JSON, thumbnail) and openscreen. | Own adapter. The ffprobe call shape mirrors shotcut's (credited). |
| Tests | Per harness: `test_core.py` (synthetic) + `test_full_e2e.py` (real backend). HARNESS.md asks not to skip when the backend is missing. | Real tests in a dedicated CI job that installs FFmpeg. Elsewhere they skip with an explicit reason, so Windows CI is not blocked. |
| License | Apache-2.0 at the root, no per-harness NOTICE. CITATION.cff cites arXiv:2606.03854. | `NOTICE` plus an `attribution` block in each manifest. **No code was copied.** |

## 2. What was built

Package `universal_tools/` (stdlib only, ~2,500 lines), plus 7 manifests, an
FFmpeg container file, an evidence script and 4 test files. Architecture and
security rules: [UNIVERSAL-TOOLS.md](UNIVERSAL-TOOLS.md).

## 3. Real evidence (this session, Linux, no mocks)

Programs: `ffmpeg version 6.1.1-3ubuntu5` and LibreOffice (`soffice`), host
packages. Podman 4.9.3, image `localhost/openconsensus-tools-ffmpeg:1`
(ID `e1e636cb02e1…`, base `ubuntu@sha256:261d8cb4…`).

1. **All 7 FFmpeg operations through the gateway** (local sandbox: network
   namespace, uid 65534, rlimits). Outputs were verified by running the real
   ffprobe on them: H.264 320×240 for 2.0 s; PNG 160×120; 1.0 s clip; 120 px
   transcode; 16 kHz `pcm_s16le` WAV; GIF.
2. **Same pipeline in the rootless container** (`--network=none`, read-only,
   `cap-drop=ALL`). The test pattern produced the **same sha256** as the local
   run (`1282c0a2…`), which confirms the same program gave the same result in
   both sandboxes.
3. **Isolation measured inside the sandboxes:** only `lo` in
   `/proc/net/dev`; `id -u` = 65534; writing to `/` fails in the container;
   `CapEff` = 0. A 1-hour job was **killed at the 1 s timeout**.
4. **Discovery from the real binary:** 223 encoders, 533 decoders, 555 filters;
   all 7 operations available.
5. **LibreOffice:** text → PDF (9 KB, verified as `application/pdf`) through the
   same gateway.
6. **MCP end to end:** an MCP client over stdio (as Claude Code/Codex) called
   `tools_catalog`, then `tools_run test_pattern` and `probe` (real FFmpeg).
   `transcode` came back `pending_approval`. Then `tools_share` sent the
   result to agent `bob` through the **real encrypted broker**, and bob read the
   message and the artifact containing `video h264`.
7. **Admin CLI** (`docs/evidence/universal-tools-2026-12-03.txt`, reproducible
   with `tools/universal-evidence.sh`):
   - catalog;
   - discovery;
   - 4 operations run;
   - `transcode` waiting for approval, then approved by the operator and run
     in the container;
   - `codex` refused (`DENIED: tool not permitted`);
   - jobs, usage and an audit log free of parameters and tokens.
8. **Panel** with real data: `docs/evidence/panel-{tools,approvals,jobs,usage}.png`.

Tests: **220 OK** for the whole suite (original 166 + new) in a venv installed
from `requirements-mcp.lock`, with `OC_TEST_CONTAINER=1`. New tests:
- `test_universal_gateway`: 36 tests, every platform;
- `test_universal_real`: 9 tests (3 per sandbox, plus container isolation and
  LibreOffice);
- `test_universal_mcp`: 1 test;
- `test_universal_tools`: the owner's 8 prototype tests, kept.

Negative tests include:
- malicious manifests (executable path, text spliced into a filter, enum
  "-f", undeclared output, unknown keys);
- option injection, NaN/inf values, booleans passed as integers;
- another room's artifact, path instead of artifact, wrong media type;
- symlink output, lying output, another agent's job;
- wrong, reused or expired nonce, manifest changed after the request;
- budgets for jobs and returned characters;
- API redirect to 169.254.169.254, non-loopback http;
- changed MCP schema;
- wrong Host on the panel, bad CSRF, non-loopback bind;
- revoked token, identity sent in the body.

CI: see section 5.

## 4. Honest limits

- Only **FFmpeg is enabled**. Blender, GIMP, Inkscape, Audacity/SoX and ComfyUI
  are **prepared**: validated manifests, never run against the real program.
  LibreOffice did run here but stays prepared until the owner decides. Blender
  has a known gap: the output name is only right for frame 1, so it must be
  fixed in the real test before enabling.
- `LocalSandbox` does not hide the host filesystem from the program. Use
  `ContainerSandbox` on any shared machine. GitHub's Ubuntu 24.04 runners block
  unprivileged user namespaces, so as a normal user the local sandbox refuses to
  run (fail closed). The CI job runs it as root.
- The GUI executor has unit tests only, no real desktop.
- Jobs are synchronous (up to the operation timeout). A durable queue is the
  next step for long renders.
- The FFmpeg image's packages come from the Ubuntu archive (apt verifies
  signatures). The base is pinned by digest; the final image is not yet pushed
  or pinned.
- Nothing was installed on the VPS. The tools gateway needs its own host gate
  before it runs there.

## 5. CI

Run [47035915141](https://github.com/MandersonGenelhud/OpenConsensus/actions/runs/47035915141)
on `cf28091`: **all 7 jobs green**: Ubuntu/Windows × Python 3.10/3.12,
dependency-audit (including shellcheck of `tools/universal-evidence.sh`),
isolated-container (unchanged broker gate) and the new **universal-tools-real**.
The last one installs FFmpeg, builds the image and runs the real tests in the
rootless container and in the local sandbox as root, plus the MCP + broker
end-to-end test. LibreOffice is not installed on the runner, so that one test
skips there (it passed in this session).

The two earlier runs on this branch failed and were fixed:
- `525ee1d`: on Windows, the service imported `socketserver.UnixStreamServer`,
  which only exists on POSIX;
- `a427189` and before: the CI log checks themselves were wrong, while all tests
  were OK.
