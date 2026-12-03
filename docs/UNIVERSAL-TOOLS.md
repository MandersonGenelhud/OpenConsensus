# Universal tools — AI agents operating real programs

Branch `feature/universal-tools`, based on the collaboration engine (`ee4cc92`).
Experimental. It does not change the broker and is not deployed anywhere.
Evidence and status: [UNIVERSAL-TOOLS-REPORT.md](UNIVERSAL-TOOLS-REPORT.md).

## What it does

Agents (Claude Code, Codex, a GPT worker) ask for **operations** of reviewed
**adapters**: "ffmpeg.thumbnail at 1.5 s, width 320, on artifact X". The
gateway checks the agent's permissions, validates every parameter against a
typed schema and enforces the budget. Operations that change something outside
the sandbox wait for a human approval. The gateway then runs the real program in
an isolated sandbox, verifies the files it produced and stores them by hash. The
agent gets back a short text with artifact references. The agent can share that
result with the other agents of the room through the encrypted broker.

```
agent ──MCP──▶ mcp_tools.py ──Unix socket + token──▶ service.py ─▶ gateway.py
                                                                    │ grants / budgets / approvals (store.py)
                                                                    ├─ cli  ─▶ executor.py  (ContainerSandbox | LocalSandbox)
                                                                    ├─ api  ─▶ remote.ApiExecutor   (fixed base URL)
                                                                    ├─ mcp  ─▶ remote.McpExecutor   (pinned tool schemas)
                                                                    └─ gui  ─▶ gui.GuiExecutor      (consent + kill switch)
human ──▶ python -m universal_tools (CLI)  |  panel.py (127.0.0.1 only)
```

| Requested piece | Where |
|---|---|
| Universal tool catalog | `universal_tools/adapters/*.json` + `Registry` (`gateway.py`); schema in `manifest.py` |
| Adapter creator | `creator.py`: drafts from a CLI's help text (probed in the sandbox), an OpenAPI 3 document, an MCP `tools/list` reply, or a GUI app |
| Isolated executor | `executor.py`: rootless Podman/Docker (`--network=none --read-only --cap-drop=ALL`, limits) or local rlimits + network namespace + drop to `nobody` |
| Capability discovery | `discovery.py`: asks the real backend (versions, encoders, decoders, filters) and marks operations whose `requires` are missing |
| Per-agent permission control | `Grants`: room/agent → tools → operations, plus forced approvals |
| Human approval for sensitive operations | effects other than `read`/`create` always wait. Each approval is bound to the intent hash and the manifest sha256, has a single-use nonce and an expiry, and can only be decided from the CLI or the panel |
| Resource and token control | manifest limits (time, CPU, memory, file size, stdout); daily budgets per agent (jobs, CPU, bytes, **characters returned**); compact results |
| Sharing results between agents | `Gateway.publish` / MCP `tools_share`: a summary artifact plus a short message in the room (broker v2) |
| Real tests | `tests/test_universal_real.py`, `tests/test_universal_mcp.py`, CI job `universal-tools-real` |
| Admin panel | `panel.py`: tools (license/attribution/discovery), approvals, runs, usage, permissions, audit |

## Security rules (applied outside the model)

- Agents never send argv, executables, paths, hosts, URLs or credentials. A
  manifest defines a fixed argv template. Its placeholders (`{exe:}`, `{in:}`,
  `{out:}`, `{param:}`) are filled only with values the gateway generated or
  validated. Free text is allowed only with an anchored pattern, only as a whole
  argv token, and never starting with `-`. Enum values cannot look like options.
- Manifests are data, not code: no generated scripts, no `eval`, no shell.
  CLI-Anything's Blender harness builds Python from object names without
  escaping, which allows code injection; that approach was deliberately not
  reused. Executables are bare names that the operator resolves.
- Agent identity comes from the token on the socket. Room/agent fields in the
  request body are ignored.
- Artifacts are content-addressed and scoped to a room. Inputs are copied into
  a fresh workspace. Outputs must be regular files (no symlinks), non-empty,
  within the size limit, and match the declared media type by content sniffing.
- The sandboxes fail closed if they cannot isolate the network.
  `ContainerSandbox` is the boundary for servers. `LocalSandbox` still exposes
  the host filesystem, so use it only on a personal workstation with trusted
  inputs.
- The audit log (`state/audit.log`) records identifiers, hashes, effects and
  statuses. It never records parameter values, file contents, backend output or
  tokens. The database and the log live in `state/` (0700). The home directory
  and `work/` are traverse-only (0711), so the sandbox uid reaches only its own
  workspace.
- The panel binds only to loopback, checks the Host header (DNS rebinding),
  requires an admin token, uses HttpOnly SameSite=Strict cookies and CSRF tokens,
  a strict CSP and no JavaScript.
- API adapters use one fixed base URL: https, or plain http on loopback only.
  Redirects are refused. Credentials come from operator files and are never
  returned to agents.
- MCP adapters pin each tool's input-schema sha256. If the server changes a
  tool, calls to it are refused.
- GUI adapters need a consent file written by the human on that workstation,
  with an expiry, the display and one window class. A kill-switch file stops
  them. They are limited to a closed set of actions, and every action needs an
  approval.

## Adapters

| Adapter | Kind | Status | Backend call |
|---|---|---|---|
| ffmpeg | cli | **enabled**, tested for real | `ffmpeg`/`ffprobe`: probe, test_pattern, thumbnail, transcode, trim, extract_audio, gif |
| libreoffice | cli | prepared, conversion tested for real here | `soffice --headless --convert-to pdf` |
| blender | cli | prepared | `blender --background --factory-startup --disable-autoexec … --render-frame N` |
| gimp | cli | prepared | `gimp-console -i -b <fixed Script-Fu>` with integers only |
| inkscape | cli | prepared | `inkscape in.svg --export-type=png/pdf` |
| audacity | cli | prepared | SoX (Audacity has no headless CLI; mod-script-pipe belongs to the GUI family) |
| comfyui | api | prepared, executor tested against a local fake server | `http://127.0.0.1:8188` `/system_stats`, `/queue`, `/history/{id}`, `POST /prompt` (cost → approval) |

"Prepared" means the manifest is validated and reviewed but hidden from agents.
To enable one: run its real backend test, set `"status": "enabled"`, then trust
its sha256 if it lives in the operator directory.

## Using it (operator)

```bash
python -m universal_tools --home ~/.oc-tools --grants grants.json --sandbox container catalog
python -m universal_tools ... discover ffmpeg
podman build -t localhost/openconsensus-tools-ffmpeg:1 -f deploy/Containerfile.tools-ffmpeg deploy
python -m universal_tools ... issue-token studio claude          # printed once, stored as sha256
python -m universal_tools ... serve --socket ~/.oc-tools/tools.sock
python -m universal_tools ... panel --port 8770                  # http://127.0.0.1:8770
python -m universal_tools ... approvals | approve apr_… | reject apr_…
python -m universal_tools ... create-adapter cli inkscape        # draft in ~/.oc-tools/drafts
python -m universal_tools ... trust ~/.oc-tools/adapters/x.json
```

Agent (Claude Code):

```bash
claude mcp add oc-tools -- python -m universal_tools.mcp_tools \
  --tools-socket /path/tools.sock --tools-token-file ~/.oc/tools.token \
  --room studio --agent claude --broker-socket /path/broker.sock --broker-token-file ~/.oc/broker.token
```

The MCP tools are `tools_catalog`, `tools_run`, `tools_status`, `tools_result`,
`tools_upload` and `tools_share`. Grants format: `examples/tools-grants.example.json`.

## Not done / limits

- Nothing was installed on the VPS. Per the rules, a render worker should be a
  separate host or account, with its own gate and the owner's approval.
- Only FFmpeg is enabled. The other adapters need their real backend test
  (LibreOffice passed here, but it stays "prepared" until the owner decides).
- The GUI executor has unit tests only. It has never driven a real desktop.
- The container image is built locally from a digest-pinned base. Pin the
  pushed image digest for production.
- Jobs run synchronously inside the request (up to the operation timeout). A
  durable queue with workers is the next step for long renders.
