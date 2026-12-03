# Universal Tools — Phase 5 proposal and offline policy prototype

Base: ee4cc92f3b4a305627d0e3af6b69a2892a9896a6, the isolated collaboration engine. This is a new experimental
branch. No deployment or existing broker changes are included.

## Upstream inspiration and license

HKUDS CLI-Anything (https://github.com/HKUDS/CLI-Anything), Apache-2.0,
documents a methodology in cli-anything-plugin/HARNESS.md: inspect backend,
map GUI actions, model project state, expose machine-readable CLI commands,
test the actual backend and artifacts, and publish a SKILL.md. CLI-Hub
(https://clianything.cc/) helps discover harnesses. This proposal and prototype
are original MIT-licensed OpenConsensus code, not a copy of the upstream code.
Any future vendored upstream material must retain its license, notices and
attribution, identify modifications, and undergo per-adapter and dependency
license review. Each application's own license and terms still apply. Pin
reviewed source commits and packages; no automatic marketplace installation.

## Architecture

Keep the existing encrypted networkless broker unchanged. A separate trusted
gateway consumes structured tool requests from authenticated agent identities,
not identity fields inside messages. A local operator-owned registry defines
room/agent/tool grants, allowed operations, parameter schemas, effects, resource
budgets, backend versions and immutable image digests. Agents discover only
their granted tools. Agents must never install or register executors themselves.

Proposed flow:
1. Discover capabilities with concise typed schemas (not raw shell help).
2. Submit an intent with a unique request ID, operation ID, typed arguments,
   artifact references, and a deadline. Identity comes from verified transport.
3. Validate exact schema and scope, deny by default, check quota, effect,
   artifact ACL and idempotency. Freeze canonical intent and versions.
4. For mutation, external transmission, cost, deletion or sensitive access,
   require a human approval bound to the canonical intent hash, principal,
   expiry and single-use nonce. A peer message cannot grant approval.
5. Dispatch only the reviewed adapter to a dedicated isolated executor.
6. Verify actual output, store bounded artifacts by hash and ACL, and return
   structured status, evidence, duration and resource usage. Untrusted backend
   output must not be treated as instructions. Reconcile uncertain outcomes
   rather than replay non-idempotent operations.

## Adapter families

- CLI-Anything / existing CLI: fixed executable and subcommand mapped from
  typed fields, no agent-supplied argv, shell or executable path. Separate
  workspace per task. Read inputs through artifact staging; validate output
  paths, symlinks, archive extraction, file sizes and formats.
- MCP: explicit remote identity/endpoint and per-tool scope; deny unexpected
  tool/schema changes. No unrestricted proxy or arbitrary server URL.
- API/OpenAPI: curated operations, fixed hosts and methods, scoped credentials
  inaccessible to models, controlled egress, deny SSRF and redirect escapes.
- Desktop GUI: opt-in agent on an authorized workstation in a restricted
  session, with visible operator stop control. No silent remote desktop,
  passwords, unrestricted clicks, clipboard capture or host access.

Not every program has a usable backend, CLI, API or automatable GUI. Each
adapter must prove supported functionality, and paid/proprietary products
require their own license and access. Do not claim universal compatibility.

## Security boundaries

Never mount the broker vault, SSH keys, host directories, Docker/Podman socket,
or another project's data into an executor. A separate runner identity and
rootless sandbox (or VM for hostile/native GUI code) with a read-only root,
no capabilities, no-new-privileges, seccomp/MAC, bounded CPU/RAM/PIDs/disk,
no network by default, and controlled ephemeral workspace. The host-side
dispatcher must not itself accept arbitrary commands; it alone constructs a
fixed runtime invocation from reviewed manifests. Do not treat containers as
perfect isolation. For networked adapters use separate restricted workers,
egress allowlists, and scoped secrets. No public endpoints on the owner's VPS.
Keep agent workstations isolated from each other's tokens.

Use append-only, access-controlled records with request ID, principal, tool
version, effect, approval reference, status, time and artifact references.
Never log secrets, raw private inputs or sensitive outputs. Bound stdout,
stderr, log growth, task duration, retries, parallel jobs and aggregate cost.
Apply retention and backup policy. No real client data in tests.

## Initial prototype (implemented here)

`universal_tools/catalog.py` is a pure in-memory policy and intent planner,
with a closed synthetic catalog and explicit operator-supplied grants. It
filters discovery by (room, agent), validates exact fields and UTF-8 size,
rejects unknown tools and file paths, and returns a preview or an
approval-required intent. It never executes anything, and does not accept
approval or authentication claims from the request. The grant map is trusted
configuration, not a remote protocol. There is no executor, actual CLI-Anything
harness, durable approval store, MCP integration or network route in this
prototype. Do not expose it as an authorization service.

Tests: `python -m unittest discover -s tests -p test_universal_tools.py -v`.
CI must be verified for the exact new revision. These are policy tests, not
evidence of real application operation.

## Implementation gates

A. Independent review of policy schema and authenticated dispatch binding;
   signed/versioned registry, revocation and per-operation grants.
B. Durable queue, approval lifecycle, replay protection, audit and quotas;
   no execution until all negative authorization tests pass.
C. First isolated offline executor with a fixed harmless text/image operation.
   Test actual backend, timeout and child cleanup, output caps, malicious
   paths, denial of network/host access, no credentials or engine socket.
D. Pin and review CLI-Anything harnesses one at a time. First real integrations:
   FFmpeg/FFprobe for video metadata and rendering, Blender for controlled
   renders, and LibreOffice for conversion. Check actual available upstream
   commands and dependencies before enabling. No bulk installation.
E. Add MCP tools for discover/submit/status/results to the gateway, separate
   from the broker; verify Claude Code, Codex and GPT clients with real
   authorized identities. Integrate consent and budget controls.
F. Desktop/API adapters and private user UI, then FrameChain workflow using
   verified artifacts. Do not run these on the existing VPS until separate
   host gates and explicit operator approval. Prefer a dedicated worker host
   for render workloads. No public access.
