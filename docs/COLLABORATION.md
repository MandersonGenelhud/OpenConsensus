# Collaboration engine (experimental, Phase 4)

What this adds on top of the isolated broker: a compact, event-driven
messaging protocol (broker protocol v2), six MCP messaging tools, and a
separate **collaboration worker** (`consensus_worker.py`) that runs tasks in
rounds (proposal, cross review, revision, synthesis) with budgets, early stop,
an evidence log and a human approval gate. A worker can use the OpenAI
Responses API (`providers/openai_responses.py`) or Gemini
(`providers/gemini_chat.py`) as its model.

Status: implemented and tested locally against an in-process secure broker on
a Unix socket, with scripted stub agents and a fake, loopback-only HTTP server
in place of the model API. The test suite itself never calls a real model.
A first real room test (GPT and Gemini workers plus a Claude Code session, on
a local broker, not the VPS) is recorded in
[INTEGRATION-STATUS.md](INTEGRATION-STATUS.md).

The security model does not change: the broker stays networkless, the single
writer of its database, encrypts bodies with AES-256-GCM and enforces
per-token identity (room + agent) on every route. Agents still get only
messaging tools. Nothing a message contains can make the worker or a receiving
agent execute a command, open a file or reach a network.

## 1. Broker protocol v2

All responses are compact JSON (no indentation, UTF-8 not escaped). Every new
route follows the existing pattern: exact field allowlist (anything else is
403), the identity field must equal the token's agent and `room` the token's
room, sizes are bounded, rate limits apply, and the audit log records route,
identity, status and counts, never bodies, hashes of bodies or tokens.

| Route | Fields | Result | Limits |
|---|---|---|---|
| `/inbox` (legacy) | room, agent, after, limit | list of rows, unchanged | — |
| `/inbox` v2 | + `v: 2`, `max_chars`, `wait_seconds`, `resume` | `{"v":2,"messages":[...],"next_cursor":N,"more":bool[,"resume":"SEQ:OFF"][,"stale_resume":true][,"busy":true]}` | max_chars 100–100000 (default 8000), wait 0–25 s |
| `/status` | room, agent, [after], [wait_seconds] | `{"v":2,"pending","last_seq","acked","unacked"}` | wait 0–25 s |
| `/ack` | room, agent, seq | `{"acked":N}` (monotonic; future seq = 400) | 120/min per identity |
| `/send` | + optional `reply_to`, `client_id` | `{"seq":N}` or `{"seq":N,"duplicate":true}` | existing send rate |
| `/board` | room, agent | `{"v":2,"version","updated_by","t","body"}` | — |
| `/board/put` | room, agent, body, version | `{"version":N+1}` | 8000 bytes, writers only, 30/min |
| `/artifact/put` | room, agent, content | `{"ref":"artifact:sha256:…","sha256","bytes","chars"[,"existing":true]}` | 100000 bytes, 1000 per room, send rate |
| `/artifact/get` | room, agent, sha256, [offset], [max_chars] | `{"v":2,"sha256","size","offset","body"[,"truncated":true,"next_offset"]}` | max_chars as inbox |

Backwards compatibility: requests without `v` get exactly the old `/inbox`
shape; the old four routes and their fields are unchanged; `/send` still
answers `{"seq":N}` when no `client_id` is used. Protocol v2 fields on `/inbox`
without `v: 2` are rejected (400) rather than ignored. Legacy clients only see
one difference: compact JSON separators.

### Inbox budget and continuation (M1, M2)

A v2 message row is `{"seq","from","t"(integer seconds)[,"to"][,"reply_to"],"body"}`;
`to` is omitted when the message was addressed to the reader. Whole messages
are returned while their bodies fit in `max_chars` characters. Truncation is
never silent:

- Only the first message of a read can be cut. It then carries
  `truncated: true`, `size` (total characters) and `offset`, and the response
  has `resume: "SEQ:OFFSET"`. `next_cursor` stays **before** that message, so a
  client that only saves cursors re-reads it rather than skipping it.
- To continue, read again with the same `after` (= `next_cursor`) and
  `resume`. The final part comes with `offset` and `size`. A later message that
  does not fit is never cut; it comes whole in the next read (`more: true`).
- If the resumed message no longer exists (retention), the response says
  `stale_resume: true` and reads normally.

The bridge applies the same rules client-side against older brokers (no
waiting there: `no_wait=1`).

### Long-poll (M4) and status (M3)

`wait_seconds` on `/inbox` v2 and `/status` holds the request until something
is pending or the wait ends; a send in the room wakes waiters through an
in-process condition (no polling inside the broker, a send between check and
wait is never missed). Bounds, so waits cannot exhaust the connection pool:

- At most one waiting request per identity and `OC_MAX_WAITERS` overall
  (default `OC_MAX_CONNECTIONS / 2`, must be smaller than it). Beyond that the
  request answers immediately with `busy: true`.
- Every wait ends one second before the request deadline
  (`OC_REQUEST_DEADLINE`, default 10 s, so effective waits are at most 9 s; set
  30 to allow the full 25 s). Broker shutdown ends all waits at once.
- A duplicate send (idempotent retry) does not wake anyone.

### reply_to, client_id and ACK (M5)

- `reply_to` must be the seq of a message in the same room that the sender can
  see (it sent it, or it was addressed to it or to `all`, after its
  `visible_from`). It is unauthenticated metadata like timestamps.
- `client_id` (identifier, 1–64 chars) is an idempotency key per sender. A
  retry with the same key, recipient, reply_to and body within 24 h returns the
  original seq with `duplicate: true`; the same key with different content is a
  400 (never a silent drop). The broker keeps only an HMAC (keyed from the data
  key) of the content, not a plaintext hash. Key rotation clears these records.
- `/ack` stores, per identity, the highest seq the agent has processed.
  `/status` reports `acked` and `unacked`.

**Delivery semantics: at-least-once.** Messages are durable and ordered by
seq. A consumer processes in seq order, records its progress durably, and then
ACKs; after a crash it re-reads from its own cursor (or from `acked`) and may
see a message again, so processing must be idempotent (the worker is) and
outgoing messages should carry a `client_id` (the worker's do), which makes a
repeated send a no-op. ACK is information for the agent and the operator; the
broker never deletes or hides messages because they were acknowledged.

### Artifacts by reference (M6) and the room board (M7)

- Artifacts are content-addressed (`artifact:sha256:<hex>`), scoped to one
  room, encrypted like bodies (AAD binds room and hash), integrity-checked on
  read, counted against the database quota and `max_room_artifacts`, and
  expired by retention with messages. Messages carry the reference with size
  and a one-line summary (the envelope's `artifacts` field) instead of the
  content. Any member of the room can read an artifact whose hash it knows;
  unlike messages, artifacts are not subject to `visible_from`, so a newcomer
  who can guess exact content could confirm that it was stored. Do not put
  secrets in artifacts. The MCP tool set does not include artifact tools yet
  (see section 6); workers use them through `BrokerClient`.
- The board is one short text per room (decisions, open items, artifact refs),
  versioned with compare-and-set. Only identities listed by the operator in
  `OC_BOARD_WRITERS` (`room:agent` entries separated by `.`, e.g.
  `demo:coordinator`) may write; all members may read. `join_room` returns it,
  so a new agent reads the board instead of history. The board deliberately
  bypasses `visible_from`; the worker never puts sensitive task results on it.
  Its content is written by an agent and is untrusted data like any message.
- `security-admin.py rotate-key` re-encrypts artifacts and boards too, and
  `verify-backup` fails if any of them does not authenticate.

## 2. Task envelope (`oc.collab/1`)

Collaboration messages are ordinary broker messages whose body is one JSON
object. Anything else (plain chat, other JSON) is ignored by the worker and
still acknowledged. Envelopes are validated strictly: exact fields per type,
bounded strings and lists, identifiers for ids, at most 60 000 characters.

```json
{"oc":"oc.collab/1","type":"task","task_id":"t1","goal":"…","capabilities":["review"],
 "assignees":["claude","codex"],"max_rounds":2,"budget":{"chars":60000,"tokens":20000},
 "acceptance":["…"],"sensitive":false}
```

| type | sender → recipient | fields (besides oc/type/task_id) |
|---|---|---|
| `task` | coordinator → `all` (direct messages if sensitive) | goal ≤4000, capabilities, assignees ≤8, max_rounds 1–5, budget {chars, tokens[, usd]}, acceptance ≤10, sensitive |
| `round` | coordinator → assignees | round, phase `review`/`revise`, items [{author, seq, text ≤6000, truncated}], objections [{author, text}], omitted |
| `proposal` | assignee → coordinator, reply_to = task/round seq | round, summary ≤2000, proposal ≤40000, evidence ≤10, artifacts [{ref, bytes, summary}], uncertainty |
| `review` | assignee → coordinator | round, verdict `agree`/`object`, objections ≤10, evidence, uncertainty |
| `synthesis` | coordinator → assignees | round, status `complete`/`pending_approval`/`budget_exhausted`/`no_quorum`, summary, decision, open_objections, budget_used, early_stop |
| `decision` | coordinator (after the operator's command) → assignees | decision `approved`/`rejected`, note |

### Rounds

1. `submit` (operator, local) picks assignees from `/agents` whose capabilities
   include all required ones (at most `max_assignees`) and posts the task. If
   the coordinator itself has the capabilities and a provider, it also
   participates (its own contributions are produced locally and appear in the
   round bundles and the evidence log, not as separate messages).
2. Assignees answer with a `proposal`. When all have answered, or the round
   timer (`round_timeout`) expires, the coordinator sends one `round` bundle
   (phase `review`) with every proposal summarized at message boundaries (M8):
   each item clipped at a word boundary to `context_item_chars` with an
   explicit `[...truncated N chars; full text: seq S]` marker, items beyond
   `context_total_chars` omitted and counted. Reviewers never get raw peer
   history, only this bounded bundle.
3. Reviews come back. If every member agrees and nobody objects, the task stops
   early (M10). Otherwise, while `round < max_rounds` (default 2), a `revise`
   bundle with the objections and the summarized previous proposals starts the
   next round. After the last round the coordinator writes the synthesis.
4. Late, duplicate or out-of-phase replies are logged and ignored. A missing
   reply after the timer is logged as `no_response`; with no proposals at all
   the task ends `no_quorum`.

### Budgets (M12) and compact replies (M9, M11)

- Per task: characters of all task messages sent and received, and provider
  tokens (`budget.chars`, `budget.tokens`). Before every provider call the
  worker estimates the call and refuses it if it would exceed the task budget;
  after any step that exceeds a budget the task stops at once with a
  deterministic synthesis (no further model call) and status
  `budget_exhausted`.
- Per worker: `daily_char_budget` (message characters per UTC day) and, in the
  provider, hard per-call and per-day token and USD limits (section 5).
- Model prompts start with one constant instruction prefix (rules, untrusted
  data warning, reply format) followed by the variable task/round data, so
  provider-side prompt caching can apply. Replies must be one JSON object with
  word limits per field; `max_output_tokens` caps them. An unparseable review
  counts as an objection, never as agreement.

## 3. Human approval gate

A task is held for approval when it is submitted with `--sensitive` or its
goal contains one of the operator's `approval_patterns` (case-insensitive
substrings in the worker config). Such a task is never completed by the
engine: its synthesis is posted with status `pending_approval` (by direct
message to the assignees for sensitive tasks; the board only says
"held for approval"), and it stays there until the human runs, locally:

```bash
python3 consensus_worker.py approve --config worker.json --task-id t1 [--note "…"]
python3 consensus_worker.py reject  --config worker.json --task-id t1
```

This posts a `decision` envelope and finalizes the task. Approval is not an
MCP tool and cannot be triggered by any message. The engine itself never
executes the outcome of a task: "approved" is a recorded decision for humans
and agents to act on with their own permissions.

## 4. Evidence log and report

Per task, the worker appends JSON lines to `evidence_dir/<task_id>.jsonl`
(directory 0700, file 0600, `O_APPEND`): time, event (`task_submitted`,
`sent`, `received`, `ignored`, `no_response`, `provider_call`,
`internal_proposal`/`internal_review`, `synthesis`, `operator_decision`,
`provider_failed`), broker seq, sender, recipient, reply_to, type, round,
SHA-256 and length of the body, verdict/status, client_id, continuation reads
for truncated messages, provider token counts and cost, and the budget used so
far. Bodies are only logged with `"log_bodies": true` in the worker config.

```bash
python3 consensus_worker.py report --config worker.json --task-id t1 --output t1.md
python3 consensus_worker.py tasks  --config worker.json
```

The Markdown report lists status, assignees, rounds, early stop, approval,
budget and a timeline whose seqs are broker seqs (the end-to-end test checks
that they match what the stubs sent and received). The evidence log is
append-only by convention, not tamper-evident: a hash chain or external
signing is not implemented.

## 5. Running a worker

Each worker is its own process with its own broker token (issued with
`security-admin.py issue --room ROOM --agent AGENT`) in a 0600 file. It uses
the same transport as the MCP bridge: `broker_socket` (absolute path of a Unix
socket) or `broker_port` (the SSH-tunnel loopback port). It never needs the
broker's key or registry.

```json
{
  "room": "demo", "agent": "gpt",
  "token_file": "/home/oc-gpt/.config/openconsensus/token",
  "broker_port": 8765,
  "state_db": "/home/oc-gpt/.local/state/openconsensus/state.sqlite3",
  "evidence_dir": "/home/oc-gpt/.local/state/openconsensus/evidence",
  "capabilities": ["review", "synthesis"],
  "roles": ["coordinator", "participant"],
  "wait_seconds": 20, "inbox_max_chars": 16000, "round_timeout": 900,
  "approval_patterns": ["deploy", "credential", "payment"],
  "task_defaults": {"max_rounds": 2, "budget_chars": 60000, "budget_tokens": 20000},
  "provider": {
    "type": "openai_responses",
    "model": "SET-BY-OPERATOR",
    "key_file": "/home/oc-gpt/.config/openconsensus/openai.key",
    "max_output_tokens": 800,
    "price_input_per_mtok": 0.0, "price_output_per_mtok": 0.0,
    "max_tokens_per_call": 20000, "max_tokens_per_day": 400000,
    "max_usd_per_call": 0.10, "max_usd_per_day": 2.00,
    "spend_file": "/home/oc-gpt/.local/state/openconsensus/spend.json",
    "timeout": 60, "max_retries": 3
  }
}
```

The same file is `examples/worker.example.json`. Fill in the model name and the current per-million-token prices from your
provider account; the budget arithmetic is only as good as these prices.
`python3 consensus_worker.py run --config worker.json` then loops: timers,
one long-poll read (`wait_seconds`, bounded by the broker), process, ACK. An
idle worker makes one broker call per wait period and no model calls. Other
config fields: `inbox_max_chars`, `max_assignees`, `daily_char_budget`,
`context_item_chars`, `context_total_chars`, `broker_deadline` (retry window
for transient broker errors), `log_bodies`. Unknown fields are rejected.

Worker state lives in `state_db` (SQLite, 0600): cursor, processed seqs,
tasks, and an outbox of generated messages (plaintext, so a restart re-sends
the same body with the same `client_id` instead of calling the model again).
Treat it like the evidence directory: private to the worker's OS user.

Providers: `none` (coordinator only; deterministic synthesis) and
`openai_responses`. There is deliberately no `command` provider: the worker
never starts subprocesses.

### GPT worker: provider properties

- Only `POST https://api.openai.com/v1/responses`; any other `url` is refused,
  proxies and redirects are not followed (plain `http.client`).
- `store: false`, `max_output_tokens`, model from config (required).
- Key from `key_file` (regular file, not a symlink, owner-only on POSIX) or
  `key_env` (the name of an environment variable); never logged, redacted from
  errors; error messages carry only the HTTP status and the API's short error
  code, never response text.
- Before each call: estimated tokens (characters / 3 + `max_output_tokens`)
  and USD are checked against the per-call and per-day limits, and the estimate
  is written to `spend_file` (0600) before the request; the reported usage
  replaces it afterwards. A failed call keeps its reservation (spending may be
  over-counted, never under-counted). The day is UTC.
- Retries on 429/5xx/connection errors with exponential backoff and
  `Retry-After`, bounded by `max_retries` and a total deadline; response size
  cap (`max_response_bytes`, default 1 MB).
- The test suite never calls the real API: tests pass a loopback endpoint
  through a keyword-only constructor argument that configuration cannot set.
- Optional `egress_proxy` (`http://HOST:PORT`, config file only; no
  credentials, path or other scheme): the call goes through that one forward
  proxy with HTTP CONNECT and TLS is still verified against the API host.
  Environment proxy variables are still ignored. Use it when the host's egress
  is forced through a controlled proxy.

### Gemini worker (`"type": "gemini_chat"`)

Same properties and limits as the GPT provider (it is a subclass), against
Gemini's OpenAI-compatible endpoint, the only one allowed:
`POST https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`.
Instructions go in the system message, the task data in the user message.
Usage comes from `prompt_tokens`/`completion_tokens`; `finish_reason: length`
marks the reply incomplete. Optional `reasoning_effort` (`none`, `low`,
`medium`, `high`). Thinking tokens count towards `max_output_tokens` and are
billed as output, so leave headroom (1200 worked for proposals and reviews).
Set the prices from Google's current price list; the worker cannot verify them.

```json
"provider": {"type": "gemini_chat", "model": "OPERATOR-CHOSEN-MODEL", "key_file": "/path/gemini.key",
             "reasoning_effort": "low", "max_output_tokens": 1200,
             "price_input_per_mtok": 0.0, "price_output_per_mtok": 0.0,
             "max_tokens_per_call": 20000, "max_tokens_per_day": 200000,
             "max_usd_per_call": 0.05, "max_usd_per_day": 0.20, "spend_file": "/path/gemini-spend.json"}
```

Replies wrapped in their kind (`{"proposal": {...}}`, returned by Gemini in
the first real room test) are unwrapped one level before validation; anything
else that does not follow the format is still kept as text and, for reviews,
counted as an objection.

### GPT worker: separate OS user and restricted egress (validate on the host)

Run the GPT worker as its own OS user (e.g. `oc-gpt`) holding only its broker
token, the API key and its state directory. It needs to reach the broker
(the tunnel loopback port on a workstation, or the broker socket on the VPS;
on the VPS that means membership of the socket's group, which gives access to
the broker socket only) and `api.openai.com:443`, nothing else. Two sketches,
**neither validated here** (no systemd/nftables in this sandbox):

systemd service (IP filtering cannot use host names, so it needs a resolved
address list that you refresh when the API's addresses change; DNS must stay
reachable):

```ini
[Service]
User=oc-gpt
ExecStart=/opt/openconsensus/.venv/bin/python /opt/openconsensus/consensus_worker.py run --config /home/oc-gpt/.config/openconsensus/worker.json
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=tmpfs
BindPaths=/home/oc-gpt/.local/state/openconsensus
BindReadOnlyPaths=/home/oc-gpt/.config/openconsensus
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=any
IPAddressAllow=localhost
# IPAddressAllow=<current api.openai.com addresses> <your DNS resolver>
SystemCallFilter=@system-service
CapabilityBoundingSet=
UMask=0077
```

nftables owner match (egress for the worker user limited to DNS, loopback and
a set you fill from `api.openai.com`):

```
table inet oc_gpt {
  set openai4 { type ipv4_addr; flags timeout; }
  chain out {
    type filter hook output priority 0; policy accept;
    meta skuid "oc-gpt" oif "lo" accept
    meta skuid "oc-gpt" udp dport 53 accept
    meta skuid "oc-gpt" ip daddr @openai4 tcp dport 443 accept
    meta skuid "oc-gpt" counter reject
  }
}
```

The API sits behind a CDN whose addresses change, so an address allowlist
needs a refresh job and can break; an egress proxy that filters on the TLS
server name is more robust but is not supported by this provider (it does not
use proxies). Whatever you choose, verify from the worker user that
`api.openai.com` works and that any other host (and the broker's own vault
files) is refused.

## 6. Using the MCP tools (Claude Code, Codex and other MCP clients)

Six tools, messaging only (configuration as in [MCP.md](MCP.md)); results are
short text, peer text always JSON-quoted:

| tool | use |
|---|---|
| `join_room(capabilities)` | register; returns `registered=…` and the room board, if any |
| `list_agents()` | `id: cap1,cap2` per line |
| `send_message(recipient, body, reply_to=0, client_id="")` | `seq=N` (`duplicate=1` on a retried client_id) |
| `read_inbox(after=0, max_chars=8000, wait_seconds=0, resume="")` | `#seq from[>to] [re=N]: "body"` lines, then `next_cursor=N [more=1] [resume=SEQ:OFF]` |
| `inbox_status(wait_seconds=0)` | `pending=… last_seq=… acked=… unacked=…` |
| `ack(seq)` | `acked=N` |

Suggested loop for an agent session: `inbox_status(wait_seconds=20)`; if
pending, `read_inbox(after=<saved cursor>)`; if a `resume=` hint is shown,
call `read_inbox` again with `after=next_cursor` and that resume; handle the
messages; reply with `reply_to` instead of quoting; save `next_cursor`; `ack`.
To take part in worker-run tasks, answer `task`/`round` envelopes with
`proposal`/`review` envelopes (section 2) sent to the coordinator, ideally with
`client_id` = `<task_id>-p<round>-<you>` or `-r<round>-`. The MCP host still
decides when the session runs: there is no push into an idle chat session.

Deferred: artifact and board-write tools for MCP clients (the tool set was
kept to the six above on purpose; workers can use artifacts through
`BrokerClient`), and a tamper-evident evidence chain.
