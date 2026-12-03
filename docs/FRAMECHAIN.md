# FrameChain studio: scripts to vertical videos with several AIs

Branch `feature/framechain-studio`, based on `feature/universal-tools`. Experimental, not deployed.
Scripts, images and videos of real campaigns stay in a private studio home (`~/.oc-studio`, mode 0700).
This repository holds only the code, synthetic tests and this document.

## What exists now (and was run for real)

| Piece | Where | Status |
|---|---|---|
| Script parser: projects, unique ids, timed scenes, on-screen text, narration, missing items | `framechain/roteiro.py` | run on a private 14-script file: 14 projects, 70 scenes, all 30 s |
| Picture source for each scene: motion graphics, archive B-roll, screen capture, real person, generated | `roteiro.classify` | decided by rules; a human can change a scene with `set-source` |
| Persistent orchestrator: task graph, capabilities, leases, retries, budget gate, reviews, versions | `framechain/studio.py` (SQLite) | tested |
| Authenticated agents (one token per agent, sha256 stored) and their capability catalogue | `studio.register_agent`, `framechain/service.py` (Unix socket, no TCP) | tested with a local client |
| Manual import queue (archive, screen capture, footage, images when no image API is reachable) | `import-file` / `finish-import` | tested |
| FrameChain references: approved frames of scene N-1 handed to scene N; continuity records | `studio.framechain_refs`, `add_continuity` | tested |
| Motion manifests with validation and engine/category checks | `framechain/motion.py` | tested |
| Renderer: scene clips and final 1080x1920 30 fps H.264 + AAC, in the tools sandbox | `framechain/assemble.py` | real FFmpeg, no network, uid 65534 |
| Consensus Studio page: projects, storyboards, tasks, holds, agents, costs, reviews, events, playback | `framechain/report.py` | static and private, no JavaScript |

## Rules enforced by code (not by prompts)

- **No paid call without a budget.** Paid kinds carry a cost ceiling (art direction 0.50, keyframes 0.15,
  motion manifest 0.05, narration 0.30 USD). With the default budget of 0 they stay `held: budget`.
  Real costs reported by workers add up per project, agent and provider.
- **The producer never reviews its own delivery.** A review needs reasons **and** technical evidence
  (`ffprobe`, `sha256`, `checks`, `measurements` or `frames`). Text alone is refused.
- **A rejection reopens only that task** (next version, feedback attached). Only what was built on
  top of it is invalidated; approved scenes and images are reused.
- **Deliveries are measured from the files.** Images must be 9:16 (at least 720 px wide), videos exactly
  1080x1920; manifests must match the scene duration and use an engine that does that category.
- **Categories are not mixed.** A zoom on a still image is `compositing` and is labelled
  "not a generative scene". `image_to_video` and `parallax_2_5d` need a start image, `interpolation`
  needs start and end frames. Retired engines are refused.
- **No invented people or places.** Scenes that show a real person go to `record_footage`
  (signed image release). Archive B-roll and screen captures are imported. Generated images must be
  generic and never pass for a real employee, client, shop or office. Images carry no text; the logo is
  composited from the original file at montage.
- **Agents are only "connected" after a real authenticated contact.** The panel shows
  "never connected" otherwise. No simulated agent counts as evidence.
- **Executors are separate from the communication core.** FFmpeg runs in the universal-tools sandbox;
  heavy generative models belong on separate GPU workers, never on the shared VPS.

## Task graph of one project

```
art_direction ─┬─ keyframes (generated scenes) ─┐
               ├─ import_broll / import_screen / record_footage (held for a human)
               └─ motion_manifest (per scene) ──▶ motion_render (per scene) ─┐
narration (licensed TTS) ───────────────────────────────────────────────────┼─▶ assemble ─▶ council_review (human)
```

| Kind | Produced by (capability) | Reviewed by |
|---|---|---|
| art_direction | `art_direction` (GPT image worker) | `narrative_review` (Claude) |
| keyframes | `image_generation` (GPT) or manual import | `continuity_review` (Gemini) |
| motion_manifest | `motion_engineering` (Claude or Bedrock agent) | `pipeline_review` (the other one) |
| motion_render | `render` (engine worker) | `technical_qa` (ffprobe checks, Codex) |
| narration | `tts` (licensed voice) | `narrative_review` |
| assemble | `render_ffmpeg` | `technical_qa` |
| council_review | `human_approval` | the council evaluations are recorded first |

## Motion engines (research of 2026-12-03, re-check before any paid run)

| Engine | Category | Fit for 1080x1920 | Licence / price (official pages) |
|---|---|---|---|
| FFmpeg | compositing, simple motion graphics | yes, installed and tested | LGPL/GPL |
| Remotion | motion graphics | yes | free up to 3 employees; company licence above that |
| Blender | 3D, 2.5D | yes | GPL |
| RIFE (Practical-RIFE) | interpolation | any | MIT |
| ComfyUI | host for open models | any | GPL-3.0 |
| Wan 2.2 (TI2V-5B / I2V-A14B) | image-to-video | 704x1280, upscale needed | Apache-2.0; 24 GB VRAM for 5B at 720p |
| HunyuanVideo 1.5 | image-to-video | 720p + super-resolution | Tencent community licence, not licensed in EU/UK/South Korea |
| LTX-2.5 | image-to-video | not verified | free below USD 10M annual revenue |
| Runway (gen4.5, gen4_turbo) | image-to-video | 720:1280 not verified | 0.12 / 0.05 USD per second |
| Kling 4.0 | image-to-video, first+last frame, up to 30 s | 9:16 720p/1080p | price per unit not verified in USD |
| Luma Ray 3.2 | image-to-video, start/end frame (5 s) | 9:16 up to 1080p | credits; USD per credit not verified |
| Veo 3.1 (Vertex) | image-to-video, first/last frame, 4-8 s | 9:16 720p/1080p | pay-as-you-go not offered on the model page; Gemini API previews closed 2026-10-22 |
| Amazon Nova Reel / Canvas | — | — | retired on Bedrock on 2026-09-30 |
| OpenAI images (`gpt-image-2.6`) | still images, edits | edges must be multiples of 16: generate 1088x1920 or 2160x3840, then crop | about 0.025 USD per image (docs calculator) |

Sources: the official docs and pricing pages of each vendor and the LICENSE files of each repository
(Runway docs/pricing and models, kling.ai/dev, docs.agents.lumalabs.ai, Google Cloud Veo 3.1 model page and
Model Garden pricing, github.com/Wan-Video/Wan2.2, github.com/Tencent-Hunyuan/HunyuanVideo-1.5,
github.com/Lightricks/LTX-2, remotion.dev/docs/license, developers.openai.com image-generation guide,
AWS Bedrock model cards and pricing).

## Amazon Ergo-1.0 as the pipeline-integrity reviewer

`python -m framechain.workers ergo` connects Amazon Ergo-1.0 (Amazon FMR, open weights, released
2026-12-01) as an agent with the `pipeline_review` capability. It does two jobs: a second opinion
on motion manifests, and the pipeline seat on the council, where it audits the final video from
ffprobe measurements. Ergo takes text only, so it never sees frames. The other rules still hold:
code checks always override the model, a reply that is not valid JSON counts as a rejection, and
Ergo produces nothing, so it can never review its own work.

| Backend | How | Cost (per 1M tokens) | Requirements |
|---|---|---|---|
| Amazon Bedrock (default) | Chat Completions at `https://bedrock-runtime.<region>.amazonaws.com/openai/v1`, model `global.amazon.ergo-1.0` (or `us.amazon.ergo-1.0`), `reasoning_effort`, `max_completion_tokens` >= 8192 | input US$ 1.00, output US$ 3.00 (US geo: 1.10 / 3.30) | Bedrock long-term API key (Bearer). Cross-Region inference only; zero data retention |
| Self-hosted (vLLM / SGLang) | `--ergo-base http://<gpu-node>:<port>/v1`, model `Amazon-FMR/Ergo`, temperature 1.0, top_p 0.99 | your own hardware (recorded as 0, `price_verified=false`) | 626 GB MXFP4 weights (1.1T MoE, 55B active): a multi-GPU node. **Never the shared VPS** |

```
python -m framechain register-agent ergo ai amazon pipeline_review
python -m framechain.workers ergo --socket <sock> --token-file <token>                 # Bedrock
python -m framechain.workers ergo --socket <sock> --token-file <token> --ergo-base URL # self-hosted
```

Licence: Amazon Ergo Open-Weights License plus its Acceptable Use Policy. Commercial use is
allowed. Anyone who redistributes the weights must include the licence. A separate agreement is
needed only for a model-as-a-service business above US$ 20M in revenue. Human oversight is
required for consequential decisions, and here the final approval of a video is always a human's.
This repository ships no weights, only a client.

## Local attack simulation (2026-12-03)

The agent endpoint was attacked locally by an authenticated but hostile agent (17 attempts).
Findings that were fixed, each with a regression test:

| Finding | Impact | Fix |
|---|---|---|
| Negative or NaN cost accepted in `/complete`, `/review`, `/council` | an agent could lower `spent_usd` and unlock the budget gate | costs must be finite and between 0 and 50 USD per call (`_cost`) |
| Deeply nested JSON raised `RecursionError` | the connection dropped without a reply | clean 400 |
| Stalled connections created one thread each, with no limit | resource exhaustion by any socket user | at most 32 concurrent connections, 30 s header timeout |
| No artifact quota | disk filling | 4 GiB per project |
| ffprobe on agent files with every protocol enabled | URL or playlist fetching from a crafted file | `-protocol_whitelist file` |

Held without change: no token or a wrong token (401), operator routes over the socket (404),
`../` in an artifact id (403), finishing another agent's task, reviewing without the capability,
council votes by non-members (403), oversized bodies (413), chunked bodies (refused). Socket
`0660`, home `0700`. Not covered: a test against the deployed VPS (not installed yet), a
fuzzing campaign of FFmpeg parsers, and an external audit.

Guessing and stolen tokens: see [GUARD.md](GUARD.md).

## Using it (operator)

```bash
python -m framechain import /private/path/scripts.md        # projects + scenes, unique ids
python -m framechain projects | show R01-… | plan R01-…
python -m framechain queue                                  # what waits for a human, and why
python -m framechain set-source R01-…-S02 generated         # human decision, before planning
python -m framechain import-file T-… start broll.png && python -m framechain finish-import T-…
python -m framechain budget R01-… 2.00                      # releases paid tasks up to the ceiling
python -m framechain register-agent gpt-images ai openai art_direction image_generation   # token printed once
python -m framechain serve --socket ~/.oc-studio/studio.sock
python -m framechain animatic R01-… --out preview.mp4       # labelled preview from the script, real FFmpeg
python -m framechain report --out ~/.oc-studio/report --videos videos
```

## Not done yet (exact blockers)

1. **No real AI agent has connected.** OpenAI is blocked by this session's network proxy; Bedrock and
   Gemini are reachable but no key was given. Keys must be entered through the secure credential form.
2. **No budget was approved**, so every paid task is held.
3. **The scripts were written for archive B-roll and real recordings.** Of 70 scenes, 1 asks for a
   generated picture; the rest need archive footage, screen captures (fictitious data), recordings with
   a signed image release, or are text/graphics. Replacing B-roll by generated illustrations is a
   per-scene human decision (`set-source`).
4. **Licensed TTS** is not chosen; narration stays held. Captions are burned in from the script text.
5. Workers for OpenAI images, the Bedrock/Claude motion engineer, Gemini continuity review and the
   ffprobe QA agent are the next code step; they connect through `service.py` like any other agent.
6. The studio page is static; approvals and change requests are CLI commands for now.
