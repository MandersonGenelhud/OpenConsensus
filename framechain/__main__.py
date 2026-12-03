"""Operator CLI of the FrameChain studio (human control: budgets, imports, decisions)."""
import argparse
import json
import os
import sys
from pathlib import Path

from . import assemble, motion, report, roteiro
from .studio import KINDS, Refused, Studio

DEFAULT_HOME = os.path.expanduser("~/.oc-studio/studio")


def _print(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=1, default=str))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m framechain")
    ap.add_argument("--home", default=DEFAULT_HOME, help="private studio home (0700)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("import", help="parse a scripts file and import every project")
    c.add_argument("file")
    sub.add_parser("projects")
    c = sub.add_parser("show")
    c.add_argument("project")
    c = sub.add_parser("plan")
    c.add_argument("project")
    c.add_argument("--no-narration", action="store_true")
    c = sub.add_parser("set-source", help="human decision on where a scene's picture comes from")
    c.add_argument("scene")
    c.add_argument("source")
    c = sub.add_parser("note-scene", help="record a human decision on a scene (refreshes open tasks)")
    c.add_argument("scene")
    c.add_argument("note")
    c = sub.add_parser("budget")
    c.add_argument("project")
    c.add_argument("usd", type=float)
    c = sub.add_parser("queue", help="tasks waiting for a human")
    c.add_argument("--project")
    c = sub.add_parser("tasks")
    c.add_argument("project")
    c = sub.add_parser("import-file", help="manual import queue: attach a file to a task")
    c.add_argument("task")
    c.add_argument("role")
    c.add_argument("path")
    c.add_argument("--note", default="")
    c = sub.add_parser("finish-import")
    c.add_argument("task")
    c = sub.add_parser("release")
    c.add_argument("task")
    c = sub.add_parser("change-request", help="send one approved delivery back with feedback")
    c.add_argument("task")
    c.add_argument("feedback")
    c = sub.add_parser("retry", help="give a dead task new attempts")
    c.add_argument("task")
    c = sub.add_parser("final", help="human decision on the finished video")
    c.add_argument("task")
    c.add_argument("verdict", choices=("approve", "reject"))
    c.add_argument("--note", default="")
    c = sub.add_parser("hold")
    c.add_argument("task")
    c.add_argument("reason")
    c = sub.add_parser("register-agent", help="prints the agent token once")
    c.add_argument("agent")
    c.add_argument("kind", choices=("ai", "executor", "human"))
    c.add_argument("provider")
    c.add_argument("capabilities", nargs="+")
    c.add_argument("--bind-uid", type=int, help="only this system account may use the token "
                   "(default: the first account that uses it)")
    c.add_argument("--ttl-days", type=float, default=90, help="token lifetime (default 90 days)")
    sub.add_parser("agents")
    sub.add_parser("security", help="token use, blocked attempts and security alerts")
    c = sub.add_parser("revoke-agent", help="the agent's token stops working at once")
    c.add_argument("agent")
    c.add_argument("reason")
    c = sub.add_parser("revoke-all", help="EMERGENCY: every agent token stops working")
    c.add_argument("reason")
    sub.add_parser("engines")
    c = sub.add_parser("animatic", help="render a labelled preview from the script with the real FFmpeg")
    c.add_argument("project")
    c.add_argument("--out", required=True)
    c.add_argument("--sandbox", default="local", choices=("local", "container"))
    c = sub.add_parser("report", help="write the static Consensus Studio page")
    c.add_argument("--out")
    c.add_argument("--videos", help="folder with <project>.mp4 previews, relative to --out")
    c = sub.add_parser("serve", help="agent endpoint on a Unix socket")
    c.add_argument("--socket", required=True)
    a = ap.parse_args(argv)
    st = Studio(a.home)
    try:
        return _run(st, a)
    except Refused as exc:
        print("REFUSED: %s" % exc, file=sys.stderr)
        return 2
    finally:
        st.close()


def _run(st, a):
    if a.cmd == "import":
        text = Path(a.file).read_text(encoding="utf-8")
        added = [p["id"] for p in roteiro.parse(text) if st.import_project(p)]
        _print({"imported": added, "total": len(st.projects())})
    elif a.cmd == "projects":
        for p in st.projects():
            d = p["data"]
            print("%-13s %-12s %-5s %-34s %-9s %s" % (p["id"], d["day"], d["time"], d["mode"][:34], p["status"],
                                                      ",".join(d["needs_imports"])))
    elif a.cmd == "show":
        p = st.project(a.project)
        _print({"project": {k: p[k] for k in ("id", "status", "budget_usd", "spent_usd")},
                "warnings": p["data"]["warnings"], "missing": p["data"]["missing"],
                "scenes": [{k: s[k] for k in ("id", "start_s", "end_s", "source", "screen_text")}
                           for s in st.scenes(a.project)]})
    elif a.cmd == "plan":
        st.plan(a.project, narration=not a.no_narration)
        _print([{k: t[k] for k in ("id", "kind", "scene_id", "status", "held_reason")} for t in st.tasks(a.project)])
    elif a.cmd == "set-source":
        st.set_scene_source(a.scene, a.source)
        print("ok")
    elif a.cmd == "note-scene":
        st.note_scene(a.scene, a.note)
        print("ok")
    elif a.cmd == "budget":
        st.set_budget(a.project, a.usd)
        print("ok")
    elif a.cmd in ("queue", "tasks"):
        rows = st.human_queue(a.project) if a.cmd == "queue" else st.tasks(a.project)
        for t in rows:
            print("%-13s %-16s %-18s %-9s v%d %s" % (t["id"], t["kind"], (t["scene_id"] or "-")[-16:], t["status"],
                                                    t["version"], t["held_reason"] or ""))
    elif a.cmd == "import-file":
        _print(st.import_file(a.task, a.role, a.path, note=a.note))
    elif a.cmd == "finish-import":
        st.finish_import(a.task)
        print("ok")
    elif a.cmd == "release":
        st.release(a.task)
        print("ok")
    elif a.cmd == "change-request":
        st.change_request(a.task, a.feedback)
        print("ok")
    elif a.cmd == "retry":
        st.retry(a.task)
        print("ok")
    elif a.cmd == "final":
        st.final_decision(a.task, a.verdict, a.note)
        print("ok")
    elif a.cmd == "hold":
        st.hold(a.task, a.reason)
        print("ok")
    elif a.cmd == "register-agent":
        bad = [c for c in a.capabilities if c not in {k["cap"] for k in KINDS.values()} | set(
            r for k in KINDS.values() for r in k["reviews"]) | {"visual_review", "render", "render_ffmpeg"}]
        if bad:
            raise Refused("unknown capabilities: " + ", ".join(bad))
        print(st.register_agent(a.agent, a.kind, a.provider, a.capabilities, bind_uid=a.bind_uid,
                                ttl_days=a.ttl_days))
    elif a.cmd == "agents":
        _print(st.agents())
    elif a.cmd == "security":
        _print(st.security_report())
    elif a.cmd == "revoke-agent":
        st.revoke_agent(a.agent, a.reason)
        print("revoked")
    elif a.cmd == "revoke-all":
        _print({"revoked": st.revoke_all(a.reason)})
    elif a.cmd == "engines":
        _print(motion.ENGINES)
    elif a.cmd == "animatic":
        scenes = st.scenes(a.project)
        runs = assemble.Renderer(a.sandbox).render(scenes, a.out, label=a.project.split("-")[0])
        st.event(a.project, None, "operator", "animatic.rendered", {"isolation": runs[-1]["isolation"]})
        from .media import probe
        _print(probe(a.out))
    elif a.cmd == "report":
        out = Path(a.out or os.path.join(a.home, "report"))
        videos = {}
        if a.videos:
            folder = out / a.videos
            for p in st.projects():
                if (folder / (p["id"] + ".mp4")).is_file():
                    videos[p["id"]] = [("Animatic (prévia rotulada, sem imagens de IA)", a.videos + "/" + p["id"] + ".mp4")]
        print(report.render(st, out, videos))
    elif a.cmd == "serve":
        from .service import serve
        server = serve(st, a.socket)
        print("serving on %s" % a.socket)
        server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
