"""Admin command line for the OpenConsensus tools gateway.

Run on the operator account (never by an agent):
  python -m universal_tools --home DIR --grants grants.json [--sandbox container|local] COMMAND

Commands:
  catalog                       reviewed adapters, status, sha256, license
  discover TOOL                 probe the real backend (versions, codecs, available ops)
  create-adapter cli PROGRAM    draft manifest from --version/--help (sandboxed)
  create-adapter openapi FILE   draft manifest from an OpenAPI 3 document
  create-adapter mcp FILE --command PROG [ARGS...]   draft from an MCP tools/list JSON
  create-adapter gui APP --window-class CLASS
  trust FILE                    add a reviewed manifest's sha256 to DIR/trusted.json
  issue-token ROOM AGENT        print a new agent token once (stored as sha256)
  revoke-token ROOM AGENT
  approvals | approve ID | reject ID [--reason TEXT]
  jobs | usage | audit
  run ROOM AGENT TOOL OP [--params JSON] [--inputs JSON]   admin test run as a principal
  import ROOM FILE              put a local file into a room's artifacts
  export REF ROOM DEST          copy an artifact out
  serve --socket PATH           agent service (Unix socket)
  panel [--port 8770]           admin panel on 127.0.0.1
"""
import argparse
import getpass
import json
import os
import shutil
import sys
from pathlib import Path

from . import creator, discovery
from . import manifest as mf
from .gateway import Denied, Gateway, Grants, Registry


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m universal_tools", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--home", default=os.environ.get("OC_TOOLS_HOME", str(Path.home() / ".openconsensus-tools")))
    p.add_argument("--grants")
    p.add_argument("--sandbox", choices=["container", "local"], default="container")
    p.add_argument("command")
    p.add_argument("args", nargs="*")
    p.add_argument("--params", default="{}")
    p.add_argument("--inputs", default="{}")
    p.add_argument("--command", dest="mcp_command", nargs="+")
    p.add_argument("--window-class")
    p.add_argument("--reason", default="")
    p.add_argument("--socket")
    p.add_argument("--port", type=int, default=8770)
    a = p.parse_args(argv)
    home = Path(a.home)
    home.mkdir(parents=True, exist_ok=True)
    registry = Registry((Path(__file__).resolve().parent / "adapters", home / "adapters"), home / "trusted.json")
    grants = Grants.load(a.grants) if a.grants else None
    gw = Gateway(home, registry, grants, sandbox=a.sandbox)
    actor = getpass.getuser()
    cmd, args = a.command, a.args

    def out(obj):
        print(json.dumps(obj, indent=1, ensure_ascii=False, default=str))

    if cmd == "catalog":
        out([{"id": t, "kind": m["kind"], "status": m["status"], "ops": sorted(m["operations"]),
              "sha256": registry.shas[t], "backend_license": m["license"].get("backend")}
             for t, m in sorted(registry.tools.items())] + ([{"rejected": registry.errors}] if registry.errors else []))
    elif cmd == "discover":
        out(discovery.discover_backend(registry.get(args[0]), gw.sandbox))
    elif cmd == "create-adapter":
        kind = args[0]
        if kind == "cli":
            draft = creator.cli_draft(args[1], gw.sandbox)
        elif kind == "openapi":
            draft = creator.openapi_draft(json.loads(Path(args[1]).read_text(encoding="utf-8")))
        elif kind == "mcp":
            data = json.loads(Path(args[1]).read_text(encoding="utf-8"))
            draft = creator.mcp_draft(data.get("tools", data), a.mcp_command)
        elif kind == "gui":
            draft = creator.gui_draft(args[1], a.window_class)
        else:
            p.error("unknown adapter kind")
        path, sha = creator.write_draft(draft, home / "drafts")
        out({"draft": str(path), "sha256": sha, "next": "review, set status, move to %s, then trust" % (home / "adapters")})
    elif cmd == "trust":
        data, sha = mf.load_file(args[0])
        tf = home / "trusted.json"
        trusted = json.loads(tf.read_text()) if tf.exists() else {"sha256": []}
        if sha not in trusted["sha256"]:
            trusted["sha256"].append(sha)
        tf.write_text(json.dumps(trusted, indent=1))
        gw.store.audit("adapter_trusted", tool=data["id"], sha256=sha, actor=actor)
        out({"trusted": data["id"], "sha256": sha})
    elif cmd in ("issue-token", "revoke-token"):
        from .service import Tokens
        tokens = Tokens(home / "tokens.json")
        if cmd == "issue-token":
            token = tokens.issue(args[0], args[1])
            gw.store.audit("token_issued", room=args[0], agent=args[1], actor=actor)
            print(token)
        else:
            tokens.revoke(args[0], args[1])
            gw.store.audit("token_revoked", room=args[0], agent=args[1], actor=actor)
    elif cmd == "approvals":
        out([dict(apr, job=gw.store.job(apr["job_id"])["request"]) for apr in gw.store.list_approvals()])
    elif cmd in ("approve", "reject"):
        apr = gw.store.approval(args[0])
        fn = gw.approve if cmd == "approve" else gw.reject
        out(fn(args[0], apr["nonce"], actor + "@cli", a.reason))
    elif cmd == "jobs":
        out([{k: j[k] for k in ("id", "room", "agent", "tool", "op", "status", "usage", "error")}
             for j in gw.store.list_jobs()])
    elif cmd == "usage":
        out(gw.store.all_usage())
    elif cmd == "audit":
        for e in gw.store.audit_tail(100):
            print(json.dumps(e, ensure_ascii=False))
    elif cmd == "run":
        room, agent, tool, op = args[:4]
        r = gw.submit(room, agent, tool, op, json.loads(a.params), json.loads(a.inputs))
        print(gw.result(room, agent, r["job"]) if r["status"] in ("succeeded", "failed") else json.dumps(r))
    elif cmd == "import":
        out(gw.store.put_file(args[0], actor, args[1], source="admin-import"))
    elif cmd == "export":
        art = gw.store.get_artifact(args[1], args[0])
        shutil.copyfile(art["path"], args[2])
        out({"exported": args[2], "bytes": art["bytes"]})
    elif cmd == "serve":
        from .service import Tokens, serve
        server = serve(gw, Tokens(home / "tokens.json"), a.socket)
        print("serving on", a.socket, file=sys.stderr)
        server.serve_forever()
    elif cmd == "panel":
        from .panel import serve
        token_file = home / "admin.token"
        if not token_file.exists():
            import secrets
            fd = os.open(str(token_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write(secrets.token_urlsafe(32))
            print("admin token written to", token_file, "(mode 0600)", file=sys.stderr)
        server, _ = serve(gw, token_file.read_text().strip(), a.port)
        print("panel on http://127.0.0.1:%d" % server.server_address[1], file=sys.stderr)
        server.serve_forever()
    else:
        p.error("unknown command")


def cli():
    try:
        main()
    except (Denied, PermissionError, LookupError) as exc:
        print("DENIED: %s" % exc, file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    cli()
