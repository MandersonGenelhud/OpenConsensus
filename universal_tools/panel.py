"""Admin panel for the tools gateway: loopback only, admin token, CSRF, no JS.

  python -m universal_tools panel --port 8770     (binds 127.0.0.1 only)

Reach it from another computer only through an SSH local forward. Shows the
catalog (with license/attribution and discovery), pending approvals (approve or
reject), jobs, usage/budgets, grants and the audit tail. Every page is
server-rendered and HTML-escaped; agent-supplied text is never trusted.
"""
import hashlib
import html
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import discovery

SESSION_TTL = 8 * 3600
CSS = ("body{font:15px/1.45 system-ui,sans-serif;margin:0;color:#1d1d1f;background:#f5f5f7}"
       "header{background:#1d1d1f;color:#fff;padding:12px 20px}header a{color:#fff;margin-right:16px}"
       "main{padding:20px;max-width:1200px}table{border-collapse:collapse;width:100%;background:#fff;margin-bottom:24px}"
       "td,th{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top;font-size:13px}"
       "button{min-height:36px;padding:0 14px;border-radius:8px;border:1px solid #888;background:#fff;cursor:pointer}"
       "button.ok{background:#2c6a3a;color:#fff;border:0}button.no{background:#a63a1e;color:#fff;border:0}"
       "code,pre{font-family:ui-monospace,monospace;font-size:12px}pre{background:#fff;padding:12px;overflow:auto;white-space:pre-wrap;word-break:break-all;margin:0}"
       ".tag{display:inline-block;padding:1px 8px;border-radius:10px;background:#e8e8ed;font-size:12px}")


def esc(value):
    return html.escape(str(value), quote=True)


class PanelState:
    def __init__(self, gateway, admin_token, actor="admin"):
        self.gateway, self.actor = gateway, actor
        self.admin_digest = hashlib.sha256(admin_token.encode()).hexdigest()
        self.sessions, self.lock = {}, threading.Lock()
        self.discovery_cache = {}

    def login(self, token):
        if not secrets.compare_digest(hashlib.sha256(token.encode()).hexdigest(), self.admin_digest):
            return None
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        with self.lock:
            self.sessions[sid] = {"csrf": csrf, "expires": time.time() + SESSION_TTL}
        return sid

    def session(self, sid):
        with self.lock:
            s = self.sessions.get(sid or "")
            if s and s["expires"] > time.time():
                return s
            self.sessions.pop(sid or "", None)
        return None


def make_handler(state, port):
    gw = state.gateway
    allowed_hosts = {"127.0.0.1:%d" % port, "localhost:%d" % port}

    class Handler(BaseHTTPRequestHandler):
        server_version = "oc-tools-panel"
        sys_version = ""

        def log_message(self, *args):
            pass

        def send_page(self, body, status=200, cookie=None):
            raw = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def redirect(self, where, cookie=None):
            self.send_response(303)
            self.send_header("Location", where)
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def host_ok(self):
            return self.headers.get("Host") in allowed_hosts  # DNS-rebinding guard

        def sid(self):
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "oc_panel":
                    return v
            return None

        def layout(self, title, content, sess):
            nav = "".join('<a href="%s">%s</a>' % (h, t) for h, t in
                          (("/", "Ferramentas"), ("/approvals", "Aprovações"), ("/jobs", "Execuções"),
                           ("/usage", "Consumo"), ("/grants", "Permissões"), ("/audit", "Auditoria")))
            return ("<!doctype html><html lang=pt-BR><meta charset=utf-8><title>%s - OpenConsensus Tools</title>"
                    "<style>%s</style><header><strong>OpenConsensus Tools</strong> &nbsp; %s</header>"
                    "<main><h1>%s</h1>%s</main></html>" % (esc(title), CSS, nav, esc(title), content))

        def form(self, action, label, sess, cls="", hidden=None):
            fields = "".join('<input type=hidden name="%s" value="%s">' % (esc(k), esc(v))
                             for k, v in (hidden or {}).items())
            return ('<form method=post action="%s" style="display:inline"><input type=hidden name=csrf value="%s">'
                    '%s<button class="%s">%s</button></form>' % (esc(action), esc(sess["csrf"]), fields, cls, esc(label)))

        def do_GET(self):
            if not self.host_ok():
                return self.send_page("bad host", 421)
            path = urlparse(self.path).path
            sess = state.session(self.sid())
            if sess is None:
                return self.send_page(
                    "<!doctype html><meta charset=utf-8><style>%s</style><main><h1>OpenConsensus Tools</h1>"
                    "<form method=post action=/login><label>Token de administrador "
                    "<input type=password name=token autocomplete=off required></label> "
                    "<button>Entrar</button></form></main>" % CSS, 401 if path != "/" else 200)
            pages = {"/": self.page_tools, "/approvals": self.page_approvals, "/jobs": self.page_jobs,
                     "/usage": self.page_usage, "/grants": self.page_grants, "/audit": self.page_audit}
            if path not in pages:
                return self.send_page("not found", 404)
            title, content = pages[path](sess)
            self.send_page(self.layout(title, content, sess))

        def page_tools(self, sess):
            rows = []
            for tid, tool in sorted(gw.registry.tools.items()):
                disc = state.discovery_cache.get(tid)
                dtext = ""
                if disc:
                    dtext = "<br>".join("%s: %s" % (esc(op), "ok" if v["available"] else
                                                     "falta " + esc(", ".join(v["missing"])))
                                        for op, v in disc["operations"].items())
                attrib = "<br>".join('<a href="%s">%s</a> (%s)' % (esc(a["url"]), esc(a["project"]), esc(a["license"]))
                                     for a in tool.get("attribution", []))
                rows.append("<tr><td><strong>%s</strong><br>%s</td><td><span class=tag>%s</span> <span class=tag>%s</span>"
                            "</td><td>%s</td><td>%s<br><small>%s</small></td><td><code>%s</code></td><td>%s %s</td></tr>"
                            % (esc(tid), esc(tool.get("title", "")), esc(tool["kind"]), esc(tool["status"]),
                               esc(", ".join("%s[%s]" % (o, s["effect"]) for o, s in tool["operations"].items())),
                               esc(tool["license"].get("backend", "")), attrib,
                               esc(gw.registry.shas[tid][:16]), dtext,
                               self.form("/discover", "Descobrir", sess, hidden={"tool": tid})
                               if tool["kind"] == "cli" else ""))
            errors = "".join("<li>%s: %s</li>" % (esc(k), esc(v)) for k, v in gw.registry.errors.items())
            return "Ferramentas", ("<table><tr><th>Ferramenta</th><th>Tipo</th><th>Operações [efeito]</th>"
                                   "<th>Licença e atribuição</th><th>sha256</th><th>Descoberta</th></tr>%s</table>%s"
                                   % ("".join(rows), "<h2>Manifestos recusados</h2><ul>%s</ul>" % errors if errors else ""))

        def page_approvals(self, sess):
            rows = []
            for apr in gw.store.list_approvals("pending"):
                job = gw.store.job(apr["job_id"])
                rows.append("<tr><td>%s</td><td>%s/%s</td><td>%s.%s</td><td><pre>%s</pre></td><td>%s</td><td>%s %s</td></tr>"
                            % (esc(apr["id"]), esc(job["room"]), esc(job["agent"]), esc(job["tool"]), esc(job["op"]),
                               esc(json.dumps({"params": job["request"]["params"], "inputs": job["request"]["inputs"]},
                                              indent=1, ensure_ascii=False)),
                               time.strftime("%H:%M:%S", time.localtime(apr["expires"])),
                               self.form("/approve", "Aprovar", sess, "ok", {"id": apr["id"], "nonce": apr["nonce"]}),
                               self.form("/reject", "Recusar", sess, "no", {"id": apr["id"], "nonce": apr["nonce"]})))
            return "Aprovações pendentes", ("<table><tr><th>Id</th><th>Agente</th><th>Operação</th><th>Pedido exato</th>"
                                            "<th>Expira</th><th>Decisão</th></tr>%s</table>" % "".join(rows)
                                            if rows else "<p>Nenhuma aprovação pendente.</p>")

        def page_jobs(self, sess):
            rows = "".join("<tr><td>%s</td><td>%s/%s</td><td>%s.%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                           % (esc(j["id"]), esc(j["room"]), esc(j["agent"]), esc(j["tool"]), esc(j["op"]),
                              esc(j["status"]), esc(json.dumps(j["usage"] or {})), esc(j["error"] or ""))
                           for j in gw.store.list_jobs(limit=100))
            return "Execuções", ("<table><tr><th>Id</th><th>Agente</th><th>Operação</th><th>Status</th><th>Uso</th>"
                                 "<th>Erro</th></tr>%s</table>" % rows)

        def page_usage(self, sess):
            rows = "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % esc(u[k]) for k in
                                                   ("day", "room", "agent", "jobs", "cpu_ms", "wall_ms", "out_bytes",
                                                    "result_chars")) for u in gw.store.all_usage())
            budgets = "".join("<tr><td>%s/%s</td><td><code>%s</code></td></tr>" % (esc(r), esc(a), esc(json.dumps(e["budget"])))
                              for (r, a), e in sorted(gw.grants.principals.items()))
            return "Consumo e orçamentos", ("<table><tr><th>Dia</th><th>Sala</th><th>Agente</th><th>Jobs</th><th>CPU ms</th>"
                                            "<th>Tempo ms</th><th>Bytes gerados</th><th>Caracteres devolvidos</th></tr>%s"
                                            "</table><h2>Orçamentos diários</h2><table>%s</table>" % (rows, budgets))

        def page_grants(self, sess):
            return "Permissões (somente leitura; edite o arquivo de grants)", \
                "<pre>%s</pre>" % esc(json.dumps(gw.grants.raw, indent=2, ensure_ascii=False))

        def page_audit(self, sess):
            return "Auditoria (últimos 200)", "<pre>%s</pre>" % esc(
                "\n".join(json.dumps(e, ensure_ascii=False) for e in gw.store.audit_tail(200)))

        def do_POST(self):
            if not self.host_ok():
                return self.send_page("bad host", 421)
            try:
                size = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                size = -1
            if not 0 <= size <= 8192:
                return self.send_page("too large", 413)
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(size).decode("utf-8", "replace")).items()}
            path = urlparse(self.path).path
            if path == "/login":
                sid = state.login(form.get("token", ""))
                if not sid:
                    gw.store.audit("panel_login_failed")
                    return self.send_page("token inválido", 403)
                gw.store.audit("panel_login", actor=state.actor)
                return self.redirect("/", "oc_panel=%s; HttpOnly; SameSite=Strict; Path=/" % sid)
            sess = state.session(self.sid())
            if sess is None or not secrets.compare_digest(form.get("csrf", ""), sess["csrf"]):
                return self.send_page("sessão ou CSRF inválido", 403)
            try:
                if path == "/approve":
                    gw.approve(form.get("id", ""), form.get("nonce", ""), state.actor + "@panel")
                    return self.redirect("/jobs")
                if path == "/reject":
                    gw.reject(form.get("id", ""), form.get("nonce", ""), state.actor + "@panel")
                    return self.redirect("/approvals")
                if path == "/discover":
                    tool = gw.registry.get(form.get("tool", ""))
                    state.discovery_cache[tool["id"]] = discovery.discover_backend(tool, gw.sandbox)
                    return self.redirect("/")
            except (PermissionError, LookupError) as exc:
                return self.send_page("recusado: %s" % esc(exc), 409)
            except Exception as exc:  # backend missing etc.
                return self.send_page("falhou: %s" % esc(type(exc).__name__ + ": " + str(exc)[:200]), 500)
            return self.send_page("not found", 404)

    return Handler


def serve(gateway, admin_token, port=8770, host="127.0.0.1"):
    if host not in ("127.0.0.1", "::1"):
        raise ValueError("the admin panel only binds to loopback; use an SSH forward for remote access")
    state = PanelState(gateway, admin_token)
    server = ThreadingHTTPServer((host, port), BaseHTTPRequestHandler)
    server.RequestHandlerClass = make_handler(state, server.server_address[1])  # real port when 0
    server.daemon_threads = True
    return server, state
