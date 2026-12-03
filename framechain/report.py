"""Consensus Studio: a static, read-only HTML view of the orchestrator state.

Written to the private studio home (never published). No JavaScript, no
network. Changes (imports, approvals, budgets) go through the CLI.
"""
import html
import os
import time
from collections import Counter
from pathlib import Path

CSS = """body{font:15px/1.45 system-ui,sans-serif;margin:24px;color:#1d1d1f;background:#fafafa}
h1{font-size:22px}h2{font-size:18px;margin-top:32px}h3{font-size:16px;margin:20px 0 6px}
table{border-collapse:collapse;width:100%;margin:8px 0;background:#fff}td,th{border:1px solid #ddd;padding:6px 8px;
vertical-align:top;text-align:left}th{background:#f0f0f2}.held{color:#9a5b00}.ok{color:#1b7a3a}.bad{color:#b3261e}
.tag{display:inline-block;padding:1px 6px;border-radius:4px;background:#eee;margin:1px;font-size:12px}
video{width:270px;height:480px;background:#000}small{color:#666}"""


def e(x):
    return html.escape("" if x is None else str(x))


def render(studio, out_dir, videos=None):
    """videos: {project_id: [(label, relative path)]}. Returns the index path."""
    videos = videos or {}
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    projects = studio.projects()
    parts = ["<!doctype html><meta charset=utf-8><title>Consensus Studio</title><style>%s</style>" % CSS,
             "<h1>Consensus Studio</h1><p><small>Gerado em %s. Somente leitura; mudanças pela CLI "
             "<code>python -m framechain</code>.</small></p>" % e(time.strftime("%Y-%m-%d %H:%M"))]
    parts.append("<h2>Projetos (%d)</h2><table><tr><th>ID</th><th>Dia</th><th>Modo</th><th>Gancho</th>"
                 "<th>Status</th><th>Tarefas</th><th>Precisa</th><th>Orçamento</th></tr>" % len(projects))
    for p in projects:
        d = p["data"]
        counts = Counter(t["status"] for t in studio.tasks(p["id"]))
        needs = [s for s in d.get("needs_imports", [])] + (["GRAVAR"] if d.get("requires_real_footage") else [])
        parts.append("<tr><td><a href='#%s'>%s</a></td><td>%s %s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                     "<td>%s</td><td>US$ %.2f / %.2f</td></tr>" % (
                         e(p["id"]), e(p["id"]), e(d.get("day")), e(d.get("time")), e(d.get("mode")),
                         e(d.get("hook")), e(p["status"]),
                         " ".join("<span class=tag>%s %d</span>" % (e(k), v) for k, v in sorted(counts.items())),
                         " ".join("<span class=tag>%s</span>" % e(n) for n in needs),
                         p["spent_usd"], p["budget_usd"]))
    parts.append("</table>")

    agents = studio.agents()
    parts.append("<h2>Agentes</h2><table><tr><th>ID</th><th>Tipo</th><th>Provedor</th><th>Capacidades</th>"
                 "<th>Contato real</th></tr>")
    for a in agents:
        contact = ("<span class=ok>%s</span>" % e(time.strftime("%Y-%m-%d %H:%M", time.localtime(a["first_contact"])))
                   if a["connected"] else "<span class=held>nunca conectou</span>")
        parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            e(a["id"]), e(a["kind"]), e(a["provider"]), e(", ".join(a["capabilities"])), contact))
    parts.append("</table>")

    costs = studio.costs()
    parts.append("<h2>Custos por agente</h2><table><tr><th>Projeto</th><th>Agente</th><th>Provedor</th>"
                 "<th>Entregas</th><th>US$</th></tr>")
    for c in costs:
        parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%.4f</td></tr>" % (
            e(c["project_id"]), e(c["producer"]), e(c["provider"] or "humano"), c["n"], c["usd"] or 0))
    parts.append("</table>")

    for p in projects:
        d = p["data"]
        parts.append("<h2 id='%s'>%s · %s</h2><p>%s</p>" % (e(p["id"]), e(p["id"]), e(d.get("mode")), e(d.get("hook"))))
        for label, rel in videos.get(p["id"], []):
            parts.append("<p>%s<br><video controls preload=metadata src='%s'></video></p>" % (e(label), e(rel)))
        if d.get("missing") or d.get("warnings"):
            parts.append("<p class=held>FALTANDO: %s</p>" % e("; ".join(d.get("missing", []) + d.get("warnings", []))))
        parts.append("<h3>Storyboard</h3><table><tr><th>Cena</th><th>Tempo</th><th>Origem da imagem</th>"
                     "<th>Visual</th><th>Tela</th><th>Narração</th></tr>")
        for s in studio.scenes(p["id"]):
            parts.append("<tr><td>%d</td><td>%s–%ss</td><td>%s<br><small>%s</small></td><td>%s</td><td>%s</td>"
                         "<td>%s</td></tr>" % (s["index"], e(s["start_s"]), e(s["end_s"]), e(s["source"]),
                                                e(s.get("source_rule")), e(s["visual"]), e(s["screen_text"]),
                                                e(s["narration"])))
        parts.append("</table>")
        tasks = studio.tasks(p["id"])
        if tasks:
            parts.append("<h3>Tarefas</h3><table><tr><th>Tarefa</th><th>Cena</th><th>Tipo</th><th>Status</th>"
                         "<th>Versão</th><th>Motivo / responsável</th></tr>")
            for t in tasks:
                cls = {"held": "held", "approved": "ok", "dead": "bad"}.get(t["status"], "")
                parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td class='%s'>%s</td><td>%d</td><td>%s</td></tr>" % (
                    e(t["id"]), e((t["scene_id"] or "projeto").split("-")[-1]), e(t["kind"]), cls, e(t["status"]),
                    t["version"], e(t["held_reason"] or t["lease_agent"] or t["producer"] or "")))
            parts.append("</table>")
        revs = [r for t in tasks for r in studio.reviews(t["id"])]
        if revs:
            parts.append("<h3>Revisões</h3><table><tr><th>Tarefa</th><th>v</th><th>Revisor</th><th>Papel</th>"
                         "<th>Decisão</th><th>Motivos</th></tr>")
            for r in revs:
                parts.append("<tr><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                    e(r["task_id"]), r["version"], e(r["reviewer"]), e(r["capability"]), e(r["verdict"]),
                    e(r["reasons"])))
            parts.append("</table>")
        evs = studio.events(p["id"], limit=40)
        parts.append("<h3>Conversa e eventos (últimos %d)</h3><table><tr><th>Quando</th><th>Quem</th><th>Evento</th>"
                     "<th>Detalhe</th></tr>" % len(evs))
        for ev in evs:
            parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td><small>%s</small></td></tr>" % (
                e(time.strftime("%H:%M:%S", time.localtime(ev["ts"]))), e(ev["actor"]), e(ev["type"]),
                e(ev["detail"])[:300]))
        parts.append("</table>")
    index = out / "index.html"
    fd = os.open(str(index), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("\n".join(parts))
    return index
