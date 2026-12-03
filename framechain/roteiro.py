"""Parse a Reels script document (markdown) into projects and timed scenes.

Expected shape (one section per script):

    ### Dia 1 · seg 07/12 · 18:00 · Fábrica
    - **Gancho (0–3 s):** hook text
    - **Cenas:**
      - 0:00–0:03 · visual · "narration" · TELA: ON-SCREEN TEXT
    - **Prova:** ... [site] [direção]
    - **CTA:** ...
    - **Legenda:**
      ```
      caption
      ```
    - **FALTANDO:** ...

The parser is deterministic and never invents content: anything it cannot
classify is kept verbatim in the scene's ``notes``. Each project gets a stable,
unique id derived from its number and the sha256 of its own section.
"""
import hashlib
import re

HEADER = re.compile(r"^###\s+Dia\s+(\d+)\s*·\s*(.+?)\s*·\s*(\d{1,2}:\d{2})\s*·\s*(.+?)\s*$")
SCENE = re.compile(r"^\s*-\s*(\d+):(\d{2})\s*[–-]\s*(\d+):(\d{2})\s*·\s*(.+?)\s*$")
FIELD = re.compile(r"^-\s*\*\*([^*:]+?)(?:\s*\(([^)]*)\))?:\*\*\s*(.*)$")
INLINE_FIELD = re.compile(r"\*\*([^*:]+?):\*\*\s*([^*]*)")
TAG = re.compile(r"\[(site|direção|direcao|sistema/direção|confirmar[^\]]*)\]", re.I)

SCREEN_HINTS = ("tela do", "tela de", "mapa", "rolagem", "navegação", "andamentos", "parcela e recibo")
ARCHIVE_HINTS = ("b-roll", "acervo")
TEXT_HINTS = ("texto", "cta")
PERSON_HINTS = ("close", "plano médio", "equipe", "pessoa", "aponta para a lente", "cena encenada")


def _is_screen_text(part):
    if part == "CTA":  # a visual marker in the scripts, not on-screen text
        return False
    return any(c.isalnum() for c in part) and not any(c.islower() for c in part)


def _split_parts(body):
    return [p.strip() for p in body.split(" · ") if p.strip()]


def parse_scene(line, hook):
    m = SCENE.match(line)
    if not m:
        return None
    m1, s1, m2, s2, body = m.groups()
    start, end = int(m1) * 60 + int(s1), int(m2) * 60 + int(s2)
    visual, narration, screen, notes = [], [], [], []
    for part in _split_parts(body):
        low = part.lower()
        if part.startswith("TELA:"):
            screen.append(part[5:].strip())
        elif part.startswith(("\"", "“")):
            narration.append(part.strip("\"“” "))
        elif low in ("fala o gancho", "gancho"):
            narration.append(hook)
        elif part.startswith("(") and part.endswith(")"):
            notes.append(part[1:-1])
        elif _is_screen_text(part):
            screen.append(part)
        else:
            visual.append(part)
    return {"start_s": start, "end_s": end, "duration_s": end - start, "visual": " · ".join(visual),
            "narration": " ".join(narration), "screen_text": " · ".join(screen), "notes": notes}


def classify(scene, mode):
    """Where the scene's picture must come from. Order matters (most restrictive first)."""
    vis = scene["visual"].lower()
    if "gravar" in mode.lower():
        if any(h in vis for h in ARCHIVE_HINTS) and not any(h in vis for h in PERSON_HINTS):
            return "archive_broll"
        if any(h in vis for h in ("celular", "app", "tela")):
            return "screen_capture"
        return "real_person"
    if vis.startswith("close") and "texto" not in vis:  # a narrator's face: never generated
        return "real_person"
    if any(h in vis for h in SCREEN_HINTS):
        return "screen_capture"
    if any(h in vis for h in ARCHIVE_HINTS):
        return "archive_broll"
    if not vis or any(vis.startswith(h) or (" " + h) in (" " + vis) for h in TEXT_HINTS):
        return "motion_graphics"
    return "generated"


SOURCE_RULES = {
    "motion_graphics": "Texto e grafismo montados no FFmpeg/Remotion. Não precisa de imagem gerada.",
    "archive_broll": "B-roll do acervo da empresa (importação manual). Uma imagem gerada não pode se passar "
                     "pelo escritório, pela equipe ou pelos clientes reais.",
    "screen_capture": "Gravação de tela com dados fictícios (importação manual).",
    "real_person": "GRAVAR: pessoa real com termo de imagem assinado. Não gerar rosto nem depoimento.",
    "generated": "Imagem ilustrativa gerada (9:16, sem texto). Genérica: não representar pessoas, "
                 "lojas ou instalações reais como se fossem reais.",
}


def _project_id(number, section):
    digest = hashlib.sha256(section.encode("utf-8")).hexdigest()[:8]
    return "R%02d-%s" % (number, digest), digest


def parse(text):
    """Returns a list of project dicts (in document order)."""
    sections, current = [], None
    for line in text.splitlines():
        if line.startswith("### "):
            current = [line]
            sections.append(current)
        elif line.startswith(("## ", "---")) and current is not None:
            current = None
        elif current is not None:
            current.append(line)
    projects = []
    for lines in sections:
        m = HEADER.match(lines[0])
        if not m:
            continue
        number, day, time_, mode = int(m.group(1)), m.group(2), m.group(3), m.group(4)
        section = "\n".join(lines)
        pid, digest = _project_id(number, section)
        proj = {"id": pid, "number": number, "day": day, "time": time_, "mode": mode, "hook": "",
                "fields": {}, "caption": "", "missing": [], "constraints": [], "scenes": [],
                "section_sha256": hashlib.sha256(section.encode("utf-8")).hexdigest()}
        in_scenes = in_code = False
        code = []
        for line in lines[1:]:
            if line.strip().startswith("```"):
                if in_code:
                    proj["caption"] = "\n".join(code).strip()
                in_code, code = not in_code, []
                continue
            if in_code:
                code.append(line.strip())
                continue
            f = FIELD.match(line)
            if f:
                name, value = f.group(1).strip(), f.group(3).strip()
                in_scenes = name == "Cenas"
                if name == "Gancho":
                    proj["hook"] = value
                elif name == "FALTANDO":
                    proj["missing"].append(value)
                elif name not in ("Cenas", "Legenda"):
                    proj["fields"][name] = value
                continue
            if line.startswith("**"):
                for name, value in INLINE_FIELD.findall(line):
                    proj["fields"][name.strip()] = value.strip()
                continue
            if in_scenes:
                scene = parse_scene(line, proj["hook"])
                if scene:
                    proj["scenes"].append(scene)
                    continue
            if line.startswith("- ") and line.strip():
                proj["constraints"].append(line[2:].strip())
        total = 0
        for idx, scene in enumerate(proj["scenes"], 1):
            scene["id"] = "%s-S%02d" % (pid, idx)
            scene["index"] = idx
            scene["source"] = classify(scene, mode)
            scene["source_rule"] = SOURCE_RULES[scene["source"]]
            total += scene["duration_s"]
        proj["duration_s"] = total
        proj["tags"] = sorted({t.lower() for t in TAG.findall(proj["fields"].get("Prova", ""))})
        proj["requires_real_footage"] = "gravar" in mode.lower() or any(
            s["source"] == "real_person" for s in proj["scenes"])
        proj["needs_imports"] = sorted({s["source"] for s in proj["scenes"]
                                        if s["source"] in ("archive_broll", "screen_capture", "real_person")})
        proj["warnings"] = validate(proj)
        projects.append(proj)
    return projects


def validate(proj):
    out = []
    if not proj["hook"]:
        out.append("sem gancho")
    if not proj["scenes"]:
        out.append("sem cenas")
    prev = 0
    for scene in proj["scenes"]:
        if scene["start_s"] != prev:
            out.append("%s começa em %ds, esperado %ds" % (scene["id"], scene["start_s"], prev))
        if scene["duration_s"] <= 0:
            out.append("%s com duração inválida" % scene["id"])
        prev = scene["end_s"]
    if proj["scenes"] and proj["duration_s"] != 30:
        out.append("duração total %ds (formato pede 30 s)" % proj["duration_s"])
    return out
