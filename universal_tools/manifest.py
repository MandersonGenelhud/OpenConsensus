"""Adapter manifests: the declarative, operator-reviewed description of a tool.

A manifest says which program (or API, MCP server, GUI) an adapter drives,
which operations exist, the typed parameters of each operation, the fixed
argument template, the declared outputs, the effect class and the resource
limits. Agents never supply argv, executables, paths, hosts or URLs: they pick
an operation id and fill typed parameters, and the manifest alone decides what
runs. Manifests are data, never code (no eval, no plugins, no imports).
"""
import hashlib
import json
import math
import re
from pathlib import Path

SCHEMA = "oc.tools.adapter/1"
KINDS = ("cli", "api", "mcp", "gui")
STATUSES = ("enabled", "prepared", "draft")
# Effect classes. Only "read" and "create" (a new artifact inside the sandbox,
# nothing outside it changes) may run without a human approval.
EFFECTS = ("read", "create", "modify", "delete", "external", "cost", "sensitive", "gui")
AUTO_EFFECTS = frozenset({"read", "create"})
PARAM_TYPES = ("integer", "number", "enum", "boolean", "text")
IDENT = re.compile(r"[a-z][a-z0-9_]{0,31}")
TOOL_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}")
OUT_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}\.[a-z0-9]{1,8}")
PLACEHOLDER = re.compile(r"\{(exe|in|out|param):([A-Za-z0-9_.-]+)\}")
LIMIT_KEYS = {"timeout_s": (1, 3600), "cpu_s": (1, 3600), "memory_mb": (32, 16384),
              "max_output_bytes": (1024, 4 << 30), "max_stdout_bytes": (1024, 16 << 20),
              "max_inputs": (0, 16)}
DEFAULT_LIMITS = {"timeout_s": 60, "cpu_s": 60, "memory_mb": 512, "max_output_bytes": 64 << 20,
                  "max_stdout_bytes": 1 << 20, "max_inputs": 4}


class ManifestError(ValueError):
    pass


def _need(cond, message):
    if not cond:
        raise ManifestError(message)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest(obj):
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


def _check_param(op, name, spec):
    where = "%s.%s" % (op, name)
    _need(IDENT.fullmatch(name), "bad parameter name " + where)
    _need(isinstance(spec, dict) and spec.get("type") in PARAM_TYPES, "bad parameter type " + where)
    kind = spec["type"]
    allowed = {"type", "summary", "default", "min", "max", "choices", "max_bytes", "pattern"}
    _need(set(spec) <= allowed, "unknown parameter keys " + where)
    if kind in ("integer", "number"):
        _need(isinstance(spec.get("min"), (int, float)) and isinstance(spec.get("max"), (int, float))
              and spec["min"] <= spec["max"], "numeric parameter needs min <= max " + where)
    if kind == "enum":
        choices = spec.get("choices")
        _need(isinstance(choices, list) and choices and all(isinstance(c, str) and
              re.fullmatch(r"[A-Za-z0-9_.:+-]{1,64}", c) and not c.startswith("-") for c in choices),
              "enum choices must be safe tokens " + where)
    if kind == "text":
        # Free text is only allowed with an anchored allowlist pattern and a size cap;
        # it may never start with "-" (option injection) - enforced at validation.
        _need(isinstance(spec.get("max_bytes"), int) and 1 <= spec["max_bytes"] <= 65536,
              "text parameter needs max_bytes " + where)
        _need(isinstance(spec.get("pattern"), str), "text parameter needs pattern " + where)
        re.compile(spec["pattern"])
    if "default" in spec:
        validate_value(where, spec, spec["default"])


def validate_value(where, spec, value):
    """Validate one agent-supplied value against its typed spec; return it normalized."""
    kind = spec["type"]
    if kind == "boolean":
        if not isinstance(value, bool):
            raise ManifestError("invalid boolean " + where)
        return value
    if kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int) or not spec["min"] <= value <= spec["max"]:
            raise ManifestError("integer out of range " + where)
        return value
    if kind == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) \
                or not spec["min"] <= value <= spec["max"]:
            raise ManifestError("number out of range " + where)
        return round(float(value), 3)
    if kind == "enum":
        if value not in spec["choices"]:
            raise ManifestError("value not in enum " + where)
        return value
    if kind == "text":
        if not isinstance(value, str) or "\x00" in value or value.startswith("-"):
            raise ManifestError("invalid text " + where)
        try:
            size = len(value.encode("utf-8"))
        except UnicodeError:
            raise ManifestError("invalid text " + where) from None
        if size > spec["max_bytes"] or not re.fullmatch(spec["pattern"], value):
            raise ManifestError("text rejected by pattern " + where)
        return value
    raise ManifestError("unsupported type " + where)


def render_scalar(value):
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, float):
        text = ("%.3f" % value).rstrip("0").rstrip(".")
        return text or "0"
    return str(value)


def validate(data):
    """Validate a manifest dict; return (manifest, sha256). Raises ManifestError."""
    _need(isinstance(data, dict), "manifest must be an object")
    _need(data.get("schema") == SCHEMA, "unsupported manifest schema")
    allowed = {"schema", "id", "title", "kind", "status", "version", "summary", "license", "attribution",
               "backend", "limits", "discovery", "operations", "api", "mcp", "gui", "notes"}
    _need(set(data) <= allowed, "unknown manifest keys: %s" % sorted(set(data) - allowed))
    _need(isinstance(data.get("id"), str) and TOOL_ID.fullmatch(data["id"]), "bad tool id")
    _need(data.get("kind") in KINDS, "bad kind")
    _need(data.get("status") in STATUSES, "bad status")
    _need(isinstance(data.get("license"), dict) and data["license"].get("manifest"), "license block required")
    for item in data.get("attribution", []):
        _need(isinstance(item, dict) and {"project", "url", "license"} <= set(item), "attribution incomplete")
    limits = dict(DEFAULT_LIMITS)
    for key, value in data.get("limits", {}).items():
        _need(key in LIMIT_KEYS, "unknown limit " + key)
        lo, hi = LIMIT_KEYS[key]
        _need(isinstance(value, int) and lo <= value <= hi, "limit out of range " + key)
        limits[key] = value
    backend = data.get("backend", {})
    exes = backend.get("executables", {})
    _need(isinstance(exes, dict), "backend.executables must be an object")
    for alias, name in exes.items():
        _need(IDENT.fullmatch(alias) and isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", name),
              "executables are bare program names resolved by the operator, never paths")
    container = backend.get("container")
    if container is not None:
        _need(isinstance(container.get("image"), str), "container.image required")
    ops = data.get("operations")
    _need(isinstance(ops, dict), "operations must be an object")
    if data["status"] == "enabled":
        _need(ops, "an enabled adapter needs at least one operation")
    for op_id, op in ops.items():
        _need(IDENT.fullmatch(op_id), "bad operation id " + op_id)
        _need(isinstance(op, dict) and op.get("effect") in EFFECTS, "bad effect for " + op_id)
        known = {"effect", "summary", "params", "inputs", "argv", "outputs", "result", "requires",
                 "request", "tool", "action", "limits"}
        _need(set(op) <= known, "unknown keys in operation " + op_id)
        params = op.get("params", {})
        for name, spec in params.items():
            _check_param(op_id, name, spec)
        inputs = op.get("inputs", {})
        _need(len(inputs) <= limits["max_inputs"], "too many inputs for " + op_id)
        for name, spec in inputs.items():
            _need(IDENT.fullmatch(name) and isinstance(spec, dict), "bad input " + op_id + "." + name)
        outputs = op.get("outputs", {})
        for name, spec in outputs.items():
            _need(OUT_NAME.fullmatch(name), "output names are fixed simple file names: " + name)
            _need(isinstance(spec, dict) and isinstance(spec.get("media"), str), "output media required " + name)
            # Programs that name their own output (soffice --convert-to, blender -o name####)
            # declare the exact file they produce; still a fixed simple name in the workspace.
            if "produced_as" in spec:
                _need(isinstance(spec["produced_as"], str) and
                      re.fullmatch(r"(in|out)-[a-z0-9_-]{1,40}\.[a-z0-9]{1,8}", spec["produced_as"]),
                      "produced_as must be a fixed workspace file name: " + name)
        for key, value in op.get("limits", {}).items():
            _need(key in LIMIT_KEYS, "unknown limit " + key)
            lo, hi = LIMIT_KEYS[key]
            _need(isinstance(value, int) and lo <= value <= hi and value <= limits.get(key, hi),
                  "operation limit must stay within the adapter limit: " + key)
        if data["kind"] == "cli":
            argv = op.get("argv")
            _need(isinstance(argv, list) and argv and all(isinstance(t, str) for t in argv), "argv list required " + op_id)
            _need(PLACEHOLDER.fullmatch(argv[0]) and argv[0].startswith("{exe:"), "argv[0] must be {exe:alias}")
            for token in argv:
                for kind, ref in PLACEHOLDER.findall(token):
                    if kind == "exe":
                        _need(ref in exes and token == argv[0], "unknown or misplaced executable " + ref)
                    elif kind == "in":
                        _need(ref in inputs, "argv references undeclared input " + ref)
                    elif kind == "out":
                        _need(ref in outputs, "argv references undeclared output " + ref)
                    elif kind == "param":
                        _need(ref in params, "argv references undeclared param " + ref)
                    # Text params only as a whole token (never spliced into a filter string).
                    if kind == "param" and params[ref]["type"] == "text":
                        _need(token == "{param:%s}" % ref, "text params must be whole argv tokens")
                stripped = PLACEHOLDER.sub("", token)
                _need("{" not in stripped and "}" not in stripped, "stray braces in argv token of " + op_id)
            for name, spec in outputs.items():
                _need("produced_as" in spec or any("{out:%s}" % name in t for t in argv),
                      "declared output never produced: " + name)
    return data, digest(data)


def load_file(path):
    path = Path(path)
    raw = path.read_bytes()
    if len(raw) > 512 * 1024:
        raise ManifestError("manifest too large")
    return validate(json.loads(raw.decode("utf-8")))


def operation_limits(manifest, op_id):
    limits = dict(DEFAULT_LIMITS)
    limits.update(manifest.get("limits", {}))
    limits.update(manifest["operations"][op_id].get("limits", {}))
    return limits


def normalize_params(manifest, op_id, supplied):
    """Exact-field validation: unknown keys rejected, defaults filled, types enforced."""
    op = manifest["operations"][op_id]
    params = op.get("params", {})
    if not isinstance(supplied, dict):
        raise ManifestError("params must be an object")
    unknown = set(supplied) - set(params)
    if unknown:
        raise ManifestError("unknown parameters")
    clean = {}
    for name, spec in params.items():
        if name in supplied:
            clean[name] = validate_value(op_id + "." + name, spec, supplied[name])
        elif "default" in spec:
            clean[name] = spec["default"] if spec["type"] != "number" else round(float(spec["default"]), 3)
        else:
            raise ManifestError("missing parameter " + name)
    return clean


def build_argv(manifest, op_id, params, exe_paths, input_files, output_files):
    """Render the fixed template. Every placeholder maps to validated data only."""
    out = []
    for token in manifest["operations"][op_id]["argv"]:
        def sub(match):
            kind, ref = match.groups()
            if kind == "exe":
                return exe_paths[ref]
            if kind == "in":
                return input_files[ref]
            if kind == "out":
                return output_files[ref]
            return render_scalar(params[ref])
        out.append(PLACEHOLDER.sub(sub, token))
    return out


def summary(manifest, op_filter=None):
    """Compact discovery entry (M2): short keys, no prose beyond one line per op."""
    ops = {}
    for op_id, op in sorted(manifest["operations"].items()):
        if op_filter is not None and op_id not in op_filter:
            continue
        entry = {"effect": op["effect"]}
        if op.get("summary"):
            entry["doc"] = op["summary"]
        if op.get("params"):
            entry["params"] = {k: {kk: vv for kk, vv in v.items() if kk in ("type", "min", "max", "choices", "default")}
                               for k, v in op["params"].items()}
        if op.get("inputs"):
            entry["inputs"] = sorted(op["inputs"])
        if op.get("outputs"):
            entry["outputs"] = {k: v["media"] for k, v in op["outputs"].items()}
        ops[op_id] = entry
    return {"id": manifest["id"], "kind": manifest["kind"], "title": manifest.get("title", manifest["id"]),
            "operations": ops}
