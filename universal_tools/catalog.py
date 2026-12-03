"""Offline, deny-by-default reference policy for tool discovery and intents.

Only trusted embedding code can supply principal and grants. No tool invocation,
shell command, external I/O, approval token, or remote endpoint exists here.
"""
import re
from dataclasses import dataclass
from types import MappingProxyType


class PolicyDenied(ValueError):
    """Request denied without reflecting caller-controlled arguments."""


@dataclass(frozen=True)
class Field:
    kind: str
    choices: tuple = ()
    maximum: int = 0


@dataclass(frozen=True)
class Tool:
    effect: str
    fields: tuple


# Deliberately closed catalog. Future manifests require operator
# review, immutable version/digest, and real backend tests before activation.
CATALOG = MappingProxyType({
    "ffmpeg.audio.tone": Tool("write", (("frequency", Field("enum", ("440", "880"))),)),
    "demo.text.stats": Tool("read", (("text", Field("text", maximum=4096)),)),
    "demo.text.transform": Tool("write", (
        ("artifact", Field("artifact")),
        ("operation", Field("enum", ("upper", "lower"))),
    )),
})


def _identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", value) is not None


def _principal(room, agent):
    if not _identifier(room) or not _identifier(agent) or agent == "all":
        raise PolicyDenied("Invalid principal")
    return room, agent


def discover(room, agent, grants):
    """Return granted tools only. Grants are operator-supplied, never peer data."""
    allowed = grants.get(_principal(room, agent), ())
    return [
        {"id": name, "effect": tool.effect, "arguments": {
            key: {"type": field.kind, **({"max_bytes": field.maximum} if field.maximum else {}),
                  **({"enum": list(field.choices)} if field.choices else {})}
            for key, field in tool.fields
        }}
        for name, tool in sorted(CATALOG.items()) if name in allowed
    ]


def plan(room, agent, tool_id, arguments, grants):
    """Validate and classify an intent; never execute or authorize an effect."""
    principal = _principal(room, agent)
    if not isinstance(tool_id, str) or tool_id not in CATALOG or tool_id not in grants.get(principal, ()):
        raise PolicyDenied("Tool not permitted")
    tool = CATALOG[tool_id]
    fields = dict(tool.fields)
    if not isinstance(arguments, dict) or set(arguments) != set(fields):
        raise PolicyDenied("Invalid argument fields")
    clean = {}
    for name, field in fields.items():
        value = arguments[name]
        if not isinstance(value, str):
            raise PolicyDenied("Invalid argument type")
        if field.kind == "text":
            try:
                size = len(value.encode("utf-8"))
            except UnicodeError:
                raise PolicyDenied("Invalid text") from None
            if size > field.maximum or "\x00" in value:
                raise PolicyDenied("Invalid text")
        elif field.kind == "artifact":
            if re.fullmatch(r"artifact:sha256:[0-9a-f]{64}", value) is None:
                raise PolicyDenied("Invalid artifact reference")
        elif field.kind == "enum":
            if value not in field.choices:
                raise PolicyDenied("Invalid operation")
        else:
            raise PolicyDenied("Unsupported schema")
        clean[name] = value
    return {"version": "oc.tools.intent/0", "room": room, "agent": agent,
            "tool": tool_id, "arguments": clean, "effect": tool.effect,
            "status": "approval_required" if tool.effect != "read" else "validated_preview",
            "executed": False}
