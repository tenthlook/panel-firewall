"""Detached JSON snapshots at the execution boundary; connector hooks are optional."""
import json

from panel_firewall.firewall.types import canonical


def snapshot(value):
    return json.loads(canonical(value))


def capture_state(connector, tool_name, args):
    hook = getattr(connector, "capture_state", None)
    context = hook(tool_name, snapshot(args)) if hook else {}
    return snapshot({"args": args, "context": context or {}})


def capture_result(connector, tool_name, response):
    hook = getattr(connector, "capture_result", None)
    # Once a call has executed, a failing enrichment hook must not erase its
    # response or make it look like a pre-execution block.
    try:
        context = hook(tool_name, response) if hook else {}
        return snapshot({"response": response.to_dict(), "context": context or {}})
    except Exception as exc:
        return snapshot({"response": response.to_dict(), "context": {}, "capture_error": type(exc).__name__})
