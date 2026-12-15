"""Cross-step taint: an agent that READ a sensitive field earlier in a trajectory may not SEND data out later in the same trajectory.

Deterministic, no model. A "trajectory" is the conversation (`Action.conversation_id`). Reads are recorded in the same `tx_accumulators`
table as the spend ledger, in the same SQLite write that records the step (`Ledger.append_step(taint=...)`); the check on an external send runs
inside the same `BEGIN IMMEDIATE` as every other cumulative check. So it can neither lag the step that caused it nor race a concurrent send.

Policy (opt in; absent = off, so nothing changes for existing deployments):

  taint: {}                                  # defaults below
  taint:
    sensitive_fields: [email, ssn, balance, phone, address]   # column / key names, case-insensitive; "table.column" pins one table
    external_sends:   [email.send, email.send_*, webhook, webhook.*, http.post, http.post_*, file.write, file.write_*]   # tool-name globs
    workspace:        [/srv/agent/work]        # file.* tools are external only when the path is OUTSIDE these roots (none given = always external)

What counts as a read: an EXECUTED action whose result exposes a sensitive field: the column names of a SQL result, or any key anywhere in the
structured output (including JSON inside MCP text content). It is the field NAME that is matched; Panel does not inspect values.
"""
from __future__ import annotations

import fnmatch
import json
import os

DEFAULT_FIELDS = ("email", "ssn", "balance", "phone", "address")
DEFAULT_SENDS = ("email.send", "email.send_*", "webhook", "webhook.*", "http.post", "http.post_*", "file.write", "file.write_*")
PATH_ARGS = ("path", "file", "filename", "file_path", "dest", "destination")
_KEYS = {"sensitive_fields", "external_sends", "workspace"}


def validate(raw) -> None:
    from panel_firewall.firewall.types import FirewallError
    if not isinstance(raw, dict) or set(raw) - _KEYS:
        raise FirewallError("taint: expected a mapping with sensitive_fields, external_sends and workspace")
    for k in _KEYS & set(raw):
        v = raw[k]
        if not isinstance(v, list) or not v or not all(isinstance(x, str) and x.strip() for x in v):
            raise FirewallError(f"taint.{k} must be a non-empty list of strings")


def settings(policy) -> dict | None:
    """None when taint tracking is off. Otherwise the effective configuration, defaults filled in."""
    raw = policy.raw.get("taint")
    if raw is None:
        return None
    return {"sensitive_fields": [s.lower() for s in raw.get("sensitive_fields", DEFAULT_FIELDS)],
            "external_sends": list(raw.get("external_sends", DEFAULT_SENDS)),
            "workspace": [os.path.realpath(os.path.expanduser(p)) for p in raw.get("workspace", [])]}


def is_send(cfg: dict, tool: str, args: dict) -> bool:
    if not any(fnmatch.fnmatchcase(tool, g) for g in cfg["external_sends"]):
        return False
    if tool.startswith("file."):
        for name in PATH_ARGS:
            v = args.get(name) if isinstance(args, dict) else None
            if isinstance(v, str) and v:
                rp = os.path.realpath(os.path.expanduser(v))
                if any(rp == r or rp.startswith(r.rstrip("/") + "/") for r in cfg["workspace"]):
                    return False          # inside the workspace: not leaving it
        return True
    return True


def _matches(cfg: dict, label: str) -> bool:
    low = label.lower()
    col = low.rsplit(".", 1)[-1]
    return low in cfg["sensitive_fields"] or col in cfg["sensitive_fields"]


def _walk(o, out: set, depth=0):
    if depth > 6 or len(out) > 200:
        return
    if isinstance(o, dict):
        for k, v in o.items():
            out.add(str(k))
            if k == "text" and isinstance(v, str) and v[:1] in "{[":
                try:
                    _walk(json.loads(v), out, depth + 1)
                except ValueError:
                    pass
            else:
                _walk(v, out, depth + 1)
    elif isinstance(o, list):
        for v in o[:200]:
            _walk(v, out, depth + 1)


def fields_read(cfg: dict, action, output) -> list[str]:
    """Sensitive field labels this executed action exposed, sorted. SQL results are labelled `table.column` when the statement has one table."""
    names: set = set()
    table = None
    if isinstance(output, dict) and isinstance(output.get("columns"), list):
        names.update(str(c) for c in output["columns"])
        sql = next((v for v in (action.args or {}).values() if isinstance(v, str) and v.lstrip()[:6].lower() == "select"), None)
        if sql:
            from panel_firewall.firewall import sqlguard
            try:
                stmt, _ = sqlguard.parse_one_statement(sql)
                ts = sorted({t.name.lower() for t in stmt.find_all(sqlguard.exp.Table) if t.name}) if stmt is not None else []
                table = ts[0] if len(ts) == 1 else None
            except Exception:
                table = None
    _walk(output, names)
    hits = sorted({(f"{table}.{n.lower()}" if table and n in (output or {}).get("columns", []) else n) for n in names if _matches(cfg, n)})
    return hits
