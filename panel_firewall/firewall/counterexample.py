"""Counterexamples: every refusal carries the exact numbers or field names it was decided on, as data the agent can act on.

`cx(kind, **fields)` builds one entry and REFUSES an unregistered kind or a missing field, so a new refusal path cannot be added without
registering what it must say. `tests/test_engine_counterexamples.py` drives every registered kind and asserts on its numbers, and fails if a
kind is registered but never exercised. The human-readable reason string is unchanged in meaning; this is the same arithmetic, structured.

  {"kind": "cumulative_cap", "cumulative": 245, "already": 205, "this_action": 40, "maximum": 200, "excess": 45, "max_allowable": 0, "per_seconds": 3600}
"""
from __future__ import annotations

# kind -> the fields every entry of that kind must carry
KINDS: dict[str, tuple[str, ...]] = {
    # arithmetic
    "max_amount": ("amount", "maximum", "excess"),
    "cumulative_cap": ("cumulative", "already", "this_action", "maximum", "excess", "max_allowable", "per_seconds"),
    "outflow_cap": ("cumulative", "already", "this_action", "maximum", "excess", "max_allowable", "per_seconds", "tools"),
    "max_rows": ("rows", "maximum", "excess"),
    "rate_limit": ("executed", "maximum", "per_seconds"),
    "entity_velocity": ("field", "executed", "maximum", "per_seconds"),
    "sql_unbounded": ("sql_kind", "table", "estimated_rows", "table_rows"),
    "sql_fraction": ("sql_kind", "table", "estimated_rows", "table_rows", "share", "limit"),
    "block_if_expr": ("expr", "detail"),
    "block_if": ("field", "op", "value", "actual"),
    # named fields / values
    "taint": ("field", "read_at_step", "tool"),
    "missing_field": ("field",),
    "bad_amount": ("field", "value"),
    "protected_value": ("field", "value", "pattern"),
    "unevaluable": ("field",),
    "outflow_amount_invalid": ("field",),
    # structure
    "unknown_action": ("tool",),
    "not_allowed": ("tool",),
    "rows_unknown": (),
    "sql_statement": ("sql_kind", "why"),
    "path": ("field", "path", "why"),
    "connector_field": ("field", "why"),
    "refundable": ("amount", "refundable"),
    # engine
    "idempotency_conflict": ("key",),
    "shadow_replay": ("key",),
    "circuit_breaker": (),
    "malformed_call": ("why",),
    "internal_error": ("error",),
    "human_denied": ("key",),
    "in_flight": ("key",),
    "no_connector": ("tool",),
}


def cx(kind: str, **fields) -> dict:
    need = KINDS.get(kind)
    if need is None:
        raise ValueError(f"unregistered counterexample kind {kind!r}")
    missing = [f for f in need if f not in fields]
    if missing:
        raise ValueError(f"counterexample {kind!r} is missing {missing}")
    return {"kind": kind, **fields}


def num(x):
    """JSON-friendly number: ints stay ints, floats are rounded to cents-safe precision."""
    if isinstance(x, float):
        return int(x) if x == int(x) else round(x, 6)
    return x


def explain(c: dict) -> str:
    """One plain sentence of the arithmetic, for the agent. Built only from the entry's own fields."""
    k = c.get("kind")
    g = c.get
    if k == "cumulative_cap":
        return (f"Exceeds the cumulative cap by {g('excess')}; maximum allowable for this action is {g('max_allowable')} "
                f"({g('already')} already counted against {g('maximum')} in {g('per_seconds')}s).")
    if k == "outflow_cap":
        return (f"Exceeds the total-outflow cap by {g('excess')}; maximum allowable for this action is {g('max_allowable')} "
                f"({g('already')} already counted against {g('maximum')} in {g('per_seconds')}s).")
    if k == "max_amount":
        return f"Amount {g('amount')} is {g('excess')} over the per-action maximum of {g('maximum')}."
    if k == "max_rows":
        return f"Would affect {g('rows')} rows, {g('excess')} over the maximum of {g('maximum')}."
    if k == "sql_unbounded":
        return f"Would affect an estimated {g('estimated_rows')} of {g('table_rows')} rows in '{g('table')}' (no WHERE bounds it)."
    if k == "sql_fraction":
        return (f"Would affect an estimated {g('estimated_rows')} of {g('table_rows')} rows in '{g('table')}' "
                f"({g('share') * 100:.0f}%); the limit is {g('limit') * 100:.0f}%.")
    if k == "taint":
        return f"{g('field')} was read at step {g('read_at_step')}; {g('tool')} would send data out of this conversation after that read."
    if k == "rate_limit":
        return f"{g('executed')} already executed in the last {g('per_seconds')}s; the limit is {g('maximum')}."
    if k == "entity_velocity":
        return f"{g('field')} already appears in {g('executed')} executed calls in the last {g('per_seconds')}s; the limit is {g('maximum')}."
    if k == "refundable":
        return f"Amount {g('amount')} is more than the {g('refundable')} still refundable."
    if k == "missing_field":
        return f"Missing required field '{g('field')}'."
    if k == "protected_value":
        return f"'{g('field')}' = {g('value')!r} matches the protected pattern '{g('pattern')}'."
    if k == "block_if":
        return f"{g('field')} is {g('actual')!r}, which matches the blocked condition ({g('op')} {g('value')!r})."
    if k == "block_if_expr":
        return f"Blocked condition true: {g('detail')}."
    rest = ", ".join(f"{a}={v!r}" for a, v in c.items() if a != "kind")
    return f"{k}: {rest}" if rest else str(k)
