"""What a person needs in front of them to decide a held action quickly and CORRECTLY.

Research behind the design: people approve 93% of agent permission prompts, and a 2,784-person study found that making it harder to flag an error raised acceptance of wrong
suggestions. So the inbox is built against rubber-stamping: it shows the consequence (the exact arguments, the running total against the limit, the rule that fired, who is
asking and for whom, whether it can be undone) and treats Approve and Deny as exactly equal in cost. Pure functions over a ledger and a policy; no I/O, no clock beyond the ledger's.
"""
from __future__ import annotations

import difflib
import json
from decimal import Decimal

from panel_firewall.firewall.policy import Policy
from panel_firewall.firewall.summary import rule_of


def _num(v):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def cumulative(ledger, policy: Policy, hold: dict) -> list[dict]:
    """Running totals against every cumulative limit that applies to this action, before and after it (if approved). Counts executed AND reserved steps.
    -> [{"limit": "max_total_amount", "window_seconds", "used", "this", "after", "cap", "over": bool, "unit": "amount"|"calls"}]"""
    tool, args, now = hold["tool"], hold.get("args") or {}, ledger.clock()
    rule = policy.rule_for(tool) or {}
    amt = _num(args.get(rule.get("amount_field", "amount")))
    out = []
    mt = rule.get("max_total_amount")
    if mt and amt is not None:
        since = now - mt["per_seconds"]
        used = sum(a or 0 for _t, a in ledger.executed_for(tool, since) + ledger.reserved_for(tool, since))
        out.append({"limit": "max_total_amount", "tool": tool, "window_seconds": mt["per_seconds"], "used": used, "this": amt, "after": used + amt, "cap": mt["amount"], "over": used + amt > mt["amount"], "unit": "amount"})
    mo = policy.raw.get("max_total_outflow")
    if mo and tool in mo["tools"] and amt is not None:
        since = now - mo["per_seconds"]
        used = sum(a or 0 for t in mo["tools"] for _t, a in ledger.executed_for(t, since) + ledger.reserved_for(t, since))
        out.append({"limit": "max_total_outflow", "tool": ", ".join(mo["tools"]), "window_seconds": mo["per_seconds"], "used": used, "this": amt, "after": used + amt, "cap": mo["amount"], "over": used + amt > mo["amount"], "unit": "amount"})
    rl = rule.get("rate_limit")
    if rl:
        since = now - rl["per_seconds"]
        n = len(ledger.executed_for(tool, since)) + len(ledger.reserved_for(tool, since))
        out.append({"limit": "rate_limit", "tool": tool, "window_seconds": rl["per_seconds"], "used": n, "this": 1, "after": n + 1, "cap": rl["max"], "over": n + 1 > rl["max"], "unit": "calls"})
    return out


def reversibility(policy: Policy, tool: str, args: dict) -> dict:
    """Can this be undone? From the policy's own `rollback:` classification (never guessed). `kind` is reversible | compensatable | irreversible | unclassified."""
    cfg = policy.raw.get("rollback") or {}
    kind = next((k for k in ("reversible", "compensatable", "irreversible") if tool in (cfg.get(k) or [])), None)
    if kind is None:
        return {"kind": "unclassified", "badge": "Undo not defined", "preview": None, "note": "The policy does not say how to undo this. Treat it as permanent."}
    if kind == "irreversible":
        return {"kind": kind, "badge": "No undo", "preview": None, "note": "There is no true inverse. If this is approved and wrong, recovery is manual remediation."}
    entries = cfg[kind]
    spec = entries.get(tool, {}) if isinstance(entries, dict) else {}
    if spec.get("tool"):
        prev = {"tool": spec["tool"], "args": _resolve_preview(spec.get("args", {}), args)}
        return {"kind": kind, "badge": "Can be compensated" if kind == "compensatable" else "Can be reversed", "preview": prev,
                "note": "Planned from the signed before/after record once it has run. `$after.` values are filled in then."}
    return {"kind": kind, "badge": "Can be reversed" if kind == "reversible" else "Can be compensated", "preview": {"tool": tool if kind == "reversible" else None, "args": "restore the captured prior state"},
            "note": "The inverse is derived from the captured before-state when it runs."}


def _resolve_preview(v, args):
    if isinstance(v, str) and v.startswith("$before.args."):
        return args.get(v[len("$before.args."):], v)
    if isinstance(v, dict):
        return {k: _resolve_preview(x, args) for k, x in v.items()}
    if isinstance(v, list):
        return [_resolve_preview(x, args) for x in v]
    return v


def diff(ledger, hold: dict) -> dict:
    """Before/after. If a state was captured before the hold (receipts carry `before_state`), show field-level old -> new for the fields the call sets; otherwise say so plainly:
    the call has not run, so there is no 'after' yet, and Panel will not invent one."""
    args = hold.get("args") or {}
    before = None
    for r in reversed(ledger.receipt_details()[-200:]):
        if r.get("idempotency_key") and r.get("action", {}).get("tool") == hold["tool"] and r.get("outcome") == "needs_consent" and (r.get("action", {}).get("args") == args):
            before = r.get("before_state") or None
            break
    state = ((before or {}).get("context") or {}).get("state")
    if isinstance(state, dict):
        rows = [{"field": k, "before": state.get(k), "after": v, "changed": state.get(k) != v} for k, v in args.items() if k in state]
        if rows:
            return {"captured": True, "rows": rows, "note": "Before is the state captured when the call was held."}
    return {"captured": False, "rows": [], "args_text": json.dumps(args, indent=2, sort_keys=True, ensure_ascii=False),
            "note": "No state was captured for this connector, so there is no before/after: this is exactly what will be sent."}


def enrich(ledger, policy: Policy, hold: dict) -> dict:
    reasons = hold.get("reasons") or []
    out = {**hold, "rule": rule_of(reasons[0]) if reasons else "policy", "reason_text": reasons,
           "cumulative": cumulative(ledger, policy, hold), "reversibility": reversibility(policy, hold["tool"], hold.get("args") or {}), "diff": diff(ledger, hold)}
    out["cumulative_breach"] = any(c["over"] for c in out["cumulative"])
    return out


def decision_stats(rows: list[dict]) -> dict:
    """Time-to-decision, from the first build. Summaries over `Ledger.hold_stats()`. Two durations: queue wait (held -> decided) and review time (first shown -> decided)."""
    def q(xs, p):
        xs = sorted(xs)
        return None if not xs else round(xs[min(len(xs) - 1, int(p / 100 * (len(xs) - 1) + 0.5))], 3)
    n = len(rows)
    by = {}
    for r in rows:
        by.setdefault(r["decision"], []).append(r)
    rv = [r["review_s"] for r in rows if r["review_s"] is not None]
    return {"decided": n, "approved": len(by.get("approved", [])), "denied": len(by.get("denied", [])),
            "approve_rate": round(len(by.get("approved", [])) / n, 3) if n else None,
            "queue_wait_s": {"p50": q([r["queue_wait_s"] for r in rows], 50), "p90": q([r["queue_wait_s"] for r in rows], 90)},
            "review_s": {"p50": q(rv, 50), "p90": q(rv, 90), "n": len(rv)},
            "approved_under_3s": sum(1 for r in by.get("approved", []) if r["review_s"] is not None and r["review_s"] < 3),
            "by_surface": {s: sum(1 for r in rows if r["surface"] == s) for s in sorted({r["surface"] for r in rows})}}


def policy_diff(old_text: str, new_text: str) -> list[str]:
    return list(difflib.unified_diff(old_text.splitlines(), new_text.splitlines(), "before", "after", lineterm="", n=2))


def shadow_results(ledger, since_ts: float = 0.0) -> list[dict]:
    """What shadow mode WOULD have done, by rule: [{rule, would, count}] from the ledger's shadow events."""
    agg: dict = {}
    for e in ledger.events(limit=10**6):
        if e["event"] == "shadow" and e["ts"] >= since_ts:
            rs = e["data"].get("reasons") or [""]
            k = (rule_of(rs[0]) if rs[0] else "policy", e["data"].get("would"), e["tool"])
            agg[k] = agg.get(k, 0) + 1
    return sorted(({"rule": k[0], "would": k[1], "tool": k[2], "count": v} for k, v in agg.items()), key=lambda r: -r["count"])


