"""Data for the local console's views, built from the ledger and the policy. Everything here is read-only except what the ui calls explicitly."""
from __future__ import annotations

import json
from pathlib import Path

from tenthlook_core import receipt as core

from panel_firewall.firewall import inbox
from panel_firewall.firewall.jcs import jcs_bytes
from panel_firewall.firewall.policy import Policy, load_policy
from panel_firewall.firewall.types import sha256_hex

WEEK = 7 * 86400          # the free tier shows the last 7 days of receipts in the local console (the data is never deleted; archives and 1-year retention are the paid tier)


def receipt_timeline(ledger, now: float, window: float = WEEK, limit: int = 300) -> dict:
    """Receipts, newest first, each with a VISIBLE verification state recomputed here from the bytes: signature, chain link, and the detail record's hash."""
    rs, ds = ledger.receipts(), ledger.receipt_details()
    prev, rows, bad_first = core.GENESIS, [], None
    for i, (r, d) in enumerate(zip(rs, ds)):
        problems = []
        if core.validate_shape(r):
            problems.append("malformed")
        else:
            if not core.verify(r, r["pubkey"]).ok:
                problems.append("signature does not verify")
            if r["prev_receipt_sha256"] != prev:
                problems.append("chain link broken: a receipt before this one was removed, inserted or reordered")
            if r["trace_sha256"] and sha256_hex(jcs_bytes(d)) != r["trace_sha256"] and sha256_hex(json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)) != r["trace_sha256"]:
                problems.append("detail record does not match trace_sha256")
            prev = core.receipt_hash(r)
        if problems and bad_first is None:
            bad_first = i
        enforcement = (d.get("enforcement") or {}).get("status", "enforced")
        rows.append({"index": i, "receipt_id": r["receipt_id"], "ts": d.get("timestamp"), "tool": d.get("tool"), "verdict": r["verdict"], "outcome": d.get("outcome"),
                     "approved_by": d.get("approved_by"), "policy_sha256": r["policy_sha256"], "transaction_id": d.get("transaction_id"), "enforcement": enforcement,
                     "actor": d.get("actor"), "verified": not problems, "problems": problems, "args": (d.get("action") or {}).get("args")})
    cut = now - window
    shown = [r for r in rows if (r["ts"] or 0) >= cut][-limit:][::-1]
    return {"total": len(rows), "shown": len(shown), "window_days": round(window / 86400), "all_verified": bad_first is None, "first_break": bad_first,
            "head": prev if rs else core.GENESIS, "receipts": shown}


def evidence(ledger, fmt: str = "json") -> tuple[str, str]:
    from panel_firewall.firewall import evidence as ev
    rows, meta = ev.build_rows(ledger, None, None)
    return (ev.to_json(rows, meta), "application/json") if fmt == "json" else (ev.to_csv(rows, meta), "text/csv")


class _ReadOnlyFirewall:
    """Just enough of a Firewall for rollback_plan(): the ledger, the policy and a signer-shaped object carrying the pubkey the receipts name."""
    def __init__(self, ledger, policy: Policy):
        from panel_firewall.firewall.transactions import TransactionManager
        self.ledger, self.policy, self.clock = ledger, policy, ledger.clock
        rs = ledger.receipts()
        self.signer = type("S", (), {"pubkey": rs[0]["pubkey"] if rs else ""})()
        self.transactions = TransactionManager(self)

    def transaction(self, txid):
        return self.transactions.get(txid)


def rollback_view(ledger, policy: Policy, limit: int = 50) -> dict:
    """Transactions that changed something, with the plan Panel WOULD run (never run from here), its scope, and the records it touches."""
    fw = _ReadOnlyFirewall(ledger, policy)
    seen, out = set(), []
    for d in reversed(ledger.receipt_details()):
        tx = d.get("transaction_id")
        if not tx or tx in seen or tx.startswith("rollback-"):
            continue
        seen.add(tx)
        try:
            plan = fw.transaction(tx) and __import__("panel_firewall.firewall.rollback", fromlist=["rollback_plan"]).rollback_plan(fw, tx)
        except Exception as e:                       # a bad receipt in the chain must show as a reason, not hide the view
            out.append({"transaction_id": tx, "error": f"{type(e).__name__}: {e}"})
            continue
        if not plan:
            continue
        steps = [{"index": p.step_index, "original_tool": p.original_tool, "classification": p.classification, "warning": p.warning,
                  "compensating": {"tool": p.tool, "args": p.args} if p.tool and not p.warning else None} for p in plan]
        ents = []
        for r in ledger.receipt_details():
            if r.get("transaction_id") == tx and r.get("outcome") == "executed":
                a = (r.get("action") or {}).get("args") or {}
                ents.append({"tool": r["tool"], **{k: a[k] for k in a if k.endswith("_id") or k in ("amount", "id")}})
        out.append({"transaction_id": tx, "steps": steps, "undoable": sum(1 for s in steps if s["compensating"]), "no_inverse": sum(1 for s in steps if not s["compensating"]),
                    "tools": sorted({s["original_tool"] for s in steps}), "affected": ents[:100], "affected_count": len(ents)})
        if len(out) >= limit:
            break
    return {"transactions": out, "run_with": "usepanel rollback --transaction <id> --confirm   (nothing runs from this page)"}


def policy_view(ledger, policy: Policy | None, at: float | None = None, a: str | None = None, b: str | None = None) -> dict:
    rows = ledger._rows("SELECT id, sha256, version, valid_from, recorded_at FROM policy_versions ORDER BY id DESC LIMIT 200")
    hist = [dict(zip(("id", "sha256", "version", "valid_from", "recorded_at"), r)) for r in rows]
    out = {"current": {"sha256": policy.sha256, "version": policy.version, "mode": policy.mode, "text": policy.text} if policy else None, "history": hist,
           "shadow": inbox.shadow_results(ledger)}
    if at is not None:
        rec = ledger.policy_as_of(at)
        out["as_of"] = rec
    if a and b:
        ra, rb = ledger.policy_by_sha(a), ledger.policy_by_sha(b)
        out["diff"] = inbox.policy_diff(ra["text"], rb["text"]) if ra and rb else None
    return out


def health_view(ledger, now: float, bundle_status: dict | None = None) -> dict:
    h1, h24 = ledger.health(now - 3600), ledger.health(now - 86400)
    fs = ledger.freeze_state()
    return {"last_hour": h1, "last_24h": h24, "frozen": bool(fs), "freeze": fs, "bundle": bundle_status,
            "holds": inbox.decision_stats(ledger.hold_stats(now - 7 * 86400)), "pending": len(ledger.pending()),
            "unenforced_receipts": sum(1 for d in ledger.receipt_details()[-2000:] if (d.get("enforcement") or {}).get("status") == "unenforced")}


def load_policy_safe(path) -> Policy | None:
    try:
        return load_policy(Path(path)) if path else None
    except Exception:
        return None
