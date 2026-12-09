"""Audit evidence export: Panel receipts mapped onto the control objectives an auditor tests, not a raw log dump.

One row per receipt: timestamp, actor, action, the policy version in force, the decision, who approved it, and the control(s) it is evidence for.
The mapping is deterministic and reads only the receipt, its detail record and the policy text the ledger stored for that receipt's policy hash:

  Privileged access authorization  the action is not a plain read AND (the policy rule marks it privileged: effects, protected resources, a
                                   consent requirement, or risk 'escalate'/'credential'; or a human approved it)
  Change approval                  a write/destructive action that needed, got, or was denied a human decision
  Logging and monitoring           every row (the receipt is itself the log entry); decisions of BLOCKED / NEEDS_CONSENT are also monitoring events

The labels carry SOC 2 Trust Services Criteria references (CC6.1/CC6.3 access, CC8.1 change management, CC7.2 monitoring) as a convenience for
the auditor; the mapping is Panel's suggestion, not an attestation. Each export states whether the receipt chain verified.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime

import yaml

from panel_firewall.firewall.chainlog import verify_log
from panel_firewall.firewall.receipts import receipt_hash

CONTROLS = {
    "privileged_access_authorization": "Privileged access authorization (SOC 2 CC6.1, CC6.3)",
    "change_approval": "Change approval (SOC 2 CC8.1)",
    "logging_and_monitoring": "Logging and monitoring (SOC 2 CC7.2)",
}
COLUMNS = ["timestamp_utc", "actor", "action", "policy_version", "policy_sha256", "policy_in_force_since_utc", "decision", "outcome",
           "approver", "controls", "receipt_id", "receipt_sha256", "chain_position"]
READ_HINTS = ("get", "list", "read", "search", "describe", "fetch", "query")
PRIVILEGED_EFFECTS = {"privilege_escalation", "pii_read", "egress"}


def _rule(ledger, detail, cache):
    sha = (detail.get("policy") or {}).get("sha256")
    if not sha: return {}, None
    if sha not in cache:
        rec = ledger.policy_by_sha(sha)
        try: raw = yaml.safe_load(rec["text"]) if rec else None
        except yaml.YAMLError: raw = None
        cache[sha] = raw if isinstance(raw, dict) else None
    raw = cache[sha]
    return ((raw or {}).get("actions") or {}).get(detail.get("tool"), {}) or {}, raw


def classify(receipt: dict, detail: dict, rule: dict) -> list[str]:
    tool = str(detail.get("tool", ""))
    outcome = str(detail.get("outcome", ""))
    verdict = receipt.get("verdict")
    risk = rule.get("risk")
    is_read = risk == "read" or (risk is None and tool.lower().split(".")[-1].startswith(READ_HINTS))
    approver = detail.get("approved_by")
    human = bool(approver) or outcome in ("needs_consent", "denied") or verdict == "NEEDS_CONSENT"
    controls = []
    privileged = (not is_read) and (bool(set(rule.get("effects") or []) & PRIVILEGED_EFFECTS) or bool(rule.get("protected")) or bool(rule.get("require_consent"))
                                    or risk in ("escalate", "credential") or bool(approver))
    if privileged: controls.append("privileged_access_authorization")
    if (not is_read) and human: controls.append("change_approval")
    controls.append("logging_and_monitoring")
    return controls


def build_rows(ledger, since: float | None = None, until: float | None = None) -> tuple[list[dict], dict]:
    receipts, details = ledger.receipts(), ledger.receipt_details()
    chain = verify_log(receipts)
    cache: dict = {}
    rows = []
    for i, (r, d) in enumerate(zip(receipts, details, strict=False)):
        ts = d.get("timestamp")
        if (since is not None and ts is not None and ts < since) or (until is not None and ts is not None and ts > until): continue
        rule, _ = _rule(ledger, d, cache)
        pol = d.get("policy") or {}
        controls = classify(r, d, rule)
        rows.append({
            "timestamp_utc": r["timestamp_utc"], "actor": d.get("conversation_id", ""), "action": d.get("tool", ""),
            "policy_version": pol.get("version") or d.get("policy_version", ""), "policy_sha256": r["policy_sha256"],
            "policy_in_force_since_utc": datetime.fromtimestamp(pol["valid_from"], UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if "valid_from" in pol else "unknown",
            "decision": r["verdict"], "outcome": d.get("outcome", ""), "approver": d.get("approved_by") or "none (automatic)",
            "controls": "; ".join(CONTROLS[c] for c in controls), "receipt_id": r["receipt_id"], "receipt_sha256": receipt_hash(r), "chain_position": i,
        })
    meta = {"receipts_total": len(receipts), "rows": len(rows), "chain_valid": chain.ok, "chain_break_index": chain.break_index, "chain_reason": chain.reason,
            "head": chain.head, "note": "Mapping is Panel's suggestion for auditor review, not an attestation. A chain_valid=true export without a "
                                         "stored checkpoint cannot show that the newest receipts were not removed."}
    return rows, meta


def to_csv(rows: list[dict], meta: dict) -> str:
    buf = io.StringIO()
    for k, v in meta.items(): buf.write(f"# {k}: {v}\n")
    w = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n")
    w.writeheader(); w.writerows(rows)
    return buf.getvalue()


def to_json(rows: list[dict], meta: dict) -> str:
    return json.dumps({"meta": meta, "controls": CONTROLS, "rows": rows}, indent=2)
