"""`usepanel verify-log` and `usepanel checkpoint`: walk a receipt chain and say exactly where and why it breaks.

The chain itself (each receipt carries `prev_receipt_sha256`, first one carries GENESIS) is written by Ledger.append_receipt, which reads the
chain head and inserts the next receipt inside one SQLite BEGIN IMMEDIATE: a per-ledger sequence lock, so concurrent writers (threads or
processes) queue instead of forking. A "client" is one ledger/deployment, and it has exactly one chain.

Truncation (deleting the NEWEST receipts) leaves a valid shorter chain, because nothing follows them. A signed checkpoint {count, head}
kept anywhere else (`usepanel checkpoint --out cp.json`) makes that detectable: verify-log --checkpoint cp.json fails if the chain is shorter
than the checkpoint or its receipt at that position is a different one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from panel_firewall.firewall.receipts import GENESIS, crypto, receipt_hash, verify_chain
from panel_firewall.firewall.types import canonical

CHECKPOINT_TYPE = "panel.chain-checkpoint"


@dataclass
class LogResult:
    ok: bool
    count: int = 0
    head: str = GENESIS
    break_index: int | None = None        # 0-based position in the log of the first receipt that fails
    reason: str | None = None
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"valid": self.ok, "count": self.count, "head": self.head, "break_index": self.break_index, "reason": self.reason,
                "errors": self.errors, "notes": self.notes}


def make_checkpoint(receipts: list[dict], signer, now_iso: str) -> dict:
    body = {"type": CHECKPOINT_TYPE, "version": 1, "count": len(receipts),
            "head": receipt_hash(receipts[-1]) if receipts else GENESIS, "created": now_iso, "pubkey": signer.pubkey}
    return {**body, "signature": crypto.sign_bytes(signer.seed, canonical(body).encode())}


def _check_checkpoint(cp: dict, receipts: list[dict], pub: str | None) -> list[str]:
    try:
        body = {k: v for k, v in cp.items() if k != "signature"}
        if body.get("type") != CHECKPOINT_TYPE or not isinstance(body.get("count"), int):
            return ["checkpoint: not a Panel chain checkpoint"]
        if pub is not None and body.get("pubkey") != pub:
            return ["checkpoint: signed by a different key than the one you pinned"]
        if not crypto.verify_bytes(body["pubkey"], cp.get("signature", ""), canonical(body).encode()):
            return ["checkpoint: signature does not verify (the checkpoint was edited or is not from this key)"]
    except Exception as e:
        return [f"checkpoint: unreadable ({type(e).__name__})"]
    n = body["count"]
    if len(receipts) < n:
        return [f"truncated: the checkpoint recorded {n} receipts but the log has {len(receipts)}; the newest {n - len(receipts)} were removed"]
    at = receipt_hash(receipts[n - 1]) if n else GENESIS
    if at != body["head"]:
        return [f"checkpoint head {body['head'][:12]}.. is not the receipt at position {n} ({at[:12]}..): the log was rewritten since the checkpoint"]
    return []


def verify_log(receipts: list[dict], pub: str | None = None, checkpoint: dict | None = None) -> LogResult:
    res = verify_chain(receipts, pub)
    out = LogResult(res.ok, res.count, res.head, errors=list(res.errors), notes=list(res.notes))
    out.notes = [n for n in out.notes if "newest receipts cannot be detected" not in n]
    if checkpoint is not None:
        out.errors += _check_checkpoint(checkpoint, receipts, pub)
    else:
        out.notes.append("no checkpoint given: removal of the newest receipts cannot be detected (usepanel checkpoint)")
    out.ok = not out.errors
    if out.errors:
        m = re.match(r"receipt #(\d+): (.*)", out.errors[0])
        if m:
            out.break_index = int(m.group(1)) - 1
            raw = m.group(2)
            out.reason = ("a receipt before this one was deleted, inserted or reordered (its previous-receipt hash does not match)"
                          if "previous-receipt hash" in raw else
                          "this receipt was edited (its signature or contents do not verify)" if "signature" in raw or "trace" in raw or "hash" in raw
                          else raw)
        else:
            out.break_index = out.count        # truncation / checkpoint problems: the break is at the end of the log
            out.reason = out.errors[0]
    return out
