"""Interface 2, receipt and checkpoint stream v1.0: read-only evidence, oldest first, resumable by `seq`.

A record is `{"type": "panel.receipt-stream", "version": 1, "seq": n, "kind": "receipt" | "hold", ...}`:
  kind "receipt": {receipt, detail}   the signed receipt and the record its trace_sha256 commits to (spec/SCHEMA.md)
  kind "hold":    {event: held|approved|denied, ts, tool, action_sha, reasons?, approval_id}   the consent lifecycle (never the arguments, never who approved)
`read()` returns a page: `{"records": [...], "next_seq": n}`; pass `next_seq` back to continue; `next_seq` also advances past ledger rows that are not evidence.
`checkpoint()` is the signed {count, head} of spec/SCHEMA.md section 6. The stream cannot write anything."""
from __future__ import annotations

TYPE, VERSION = "panel.receipt-stream", "1.0"
_HOLD = {"pending": "held", "approved": "approved", "denied": "denied"}


class ReceiptStream:
    def __init__(self, fw):
        self._fw = fw

    def read(self, after_seq: int = 0, limit: int = 1000) -> dict:
        evs = self._fw.ledger.events(since_seq=after_seq, limit=limit)
        out = []
        for e in evs:
            if e["event"] == "receipt" and "receipt" in e["data"]:
                out.append({"type": TYPE, "version": 1, "seq": e["seq"], "kind": "receipt", "receipt": e["data"]["receipt"], "detail": e["data"]["detail"]})
            elif e["event"] in _HOLD:
                d = e["data"]
                rec = {"type": TYPE, "version": 1, "seq": e["seq"], "kind": "hold", "event": _HOLD[e["event"]], "ts": e["ts"], "tool": e["tool"],
                       "action_sha": d["action_sha"], "approval_id": d.get("approval_id")}
                if e["event"] == "pending":
                    rec["reasons"] = [r for r in (d.get("reasons") or []) if isinstance(r, str)]
                out.append(rec)
        return {"records": out, "next_seq": evs[-1]["seq"] if evs else after_seq}

    def checkpoint(self) -> dict:
        import datetime as dt

        from panel_firewall.firewall.chainlog import make_checkpoint
        return make_checkpoint(self._fw.ledger.receipts(), self._fw.signer, dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def latest_freeze_receipt_sha256(self) -> str | None:
        """The chain hash of the receipt that froze writes, for binding an unfreeze decision to exactly that freeze."""
        from tenthlook_core import receipt as core
        frozen = [r for r in self._fw.ledger.receipts() if "outcome=frozen" in r["reasons"]]
        return core.receipt_hash(frozen[-1]) if frozen else None
