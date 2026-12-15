"""Interface 3, approval-hold API v1.0: how a human's decision reaches a held action.

list()              -> [{approval_id, tool, args, reasons, action_sha, ts, conversation_id}]   what is waiting
decide(...)         -> (ok, message)    approve or deny ONE hold. The decision is bound to the hold's `action_sha`: a decision for a different action hash is refused,
                       and the enforcement point re-checks the exact call when the agent retries, so an approval cannot be replayed against another action.
frozen()/unfreeze() -> circuit-breaker state, and a human lifting it.
`proof` is the transport's evidence (for Panel Cloud: its signed decision's nonce), recorded in the ledger. Only these calls can grant consent; an agent's own arguments never can."""
from __future__ import annotations

VERSION = "1.0"


class ApprovalHolds:
    def __init__(self, fw):
        self._fw = fw

    def list(self, enriched: bool = False) -> list[dict]:
        """The holds waiting. `enriched=True` adds what a reviewer needs to decide (rule fired, cumulative totals vs the limit, reversibility and rollback preview,
        before/after diff): the same data the local inbox shows, so a hosted inbox can show exactly the same without reaching into the engine."""
        holds = self._fw.ledger.pending()
        if enriched:
            from panel_firewall.firewall.inbox import enrich
            return [enrich(self._fw.ledger, self._fw.policy, h) for h in holds]
        return holds

    def decide(self, approval_id: str, decision: str, decided_by: str, action_sha: str, reason: str = "", proof: dict | None = None) -> tuple[bool, str]:
        if decision not in ("approve", "deny"):
            return False, "decision must be approve or deny"
        bound = self._fw.ledger.pending_action_sha(approval_id)
        if bound is None:
            return False, f"no pending action with id {approval_id}"
        if bound != action_sha:
            return False, "refused: the decision is bound to a different action than the one held"
        proof = dict(proof or {})
        proof.setdefault("surface", "cloud" if "cloud_nonce" in proof else "slack" if "slack_nonce" in proof else "api")
        return self._fw.ledger.approve(approval_id, decided_by, deny=(decision == "deny"), reason=reason, proof=proof)

    def record_view(self, approval_id: str, surface: str) -> bool:
        """A human-facing surface showed this hold for the first time (time-to-decision instrumentation)."""
        return self._fw.ledger.record_view(approval_id, surface)

    def frozen(self) -> dict | None:
        return self._fw.frozen()

    def unfreeze(self, decided_by: str, proof: dict | None = None) -> tuple[bool, str]:
        return self._fw.unfreeze(decided_by, proof=proof)
