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

    def list(self) -> list[dict]:
        return self._fw.ledger.pending()

    def decide(self, approval_id: str, decision: str, decided_by: str, action_sha: str, reason: str = "", proof: dict | None = None) -> tuple[bool, str]:
        if decision not in ("approve", "deny"):
            return False, "decision must be approve or deny"
        bound = self._fw.ledger.pending_action_sha(approval_id)
        if bound is None:
            return False, f"no pending action with id {approval_id}"
        if bound != action_sha:
            return False, "refused: the decision is bound to a different action than the one held"
        return self._fw.ledger.approve(approval_id, decided_by, deny=(decision == "deny"), reason=reason, proof=proof)

    def frozen(self) -> dict | None:
        return self._fw.frozen()

    def unfreeze(self, decided_by: str, proof: dict | None = None) -> tuple[bool, str]:
        return self._fw.unfreeze(decided_by, proof=proof)
