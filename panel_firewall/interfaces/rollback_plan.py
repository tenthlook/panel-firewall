"""Interface 4, rollback-plan API v1.0: recovery is a plan first, an action only on explicit confirmation.

plan(tx)    -> {"type": "panel.rollback-plan", "version": 1, "transaction_id", "steps": [...], "undoable": n, "no_inverse": n}   read-only
  step: {index, original_tool, classification: reversible|compensatable|irreversible, compensating: {tool, args} | null, warning: str | ""}
  A step with `compensating: null` and a warning has NO true inverse: it is listed for manual remediation and is never executed.
execute(tx, confirmed, approve=None)   runs only the undoable steps, each through the normal enforcement path (policy, holds, receipts); needs confirmed=True."""
from __future__ import annotations

TYPE, VERSION = "panel.rollback-plan", "1.0"


class RollbackPlans:
    def __init__(self, fw):
        self._fw = fw

    def plan(self, transaction_id: str) -> dict:
        steps = self._fw.rollback_plan(transaction_id)
        out = [{"index": s.step_index, "original_tool": s.original_tool, "classification": s.classification,
                "compensating": {"tool": s.tool, "args": s.args} if s.tool and not s.warning else None, "warning": s.warning} for s in steps]
        return {"type": TYPE, "version": 1, "transaction_id": transaction_id, "steps": out,
                "undoable": sum(1 for s in out if s["compensating"]), "no_inverse": sum(1 for s in out if not s["compensating"])}

    def execute(self, transaction_id: str, confirmed: bool = False, approve=None):
        from panel_firewall.firewall.rollback import execute_rollback
        return execute_rollback(self._fw, transaction_id, confirmed=confirmed, approve=approve)
