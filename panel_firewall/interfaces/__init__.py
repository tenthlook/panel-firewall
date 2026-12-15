"""The four public interfaces between an enforcement point and anything that sits above it (the paid control plane, a SIEM, your own tooling).

  policy_bundle   how a policy gets INTO an enforcement point (signed bundle; local last-known-good)           spec/interfaces/policy-bundle.md
  receipt_stream  how evidence comes OUT (receipts, hold lifecycle records, signed checkpoints), read-only      spec/interfaces/receipt-stream.md
  approval_hold   how a human decision gets IN (list holds, decide one, lift a freeze), bound to the action hash  spec/interfaces/approval-hold.md
  rollback_plan   how recovery is requested (a plan you can read, then an explicit confirmed execution)          spec/interfaces/rollback-plan.md

THE RULE (tests/test_open_core_boundary.py enforces it): the control plane is a client of these four and of nothing else. It has no privileged path into the engine, the
ledger or the connectors, exactly like a third party writing its own control plane. Everything it can do, you can do. There is no `ee/` directory.

THE OTHER RULE (same test): the control plane is never in the decision path. An enforcement point decides locally, against the last good signed bundle it already holds,
and keeps doing so when the control plane is unreachable, slow or wrong. Nothing in `Firewall.handle` imports or calls anything here or in cloud.py.

Each interface carries its own version (MAJOR.MINOR, see `VERSIONS`), the same compatibility policy as spec/SCHEMA.md: a minor adds optional fields; a major may break.
"""
from __future__ import annotations

from panel_firewall.interfaces.approval_hold import ApprovalHolds
from panel_firewall.interfaces.policy_bundle import PolicySlot
from panel_firewall.interfaces.receipt_stream import ReceiptStream
from panel_firewall.interfaces.rollback_plan import RollbackPlans

VERSIONS = {"policy_bundle": "1.0", "receipt_stream": "1.0", "approval_hold": "1.0", "rollback_plan": "1.0"}


class EnforcementPoint:
    """What a control plane is handed. It exposes the four interfaces and nothing else: no `.ledger`, no `.connectors`, no `.handle`."""
    __slots__ = ("policy", "receipts", "holds", "rollback")

    def __init__(self, fw):
        self.policy, self.receipts, self.holds, self.rollback = PolicySlot(fw), ReceiptStream(fw), ApprovalHolds(fw), RollbackPlans(fw)


def attach(fw) -> EnforcementPoint:
    return fw if isinstance(fw, EnforcementPoint) else EnforcementPoint(fw)
