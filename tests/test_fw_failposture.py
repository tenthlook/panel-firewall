"""Fail posture per action class: writes fail closed; read-only tools may fail open, and the gap is in the evidence, not silent."""
import pytest

from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.receipts import verify_receipt
from panel_firewall.firewall.types import Action, FirewallError
from tests.fw_helpers import FakeConnector, policy, pubkey_path, signer


class Boom(FakeConnector):
    """A connector whose validation crashes: stands in for any internal failure of the decision machinery."""
    def validate(self, *a, **k):
        raise RuntimeError("policy evaluation crashed")


def fw_with(actions, conn=None):
    return Firewall(policy(actions), Ledger(":memory:"), signer(), [conn or Boom()])


def test_default_posture_is_closed_for_everything():
    fw = fw_with({"fake.pay": {"max_amount": 100}, "fake.read": {"risk": "read"}})
    assert fw.policy.fail_posture("fake.pay") == "closed" and fw.policy.fail_posture("fake.read") == "closed" and fw.policy.fail_posture("nope") == "closed"
    assert fw.handle(Action("fake.pay", {"amount": 5}, "c", "a")).status == "blocked"
    assert fw.handle(Action("fake.read", {}, "c", "b")).status == "blocked"        # a read without `fail_posture: open` also fails closed


def test_open_read_runs_and_the_receipt_says_unenforced():
    conn = Boom()
    fw = fw_with({"fake.pay": {"max_amount": 100}, "fake.read": {"risk": "read", "fail_posture": "open"}}, conn)
    o = fw.handle(Action("fake.read", {}, "c", "r1"))
    assert o.status == "executed" and o.receipt is not None
    d = fw.ledger.receipt_details()[-1]
    assert d["enforcement"]["status"] == "unenforced" and "validation failed" in d["enforcement"]["reason"] and d["outcome"] == "unenforced"
    assert "enforcement=unenforced" in o.receipt["reasons"] and any(r.startswith("UNENFORCED") for r in o.receipt["reasons"])
    assert verify_receipt(o.receipt, open(pubkey_path()).read().strip(), detail=d) == []        # signed, verifiable, and it says what it is


def test_writes_never_fail_open_even_next_to_open_reads():
    fw = fw_with({"fake.pay": {"max_amount": 100}, "fake.read": {"risk": "read", "fail_posture": "open"}})
    for i in range(5):
        assert fw.handle(Action("fake.pay", {"amount": 5}, "c", f"w{i}")).status == "blocked"
    assert fw.connectors[0].calls == []                  # nothing executed


def test_policy_refuses_open_on_anything_consequential():
    for bad in ({"risk": "write", "fail_posture": "open"}, {"fail_posture": "open"}, {"risk": "read", "fail_posture": "open", "max_total_amount": {"amount": 1, "per_seconds": 5}},
                {"risk": "read", "fail_posture": "open", "max_amount": 5}, {"risk": "read", "fail_posture": "open", "effects": ["egress"]},
                {"risk": "destructive", "fail_posture": "open"}, {"risk": "read", "fail_posture": "sometimes"}):
        with pytest.raises(FirewallError, match="fail_posture"):
            policy({"x": bad})


def test_open_is_rechecked_against_the_connectors_own_risk():
    """A rule that SAYS risk: read for a tool the connector declares as a write must not open the gate."""
    conn = Boom()
    fw = fw_with({"fake.pay": {"risk": "read", "fail_posture": "open"}}, conn)
    assert fw.handle(Action("fake.pay", {"amount": 1}, "c", "m")).status == "blocked"
    assert conn.calls == []


def test_open_read_still_closed_when_evidence_cannot_be_written():
    fw = fw_with({"fake.read": {"risk": "read", "fail_posture": "open"}})
    fw.ledger.append_receipt = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full"))
    assert fw.handle(Action("fake.read", {}, "c", "z")).status == "blocked"        # no receipt, no call
    assert fw.connectors[0].calls == []


def test_default_allow_is_explicit_and_only_false():
    assert policy({"fake.pay": {}}, default_allow=False)
    with pytest.raises(FirewallError, match="default_allow"):
        policy({"fake.pay": {}}, default_allow=True)
    fw = Firewall(policy({"fake.pay": {}}, default_allow=False), Ledger(":memory:"), signer(), [FakeConnector()])
    assert fw.handle(Action("unlisted.tool", {}, "c", "u")).status == "blocked"
