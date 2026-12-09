"""Bi-temporal policy records and state captures: a receipt names the exact policy version; the past can be reconstructed."""
import json

from panel_firewall.firewall.cli import main
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.policy import parse_policy
from panel_firewall.firewall.receipts import (
    load_public_key,
    verify_chain,
    verify_receipt,
)
from panel_firewall.firewall.types import Action, Result
from tests.fw_helpers import FakeConnector, act, make_fw, pubkey_path


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def pol(version, max_amount, text, sha):
    p = parse_policy({"version": version, "mode": "auto", "actions": {"fake.pay": {"max_amount": max_amount}}}, sha)
    p.text = text
    return p


OLD = "version: v1\nactions:\n  fake.pay: {max_amount: 100}\n"
NEW = "version: v2\nactions:\n  fake.pay: {max_amount: 10}\n"


def fw_with(tmp_path, clock, **kw):
    fw = make_fw(clock=clock, **kw)
    fw.ledger = Ledger(tmp_path / "l.db", clock=clock)
    fw.policy = pol("v1", 100, OLD, "a" * 64)
    return fw


def test_receipt_names_the_exact_policy_and_the_past_policy_text_is_recoverable(tmp_path):
    clk = Clock()
    fw = fw_with(tmp_path, clk)
    o1 = fw.handle(act(amount=50, key="before-change"))
    assert o1.status == "executed"
    t_old = clk.t
    clk.t += 3600
    fw.policy = pol("v2", 10, NEW, "b" * 64)          # the policy changes (e.g. a cloud sync)
    o2 = fw.handle(act(amount=50, key="after-change"))
    assert o2.status == "blocked"

    d1, d2 = fw.ledger.receipt_details()[0], fw.ledger.receipt_details()[-1]
    assert d1["policy"]["sha256"] == "a" * 64 and d1["policy"]["version"] == "v1"
    assert d2["policy"]["sha256"] == "b" * 64 and d2["policy"]["version"] == "v2"
    rs = fw.ledger.receipts()
    assert rs[0]["policy_sha256"] == "a" * 64                       # also in the signed receipt itself
    assert not verify_receipt(rs[0], load_public_key(pubkey_path()), detail=d1)    # the policy reference is covered by trace_sha256

    # query the PAST approval: it reports the OLD policy text, not the new one
    old = fw.ledger.policy_by_sha(rs[0]["policy_sha256"])
    assert old["text"] == OLD and "max_amount: 100" in old["text"]
    assert fw.ledger.policy_as_of(t_old)["text"] == OLD
    assert fw.ledger.policy_as_of(t_old + 1800)["text"] == OLD       # still v1 half way through the interval
    assert fw.ledger.policy_as_of(clk.t)["text"] == NEW
    assert fw.ledger.policy_as_of(t_old - 10_000) is None             # before the ledger knew any policy


def test_current_state_behaviour_is_unaffected(tmp_path):
    clk = Clock()
    fw = fw_with(tmp_path, clk)
    outs = [fw.handle(act(amount=a, key=f"k{a}")).status for a in (10, 60, 100, 101)]
    assert outs == ["executed", "executed", "executed", "blocked"]
    assert verify_chain(fw.ledger.receipts(), load_public_key(pubkey_path())).ok
    assert len(fw.ledger._db.execute("SELECT 1 FROM policy_versions").fetchall()) == 1       # recorded once, not per receipt
    assert fw.ledger.latest_policy_record()["sha256"] == "a" * 64


def test_policy_going_back_to_an_earlier_version_is_a_new_record(tmp_path):
    clk = Clock()
    fw = fw_with(tmp_path, clk)
    fw.handle(act(amount=1, key="a1"))
    clk.t += 10
    fw.policy = pol("v2", 10, NEW, "b" * 64)
    fw.handle(act(amount=1, key="a2"))
    clk.t += 10
    fw.policy = pol("v1", 100, OLD, "a" * 64)
    fw.handle(act(amount=1, key="a3"))
    assert [r[0] for r in fw.ledger._db.execute("SELECT sha256 FROM policy_versions ORDER BY id")] == ["a" * 64, "b" * 64, "a" * 64]
    assert fw.ledger.policy_as_of(clk.t - 5)["text"] == NEW and fw.ledger.policy_as_of(clk.t)["text"] == OLD


def test_backdated_correction_keeps_what_the_ledger_believed_at_the_time(tmp_path):
    clk = Clock()
    fw = fw_with(tmp_path, clk)
    fw.handle(act(amount=1, key="x"))
    t0 = clk.t
    clk.t += 100
    # later we learn v2 really took effect 20s after t0 and was never noted: record it NOW (transaction time) with the earlier valid time
    fw.ledger.record_policy("b" * 64, "v2", NEW, valid_from=t0 + 20)
    assert fw.ledger.policy_as_of(t0 + 50)["text"] == NEW                          # current knowledge
    assert fw.ledger.policy_as_of(t0 + 50, known_at=t0 + 30)["text"] == OLD        # what the ledger believed back then
    rows = fw.ledger._db.execute("SELECT valid_from, recorded_at FROM policy_versions ORDER BY id").fetchall()
    assert rows[1][0] < rows[1][1]                                                  # valid time precedes transaction time


def test_policy_records_are_append_only(tmp_path):
    import sqlite3

    import pytest
    fw = fw_with(tmp_path, Clock())
    fw.handle(act(amount=1, key="a"))
    c = sqlite3.connect(tmp_path / "l.db")
    with pytest.raises(sqlite3.DatabaseError):
        c.execute("UPDATE policy_versions SET text='forged'")
    with pytest.raises(sqlite3.DatabaseError):
        c.execute("DELETE FROM policy_versions")


class Stateful(FakeConnector):
    def execute(self, action, mode):
        return Result(True, output={"ok": True})


def test_state_captures_carry_valid_time_and_are_queryable_as_of(tmp_path):
    clk = Clock()
    fw = fw_with(tmp_path, clk, capture_state=True)
    fw.handle(Action("fake.pay", {"amount": 5, "order_id": "o1"}, "c", "s1"))
    t1 = clk.t
    clk.t += 500
    fw.handle(Action("fake.pay", {"amount": 7, "order_id": "o1"}, "c", "s2"))
    t2 = clk.t
    s = fw.ledger.state_as_of(t1 + 1)
    assert s["order_id=o1"]["valid_time"] == t1 and s["order_id=o1"]["state"]["response"]["ok"] is True
    assert fw.ledger.state_as_of(t2)["order_id=o1"]["valid_time"] == t2
    assert fw.ledger.state_as_of(t1 - 1) == {}
    # transaction time: ask what the ledger had recorded before the second capture
    assert fw.ledger.state_as_of(t2, known_at=t1 + 1)["order_id=o1"]["valid_time"] == t1


def test_cli_policy_at(tmp_path, capsys):
    clk = Clock()
    fw = fw_with(tmp_path, clk)
    fw.handle(act(amount=1, key="a"))
    t_old = clk.t
    clk.t += 60
    fw.policy = pol("v2", 10, NEW, "b" * 64)
    fw.handle(act(amount=1, key="b"))
    led = str(tmp_path / "l.db")
    assert main(["policy-at", "--ledger", led, "--at", str(t_old + 1)]) == 0
    out = capsys.readouterr().out
    assert "max_amount: 100" in out and "max_amount: 10\n" not in out
    assert main(["policy-at", "--ledger", led, "--sha", "b" * 64, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["text"] == NEW
    assert main(["policy-at", "--ledger", led, "--at", "2001-01-01T00:00:00Z"]) == 1
