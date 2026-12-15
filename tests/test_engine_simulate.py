"""Stage 4: world.simulate(plan): fork the live state, run the real decision path, report which step trips which invariant, discard the fork.
Nothing in it may write to the real ledger, the real receipt chain, or any connector."""
import asyncio
import hashlib
import sqlite3

import pytest

from panel_firewall.firewall.connectors.sqlite_db import SqliteConnector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.gateway import Gateway
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.types import Action, FirewallError
from panel_firewall.firewall.world import World
from tests.fw_helpers import FakeConnector, policy, signer

CAP = {"fake.pay": {"max_total_amount": {"amount": 200, "per_seconds": 3600}}}


def digest(led):
    """Every row of every table, in order: if this is equal before and after, the ledger did not change."""
    return hashlib.sha256("\n".join(led._db.iterdump()).encode()).hexdigest()


def build(ledger=None, rules=None, **top):
    conn = FakeConnector()
    fw = Firewall(policy(rules or CAP, "auto", **top), ledger or Ledger(), signer(), [conn], mode="auto")
    return fw, conn


def refunds(n, amount=40):
    return [{"tool": "fake.pay", "args": {"amount": amount, "order_id": f"o{i}"}} for i in range(1, n + 1)]


# ------------------------------------------------------------------ the gate
def test_gate_eight_refunds_step_6_breaches_and_the_real_ledger_is_byte_identical():
    fw, conn = build()
    before = digest(fw.ledger)
    rep = fw.world.simulate(refunds(8))
    assert [s["would"] for s in rep["steps"]] == ["allow"] * 5 + ["block"] * 3
    fb = rep["first_breach"]
    assert (fb["step"], fb["rule"], fb["cumulative"], fb["already"], fb["maximum"], fb["excess"], fb["max_allowable"]) == (6, "cumulative_cap", 240, 200, 200, 40, 0)
    assert "Exceeds the cumulative cap by 40; maximum allowable for this action is 0" in rep["steps"][5]["explanation"][0]
    assert digest(fw.ledger) == before                       # the real ledger: identical, row for row
    assert conn.calls == []                                  # no connector was executed


def test_gate_real_state_is_unaffected_so_the_real_run_still_admits_exactly_five_of_eight():
    fw, conn = build()
    fw.world.simulate(refunds(8))
    fw.world.simulate(refunds(8))                            # and again: simulating spends nothing
    out = [fw.handle(Action(s["tool"], s["args"], "agent")).status for s in refunds(8)]
    assert out == ["executed"] * 5 + ["blocked"] * 3 and len(conn.calls) == 5


def test_file_backed_ledger_is_byte_identical_too(tmp_path):
    path = tmp_path / "l.db"
    fw, _ = build(Ledger(str(path)))
    fw.handle(Action("fake.pay", {"amount": 40, "order_id": "real"}, "agent"))
    snap = lambda: (digest(fw.ledger), path.read_bytes())          # noqa: E731
    before = snap()
    fw.world.simulate(refunds(8))
    assert snap() == before


# ------------------------------------------------------------------ it is the real decision path, on real state
def test_it_judges_against_what_has_really_happened_so_far():
    fw, _ = build()
    for s in refunds(3):
        assert fw.handle(Action(s["tool"], s["args"], "agent")).status == "executed"          # 120 really spent
    rep = fw.world.simulate([{"tool": "fake.pay", "args": {"amount": 40, "order_id": f"n{i}"}} for i in range(3)])
    assert [s["would"] for s in rep["steps"]] == ["allow", "allow", "block"]
    assert (rep["first_breach"]["step"], rep["first_breach"]["already"], rep["first_breach"]["cumulative"]) == (3, 200, 240)


def test_the_max_allowable_number_in_the_report_is_one_that_actually_works():
    fw, _ = build()
    rep = fw.world.simulate([{"tool": "fake.pay", "args": {"amount": 150, "order_id": "a"}}, {"tool": "fake.pay", "args": {"amount": 80, "order_id": "b"}}])
    room = rep["first_breach"]["max_allowable"]
    assert room == 50
    ok = fw.world.simulate([{"tool": "fake.pay", "args": {"amount": 150, "order_id": "a"}}, {"tool": "fake.pay", "args": {"amount": room, "order_id": "b"}}])
    assert ok["ok"] and ok["first_breach"] is None


def test_a_report_with_no_problem_says_so():
    fw, _ = build()
    rep = fw.world.simulate(refunds(2))
    assert rep["ok"] and rep["breaches"] == [] and all(s["reasons"] == [] for s in rep["steps"])


def test_simulating_the_same_plan_twice_gives_the_same_answer():
    fw, _ = build()
    a, b = fw.world.simulate(refunds(8)), fw.world.simulate(refunds(8))
    assert a == b


def test_every_breach_in_a_plan_is_reported_not_only_the_first():
    fw, _ = build(rules={"fake.pay": {"max_total_amount": {"amount": 100, "per_seconds": 3600}, "max_amount": 90}})
    rep = fw.world.simulate([{"tool": "fake.pay", "args": {"amount": 95, "order_id": "x"}}, {"tool": "fake.pay", "args": {"amount": 60, "order_id": "y"}},
                             {"tool": "fake.pay", "args": {"amount": 60, "order_id": "z"}}])
    rules = [(b["step"], b["rule"]) for b in rep["breaches"]]
    assert (1, "max_amount") in rules and (3, "cumulative_cap") in rules


def test_a_held_step_is_reported_as_a_hold_and_costs_nothing():
    fw, conn = build(rules={"fake.pay": {"consent_over_amount": 50, "max_total_amount": {"amount": 200, "per_seconds": 3600}}})
    rep = fw.world.simulate([{"tool": "fake.pay", "args": {"amount": 120, "order_id": "big"}}, {"tool": "fake.pay", "args": {"amount": 40, "order_id": "s"}}])
    assert [s["would"] for s in rep["steps"]] == ["hold", "allow"] and not rep["ok"]
    assert fw.ledger.pending() == [] and conn.calls == []              # no hold was created in the real ledger


def test_no_receipt_is_written_to_the_real_chain():
    fw, _ = build()
    fw.handle(Action("fake.pay", {"amount": 40, "order_id": "r"}, "agent"))
    n = fw.ledger._db.execute("SELECT COUNT(*) FROM events WHERE event='receipt'").fetchone()[0]
    fw.world.simulate(refunds(8))
    assert fw.ledger._db.execute("SELECT COUNT(*) FROM events WHERE event='receipt'").fetchone()[0] == n


def test_a_connector_that_would_fail_if_executed_is_never_executed():
    class Tripwire(FakeConnector):
        def execute(self, action, mode):
            raise AssertionError("simulate executed a connector")
    fw = Firewall(policy(CAP, "auto"), Ledger(), signer(), [Tripwire()], mode="auto")
    assert fw.world.simulate(refunds(8))["first_breach"]["step"] == 6


def test_the_circuit_breaker_does_not_hide_later_breaches():
    pol = policy({"fake.pay": {"max_amount": 10}}, "auto", circuit_breaker={"blocks": 1, "per_seconds": 60})
    fw = Firewall(pol, Ledger(), signer(), [FakeConnector()], mode="auto")
    rep = fw.world.simulate([{"tool": "fake.pay", "args": {"amount": 99, "order_id": str(i)}} for i in range(3)])
    assert [b["rule"] for b in rep["breaches"]] == ["max_amount"] * 3      # not "circuit_breaker" from step 2 on
    assert fw.handle(Action("fake.pay", {"amount": 5, "order_id": "ok"}, "agent")).status == "executed"     # and the real breaker never tripped


# ------------------------------------------------------------------ taint, simulated
@pytest.fixture
def taint_world(tmp_path):
    from tests.test_engine_taint import RULES, Outbox
    db = tmp_path / "t.db"
    con = sqlite3.connect(db); con.execute("CREATE TABLE customers(id INTEGER PRIMARY KEY, email TEXT)"); con.commit(); con.close()
    pol = policy(RULES, "auto", taint={})
    out = Outbox()
    return Firewall(pol, Ledger(), signer(), [SqliteConnector(str(db), pol), out], mode="auto"), out


def test_simulated_read_then_send_names_the_field_and_the_step(taint_world):
    fw, out = taint_world
    rep = fw.world.simulate([{"tool": "sql.query", "args": {"sql": "SELECT email FROM customers"}}, {"tool": "email.send", "args": {"to": "a@b.c"}}])
    fb = rep["first_breach"]
    assert (fb["step"], fb["rule"], fb["field"], fb["read_at_step"]) == (2, "taint", "customers.email", 1)
    assert out.sent == []


def test_taint_from_a_real_earlier_read_carries_into_the_simulation(taint_world):
    fw, _ = taint_world
    assert fw.handle(Action("sql.query", {"sql": "SELECT email FROM customers"}, "agent")).status == "executed"
    rep = fw.world.simulate([{"tool": "email.send", "args": {"to": "a@b.c"}}], conversation_id="agent")
    assert rep["first_breach"]["rule"] == "taint"
    assert fw.world.simulate([{"tool": "email.send", "args": {"to": "a@b.c"}}], conversation_id="someone-else")["ok"]     # another trajectory: fine


def test_a_read_step_can_declare_what_it_would_return(taint_world):
    fw, _ = taint_world
    rep = fw.world.simulate([{"tool": "crm.lookup", "args": {"id": 1}, "returns": {"customer": {"email": "x"}}}, {"tool": "http.post", "args": {"url": "u"}}])
    assert rep["first_breach"]["field"] == "email"


# ------------------------------------------------------------------ plan validation and the agent-facing tool
@pytest.mark.parametrize("bad", [None, [], "x", [{"tool": 1}], [{"tool": "a", "args": 5}], [{"tool": "a"}] * 201])
def test_bad_plans_are_refused_before_anything_runs(bad):
    fw, _ = build()
    before = digest(fw.ledger)
    with pytest.raises(FirewallError):
        World(fw).simulate(bad)
    assert digest(fw.ledger) == before


def test_the_tool_is_off_unless_the_policy_turns_it_on():
    fw, conn = build()
    gw = Gateway(fw, [], native=[conn])
    assert "world_simulate" not in [t["name"] for t in asyncio.run(gw._all_tools())]
    r = asyncio.run(gw._tools_call_inner({"params": {"name": "world_simulate", "arguments": {"plan": refunds(2)}}}))
    assert r["isError"]                                                   # an unknown tool: refused like any other


def test_the_gateway_lists_the_tool_and_answers_it_without_executing(tmp_path):
    fw, conn = build(world={"simulate": True})
    gw = Gateway(fw, [], native=[conn])
    names = [t["name"] for t in asyncio.run(gw._all_tools())]
    assert "world_simulate" in names
    before = digest(fw.ledger)
    r = asyncio.run(gw._tools_call_inner({"params": {"name": "world_simulate", "arguments": {"plan": refunds(8)}}}))
    text = r["content"][0]["text"]
    assert not r["isError"] and text.startswith("SIMULATION ONLY. Nothing was executed or recorded.")
    assert "step 6 fake.pay: BLOCK" in text and "Exceeds the cumulative cap by 40" in text and "First problem: step 6 (cumulative_cap)." in text
    assert r["structuredContent"]["first_breach"]["step"] == 6
    assert digest(fw.ledger) == before and conn.calls == []


def test_the_gateway_reports_a_bad_plan_as_an_error_result():
    fw, conn = build(world={"simulate": True})
    gw = Gateway(fw, [], native=[conn])
    r = asyncio.run(gw._tools_call_inner({"params": {"name": "world_simulate", "arguments": {"plan": "nope"}}}))
    assert r["isError"] and "plan must be a non-empty list" in r["content"][0]["text"]
