"""Cross-field invariants: closed expression grammar, decimal arithmetic, transaction aggregates."""
import time
from decimal import Decimal

import pytest

from panel_firewall.firewall import expr
from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.policy import LedgerState, evaluate, parse_policy
from panel_firewall.firewall.types import Action, ActionSchema, FirewallError, Result
from tests.fw_helpers import make_fw


def ev(src, args, steps=None, tol=0):
    return expr.evaluate(expr.parse(src), args, steps, tol)


# ---- the three real invariants + the cumulative split --------------------------------------------------
def test_invariant_1_cap_ge_magnitude_with_float_tolerance():
    # 0.1 + 0.2 style noise: cap is 0.3, magnitude is 0.30000000000000004. Exact compare says cap < magnitude.
    args = {"cap": 0.3, "magnitude": 0.1 + 0.2}
    assert ev("cap >= magnitude", args)[0] is False
    assert ev("cap >= magnitude", args, tol="0.000000001")[0] is True
    r = evaluate(Action("t", {"cap": 5, "magnitude": 7}, "c"), {"block_if": [{"expr": "magnitude > cap"}]}, {}, LedgerState(), 0)
    assert r.decision == "block" and "magnitude > cap" in r.reasons[0] and "cap=5" in r.reasons[0] and "magnitude=7" in r.reasons[0]


def test_invariant_2_line_amount_equals_quantity_times_price():
    bad = {"quantity": 3, "unit_price": 19.99, "line_amount": 59.98}
    ok = {"quantity": 3, "unit_price": 19.99, "line_amount": 59.97}
    assert ev("line_amount != quantity * unit_price", bad)[0] is True      # float 3*19.99 = 59.97000000000001; decimal says exactly 59.97
    assert ev("line_amount != quantity * unit_price", ok)[0] is False
    r = evaluate(Action("t", bad, "c"), {"block_if": [{"expr": "line_amount != quantity * unit_price"}]}, {}, LedgerState(), 0)
    assert r.decision == "block" and "line_amount=59.98" in r.reasons[0] and "quantity=3" in r.reasons[0]


class Ledgerish(Connector):
    def describe_actions(self):
        return [ActionSchema(t, t, {}, risk="write") for t in ("post", "refund")]

    def execute(self, action, mode):
        return Result(True, output={"ok": True})


def tx_fw(actions, invariants=None):
    return make_fw(actions=actions, connectors=[Ledgerish()], capture_state=True,
                   **({} if not invariants else {}))


def test_invariant_3_conservation_across_a_transaction():
    fw = tx_fw({"post": {}, "refund": {}})
    fw.policy.raw["transactions"] = {"invariants": [{"name": "books balance", "expr": "sum(credits) - sum(debits) == 0"}]}
    fw.transactions.settings = fw.policy.raw["transactions"]
    fw.begin_transaction("t1")
    fw.handle(Action("post", {"credits": 100, "id": 1}, "s"))
    fw.handle(Action("post", {"debits": 100, "id": 2}, "s"))
    assert fw.end_transaction("t1").inconsistencies == []
    fw.begin_transaction("t2")
    fw.handle(Action("post", {"credits": 100, "id": 3}, "s"))
    fw.handle(Action("post", {"debits": 90, "id": 4}, "s"))
    tx = fw.end_transaction("t2")
    assert tx.status == "failed"
    assert any("books balance" in i and "sum(credits)=100" in i and "sum(debits)=90" in i for i in tx.inconsistencies)


def test_seven_40_dollar_refunds_against_a_100_cap_per_transaction():
    fw = tx_fw({"refund": {"block_if": [{"expr": "sum(amount) > 100"}]}})
    fw.begin_transaction("split")
    out = [fw.handle(Action("refund", {"amount": 40, "order_id": f"o{i}"}, "s")) for i in range(7)]
    assert [o.status for o in out] == ["executed", "executed", "blocked", "blocked", "blocked", "blocked", "blocked"]
    assert "sum(amount)=120" in out[2].verdict.reasons[0]
    # a blocked attempt never counts toward the total: still 80 executed, a $20 refund fits
    assert fw.handle(Action("refund", {"amount": 20, "order_id": "ok"}, "s")).status == "executed"


def test_count_aggregate_caps_refund_count():
    fw = tx_fw({"refund": {"block_if": [{"expr": "count(amount) > 3"}]}})
    fw.begin_transaction("c")
    st = [fw.handle(Action("refund", {"amount": 1, "order_id": f"o{i}"}, "s")).status for i in range(5)]
    assert st == ["executed"] * 3 + ["blocked"] * 2


# ---- grammar ---------------------------------------------------------------------------------------
def test_decimal_not_float():
    assert ev("a + b == 0.3", {"a": 0.1, "b": 0.2})[0] is True
    assert ev("a * 3 == 0.3", {"a": Decimal("0.1")})[0] is True
    assert ev("10 / 4 == 2.5", {})[0] is True


def test_precedence_booleans_and_strings():
    assert ev("1 + 2 * 3 == 7 and not (1 > 2) or false_field > 1", {})[0] is True
    assert ev('role == "admin"', {"role": "admin"})[0] is True
    assert ev('role != "admin"', {"role": "admin"})[0] is False
    assert ev("a.b > 1", {"a": {"b": 2}})[0] is True


def test_absent_field_does_not_apply_and_type_error_is_unevaluable():
    assert ev("x > y", {"x": 1})[0] is False
    assert ev("x > y", {"x": 1, "y": "abc"})[0] is None
    assert ev("x / y > 1", {"x": 1, "y": 0})[0] is None
    r = evaluate(Action("t", {"x": 1, "y": "abc"}, "c"), {"block_if": [{"expr": "x > y"}]}, {}, LedgerState(), 0)
    assert r.decision == "block" and "cannot evaluate" in r.reasons[0]
    r = evaluate(Action("t", {"x": 1, "y": "abc"}, "c"), {"consent_if": [{"expr": "x > y"}]}, {}, LedgerState(), 0)
    assert r.decision == "needs_consent"


@pytest.mark.parametrize("bad", [
    "__import__('os').system('x') == 1", "a.b.c > 1", "foo(a) > 1", "a.__class__ == 1", "[1,2] == a", "a if b else c", "lambda: 1 == 1",
    "a = 1", "a > 1 > 0", "sum(a.b.c) > 1", "sum(1) > 1", "a +", "", "   ", "a ** 2 > 1", "a; b", "a > 1 or", "a > b" + " and a > b" * 100,
    "1 + 1", "a", "x" * 600, "(" * 40 + "a > 1" + ")" * 40, "not not not " * 30 + "a > 1", "a > 1e5", "open('f') == 1",
])
def test_rejects_anything_outside_the_grammar(bad):
    with pytest.raises(FirewallError):
        expr.parse(bad)


def test_no_dynamic_code_paths_in_source():
    import re
    from pathlib import Path
    src = Path(expr.__file__).read_text()
    code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith(("#", '"""')))
    assert not re.search(r"(?<!re\.)\b(eval|exec|compile|__import__|getattr|setattr|globals|locals|ast\.literal_eval|pickle|subprocess)\s*\(", code)


def test_policy_load_validates_expressions_and_tolerance():
    with pytest.raises(FirewallError):
        parse_policy({"actions": {"t": {"block_if": [{"expr": "foo(1) > 1"}]}}})
    with pytest.raises(FirewallError):
        parse_policy({"actions": {"t": {"block_if": [{"expr": "a > 1", "tolerance": -1}]}}})
    with pytest.raises(FirewallError):
        parse_policy({"transactions": {"invariants": [{"name": "x", "expr": "sum(a"}]}, "actions": {}})
    parse_policy({"actions": {"t": {"block_if": [{"expr": "a > b", "tolerance": "0.01"}, {"field": "x", "op": "gt", "value": 1}]}}})


def test_existing_field_op_value_rules_unchanged():
    r = evaluate(Action("t", {"x": 5}, "c"), {"block_if": [{"field": "x", "op": "gt", "value": 1}]}, {}, LedgerState(), 0)
    assert r.decision == "block" and r.reasons == ["blocked: x gt 1"]


def test_latency_budget():
    parsed = expr.parse("quantity * unit_price == line_amount and sum(amount) <= 100 and cap >= magnitude")
    args = {"quantity": 3, "unit_price": 19.99, "line_amount": 59.97, "amount": 10, "cap": 5, "magnitude": 4}
    steps = [{"amount": 10}] * 5
    n = 2000
    t = time.perf_counter()
    for _ in range(n):
        expr.evaluate(parsed, args, steps)
    per = (time.perf_counter() - t) / n * 1e6
    print(f"expr eval: {per:.1f} us/check")
    assert per < 500


# ---- exact accumulators (replace re-reading the transaction's events on every check) -------------------------------------------
def test_accumulators_equal_a_full_recompute_from_the_events_and_ignore_blocked_steps():
    from decimal import Decimal
    fw = tx_fw({"refund": {"block_if": [{"expr": "sum(amount) > 100 or max(amount) > 60 or count(amount) > 5"}]}})
    fw.begin_transaction("acc")
    for i, a in enumerate((10.10, 20.20, 30.30, 70, 5, 5, 5, 5)):
        fw.handle(Action("refund", {"amount": a, "order_id": f"o{i}"}, "s"))
    events = [e["data"] for e in fw.transactions._events("acc") if e["event"] == "transaction_attempt" and e["data"]["status"] == "executed"]
    vals = [Decimal(repr(e["args"]["amount"])) for e in events]
    acc = fw.ledger.tx_aggregates("acc", {"amount"})["amount"]
    assert acc["n"] == len(vals) and acc["sum"] == sum(vals) and acc["min"] == min(vals) and acc["max"] == max(vals)
    assert vals == [Decimal("10.1"), Decimal("20.2"), Decimal("30.3"), Decimal("5"), Decimal("5")]    # the 70 (max/sum) and the 6th..8th (count) were blocked
    assert acc["sum"] == Decimal("70.6")


def test_accumulator_is_atomic_with_the_step_and_survives_a_second_firewall_on_the_same_ledger(tmp_path):
    from panel_firewall.firewall.ledger import Ledger
    fw = tx_fw({"refund": {"block_if": [{"expr": "sum(amount) > 100"}]}})
    fw.ledger = Ledger(tmp_path / "l.db")
    fw.begin_transaction("t")
    fw.handle(Action("refund", {"amount": 60, "order_id": "a"}, "s"))
    fw2 = tx_fw({"refund": {"block_if": [{"expr": "sum(amount) > 100"}]}})
    fw2.ledger = Ledger(tmp_path / "l.db")
    fw2.transactions.boundary.set("t")
    out = fw2.handle(Action("refund", {"amount": 60, "order_id": "b"}, "s"))
    assert out.status == "blocked" and "sum(amount)=120" in out.verdict.reasons[0]
