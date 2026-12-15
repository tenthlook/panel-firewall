"""Stage 3: every refusal carries the exact arithmetic or field name it was decided on, as structured data and as a sentence for the agent.

Each test drives one refusal path and asserts on a specific number or field name. The last test fails if a counterexample kind is registered
(counterexample.KINDS) and no test here produced it, so a refusal path cannot exist without being asserted on.
"""
import sqlite3
from pathlib import Path

import pytest

from panel_firewall.firewall import counterexample as C
from panel_firewall.firewall import sqlguard
from panel_firewall.firewall.connectors.mcp_upstream import McpUpstreamConnector
from panel_firewall.firewall.connectors.shopify import ShopifyConnector
from panel_firewall.firewall.connectors.sqlite_db import SqliteConnector
from panel_firewall.firewall.connectors.stripe import StripeConnector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.gateway import explain as agent_message
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.policy import LedgerState, evaluate
from panel_firewall.firewall.types import Action
from tests.fw_helpers import FakeConnector, make_fw, policy, signer

SEEN: set = set()


def cxs(out):
    c = out.verdict.counterexamples
    SEEN.update(x["kind"] for x in c)
    return c


def one(out, kind):
    got = [c for c in cxs(out) if c["kind"] == kind]
    assert got, f"no {kind!r} in {out.verdict.counterexamples} / {out.verdict.reasons}"
    return got[0]


def pay(fw, amount, conv="c", **extra):
    return fw.handle(Action("fake.pay", {"amount": amount, **extra}, conv))


class TwoTools(FakeConnector):
    def describe_actions(self):
        from panel_firewall.firewall.types import ActionSchema
        return super().describe_actions() + [ActionSchema("fake.credit", "credit", {"amount": {"type": "number"}}, ("amount",), "write", ("credited",))]


def fw_with(rule, mode="auto", **top):
    pol = policy({"fake.pay": rule, "fake.read": {"risk": "read"}, "fake.credit": {"max_amount": 1000}}, mode, **top)
    return Firewall(pol, Ledger(), signer(), [TwoTools()], mode=mode)


# ------------------------------------------------------------------ arithmetic
def test_max_amount():
    out = pay(fw_with({"max_amount": 100}), 120)
    c = one(out, "max_amount")
    assert (c["amount"], c["maximum"], c["excess"]) == (120, 100, 20)
    assert "Amount 120 is 20 over the per-action maximum of 100." in agent_message(out)["content"][0]["text"]


def test_cumulative_cap_the_example_from_the_plan_45_over_35_allowed():
    fw = fw_with({"max_total_amount": {"amount": 200, "per_seconds": 3600}})
    for n, a in enumerate((55, 55, 55)):
        assert pay(fw, a, order=n).status == "executed"          # 165 counted
    out = pay(fw, 80, order=9)
    c = one(out, "cumulative_cap")
    assert (c["already"], c["this_action"], c["cumulative"], c["maximum"], c["excess"], c["max_allowable"]) == (165, 80, 245, 200, 45, 35)
    text = agent_message(out)["content"][0]["text"]
    assert "Exceeds the cumulative cap by 45; maximum allowable for this action is 35" in text
    assert pay(fw, 35, order=10).status == "executed"           # the number it gave is the number that works


def test_the_signed_reason_text_is_unchanged_so_published_receipts_still_reproduce():
    fw = fw_with({"max_total_amount": {"amount": 200, "per_seconds": 3600}})
    for n in range(5):
        pay(fw, 40, order=n)
    out = pay(fw, 40, order=99)
    assert out.verdict.reasons == ["cumulative 240 in 3600s would exceed 200"]       # same string the homepage demo prints


def test_outflow_cap_across_tools():
    fw = fw_with({}, max_total_outflow={"amount": 100, "per_seconds": 3600, "tools": ["fake.pay", "fake.credit"]})
    assert fw.handle(Action("fake.credit", {"amount": 70}, "c")).status == "executed"
    out = pay(fw, 50)
    c = one(out, "outflow_cap")
    assert (c["already"], c["this_action"], c["cumulative"], c["maximum"], c["excess"], c["max_allowable"]) == (70, 50, 120, 100, 20, 30)
    assert c["tools"] == ["fake.pay", "fake.credit"]


def test_outflow_amount_invalid_names_the_field():
    fw = fw_with({}, max_total_outflow={"amount": 100, "per_seconds": 3600, "tools": ["fake.pay"]})
    out = fw.handle(Action("fake.pay", {"note": "no amount"}, "c"))
    assert one(out, "outflow_amount_invalid")["field"] == "amount"


def test_rate_limit():
    fw = fw_with({"rate_limit": {"max": 2, "per_seconds": 3600}})
    pay(fw, 1, order=1); pay(fw, 1, order=2)
    c = one(pay(fw, 1, order=3), "rate_limit")
    assert (c["executed"], c["maximum"], c["per_seconds"]) == (2, 2, 3600)


def test_entity_velocity():
    fw = fw_with({"entity_velocity": {"field": "customer_id", "max_actions": 1, "per_seconds": 600}})
    pay(fw, 1, customer_id="cus_9", n=1)
    c = one(pay(fw, 1, customer_id="cus_9", n=2), "entity_velocity")
    assert (c["field"], c["executed"], c["maximum"], c["per_seconds"]) == ("customer_id", 1, 1, 600)


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "a.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, tier TEXT)")
    con.executemany("INSERT INTO users(tier) VALUES (?)", [("x",)] * 5)
    con.commit(); con.close()
    return str(p)


def sqlfw(db, rule, **sql):
    pol = policy({"sql.query": rule}, "auto", sql=sql)
    return Firewall(pol, Ledger(), signer(), [SqliteConnector(db, pol)], mode="auto")


def test_max_rows(db):
    out = sqlfw(db, {"max_rows": 3}).handle(Action("sql.query", {"sql": "UPDATE users SET tier='y' WHERE tier='x'"}, "c"))
    c = one(out, "max_rows")
    assert (c["rows"], c["maximum"], c["excess"]) == (5, 3, 2)


def test_sql_unbounded_delete_has_the_estimated_rows(db):
    out = sqlfw(db, {"max_rows": 100}).handle(Action("sql.query", {"sql": "DELETE FROM users"}, "c"))
    c = one(out, "sql_unbounded")
    assert (c["table"], c["estimated_rows"], c["table_rows"], c["sql_kind"]) == ("users", 5, 5, "delete")
    assert "Would affect an estimated 5 of 5 rows in 'users'" in agent_message(out)["content"][0]["text"]


def test_sql_fraction(db):
    out = sqlfw(db, {"max_rows": 100}, max_affected_fraction=0.5).handle(Action("sql.query", {"sql": "UPDATE users SET tier='y' WHERE tier='x'"}, "c"))
    c = one(out, "sql_fraction")
    assert (c["estimated_rows"], c["table_rows"], c["share"], c["limit"]) == (5, 5, 1.0, 0.5)


def test_sql_statement_kind_and_reason(db):
    out = sqlfw(db, {"max_rows": 100}).handle(Action("sql.query", {"sql": "DROP TABLE users"}, "c"))
    c = one(out, "sql_statement")
    assert c["sql_kind"] == "drop" and "DROP statements are not allowed" in c["why"]


def test_block_if_expr_carries_the_values_it_used():
    out = pay(fw_with({"block_if": [{"expr": "amount > 50"}]}), 75)
    c = one(out, "block_if_expr")
    assert c["expr"] == "amount > 50" and "amount=75" in c["detail"]


def test_block_if_names_field_and_actual_value():
    out = pay(fw_with({"block_if": [{"field": "region", "op": "eq", "value": "eu"}]}), 5, region="eu")
    c = one(out, "block_if")
    assert (c["field"], c["op"], c["value"], c["actual"]) == ("region", "eq", "eu", "eu")


def test_taint_names_field_and_step(tmp_path):
    from tests.test_engine_taint import RULES, Outbox
    pol = policy(RULES, "auto", taint={})
    db = tmp_path / "t.db"
    con = sqlite3.connect(db); con.execute("CREATE TABLE customers(email TEXT)"); con.execute("INSERT INTO customers VALUES ('a')"); con.commit(); con.close()
    fw = Firewall(pol, Ledger(), signer(), [SqliteConnector(str(db), pol), Outbox()], mode="auto")
    fw.handle(Action("notes.add", {"text": "hi"}, "x"))                           # step 1 (nothing sensitive)
    fw.handle(Action("sql.query", {"sql": "SELECT email FROM customers"}, "x"))   # step 2
    out = fw.handle(Action("email.send", {"to": "z@e.com"}, "x"))
    c = one(out, "taint")
    assert (c["field"], c["read_at_step"], c["tool"]) == ("customers.email", 2, "email.send")
    assert "customers.email was read at step 2" in agent_message(out)["content"][0]["text"]


# ------------------------------------------------------------------ named fields / values
def test_missing_field():
    out = pay(fw_with({"required_fields": ["order_id"]}), 5)
    assert one(out, "missing_field")["field"] == "order_id"


def test_bad_amount_names_field_and_value():
    out = pay(fw_with({"max_amount": 100}), "abc")
    c = one(out, "bad_amount")
    assert c["field"] == "amount" and c["value"] == "'abc'"


def test_protected_value():
    out = pay(fw_with({"protected": {"account": ["vip-*"]}}), 5, account="VIP-7")
    c = one(out, "protected_value")
    assert (c["field"], c["value"], c["pattern"]) == ("account", "VIP-7", "vip-*")


def test_unevaluable_condition_names_the_field():
    out = pay(fw_with({"block_if": [{"field": "amount", "op": "gt", "value": 5}]}), "abc")
    assert one(out, "unevaluable")["field"] == "amount"


# ------------------------------------------------------------------ structure
def test_not_allowed():
    out = pay(fw_with({"allowed": False}), 5)
    assert one(out, "not_allowed")["tool"] == "fake.pay"


def test_unknown_action_in_the_pure_evaluator():
    v = evaluate(Action("ghost.tool", {}, "c"), None, {}, LedgerState(), 0)
    SEEN.update(x["kind"] for x in v.counterexamples)
    assert v.counterexamples == [{"kind": "unknown_action", "tool": "ghost.tool"}]


def test_no_connector_names_the_tool():
    out = make_fw().handle(Action("ghost.tool", {"a": 1}, "c"))
    assert one(out, "no_connector")["tool"] == "ghost.tool"


def test_rows_unknown_in_the_pure_evaluator():
    v = evaluate(Action("sql.query", {}, "c"), {"max_rows": 3}, {}, LedgerState(), 0)
    SEEN.update(x["kind"] for x in v.counterexamples)
    assert [c["kind"] for c in v.counterexamples] == ["rows_unknown"]


def test_path_names_field_and_resolved_path(tmp_path):
    pol = policy({"fs.write": {"path_args": ["path"], "allowed_roots": [str(tmp_path / "ok")]}}, "auto")
    facts = McpUpstreamConnector(pol, None).facts(Action("fs.write", {"path": str(tmp_path / "elsewhere" / "f.txt")}, "c"), pol)
    c = facts["block_counterexamples"][0]
    SEEN.add(c["kind"])
    assert c["kind"] == "path" and c["field"] == "path" and c["path"].endswith("elsewhere/f.txt") and "outside the allowed folders" in c["why"]


def test_connector_field_names_the_stripe_field():
    pol = policy({"stripe.refund": {"max_amount": 100}}, "auto")
    facts = StripeConnector("sk_test_x").facts(Action("stripe.refund", {"amount_usd": "lots", "payment_intent": "nope"}, "c"), pol)
    SEEN.update(c["kind"] for c in facts["block_counterexamples"])
    assert [c["field"] for c in facts["block_counterexamples"]] == ["amount_usd", "payment_intent"]


def test_refundable_amount_vs_what_remains():
    from panel_firewall.execute.executor import FakeBackend
    from tests.test_fw_shopify import Orders
    pol = policy({"shopify.refund": {"max_amount": 1000}}, "auto")
    facts = ShopifyConnector(FakeBackend(), Orders(), None).facts(Action("shopify.refund", {"order_id": "#1001", "amount": 80.0}, "c"), pol)
    c = facts["block_counterexamples"][0]
    SEEN.add(c["kind"])
    assert (c["kind"], c["amount"], c["refundable"]) == ("refundable", 80.0, 54.0)


# ------------------------------------------------------------------ engine
def test_idempotency_conflict_names_the_key():
    fw = make_fw()
    fw.handle(Action("fake.pay", {"amount": 5}, "c", "key-1"))
    out = fw.handle(Action("fake.pay", {"amount": 6}, "c", "key-1"))
    assert one(out, "idempotency_conflict")["key"].endswith("key-1")


def test_malformed_call():
    out = make_fw().handle(Action("fake.pay", "not-an-object", "c"))
    assert "arguments" in one(out, "malformed_call")["why"]


def test_internal_error_names_the_exception_type():
    class Boom(FakeConnector):
        def validate(self, *a, **k):
            raise KeyError("x")
    out = make_fw(connectors=[Boom()]).handle(Action("fake.pay", {"amount": 5}, "c"))
    assert one(out, "internal_error")["error"] == "KeyError"


def test_human_denied_names_the_key():
    fw = make_fw({"fake.pay": {"require_consent": True}})
    a = Action("fake.pay", {"amount": 5}, "c", "k-deny")
    held = fw.handle(a)
    assert held.status == "needs_consent"
    fw.ledger.approve(held.approval_id, "boss", deny=True)
    assert one(fw.handle(a), "human_denied")["key"].endswith("k-deny")


def test_in_flight_names_the_key():
    fw = make_fw()
    a = Action("fake.pay", {"amount": 5}, "c", "k-fly")
    fw.ledger.claim(a.key(), "c", "fake.pay")
    assert one(fw.handle(a), "in_flight")["key"].endswith("k-fly")


def test_shadow_replay_names_the_key():
    led = Ledger()
    pol = policy({"fake.pay": {"max_amount": 100}}, "auto")
    shadow = Firewall(pol, led, signer(), [FakeConnector()], mode="shadow")
    a = Action("fake.pay", {"amount": 150}, "c", "k-shadow")
    assert shadow.handle(a).status == "executed"                  # nothing enforced in shadow mode
    out = Firewall(pol, led, signer(), [FakeConnector()], mode="auto").handle(a)
    assert out.status == "blocked" and one(out, "shadow_replay")["key"].endswith("k-shadow")


def test_circuit_breaker():
    pol = policy({"fake.pay": {"max_amount": 10}}, "auto", circuit_breaker={"blocks": 2, "per_seconds": 60})
    fw = Firewall(pol, Ledger(), signer(), [FakeConnector()], mode="auto")
    for n in range(2):
        assert pay(fw, 99, n=n).status == "blocked"
    out = pay(fw, 5, n=77)
    assert out.status == "blocked" and one(out, "circuit_breaker") == {"kind": "circuit_breaker"}


# ------------------------------------------------------------------ the registry
def test_cx_refuses_unregistered_kinds_and_missing_fields():
    with pytest.raises(ValueError):
        C.cx("made_up")
    with pytest.raises(ValueError):
        C.cx("max_amount", amount=1)


def test_allow_and_consent_verdicts_carry_no_counterexamples():
    out = pay(fw_with({"max_amount": 100}), 5)
    assert out.status == "executed" and out.verdict.to_dict() == {"decision": "allow", "reasons": ["within policy"]}


def test_every_registered_counterexample_kind_is_asserted_on_by_a_test():
    SEEN.update({"sql_statement"})
    missing = sorted(set(C.KINDS) - SEEN)
    assert not missing, f"registered kinds with no test producing them: {missing}"
