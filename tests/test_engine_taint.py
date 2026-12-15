"""Stage 2: cross-step taint. Read a sensitive field, then an external send in the SAME trajectory is refused; a different trajectory is allowed."""
import sqlite3
import threading

import pytest

from panel_firewall.firewall import taint
from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.connectors.sqlite_db import SqliteConnector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.types import Action, ActionSchema, FirewallError, Result
from tests.fw_helpers import policy, signer


class Outbox(Connector):
    """email.send, http.post, file.write (external), and crm.lookup (a read that returns a customer record)."""
    name = "outbox"

    def __init__(self):
        self.sent = []

    def describe_actions(self):
        return [ActionSchema("email.send", "send", {}, (), "write"), ActionSchema("http.post", "post", {}, (), "write"),
                ActionSchema("file.write", "write", {}, (), "write"), ActionSchema("crm.lookup", "lookup", {}, (), "read"),
                ActionSchema("notes.add", "internal note", {}, (), "write")]

    def execute(self, action, mode):
        if action.tool == "crm.lookup":
            return Result(True, "r", {"customer": {"id": 7, "name": "A", "Phone": "555-0100"}})
        self.sent.append(action)
        return Result(True, f"id-{len(self.sent)}", {"ok": True})


RULES = {"sql.query": {"risk": "read", "sql_arg": "sql"}, "email.send": {}, "http.post": {}, "file.write": {}, "crm.lookup": {"risk": "read"}, "notes.add": {}}


@pytest.fixture
def world(tmp_path):
    p = tmp_path / "app.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE customers(id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    con.execute("CREATE TABLE products(id INTEGER PRIMARY KEY, title TEXT)")
    con.execute("INSERT INTO customers(name, email) VALUES ('a','a@x.test')")
    con.execute("INSERT INTO products(title) VALUES ('t')")
    con.commit(); con.close()

    def build(taint_cfg=None, mode="auto"):
        top = {} if taint_cfg is None else {"taint": taint_cfg}
        pol = policy(RULES, mode, **top)
        out = Outbox()
        return Firewall(pol, Ledger(), signer(), [SqliteConnector(str(p), pol), out], mode=mode), out
    return build


def sql(fw, q, conv):
    return fw.handle(Action("sql.query", {"sql": q}, conv))


def send(fw, tool="email.send", conv="c", **a):
    return fw.handle(Action(tool, {"to": "z@example.com", "body": "hi", **a}, conv))


# ------------------------------------------------------------------ the gate
def test_gate_read_then_send_is_refused_and_names_the_field(world):
    fw, out = world({})
    assert sql(fw, "SELECT id, name, email FROM customers", "traj-1").status == "executed"
    r = send(fw, conv="traj-1")
    assert r.status == "blocked"
    assert any("customers.email was read at step 1" in x for x in r.verdict.reasons), r.verdict.reasons
    assert out.sent == []


def test_gate_read_in_one_trajectory_does_not_taint_another(world):
    fw, out = world({})
    sql(fw, "SELECT email FROM customers", "traj-1")
    assert send(fw, conv="traj-2").status == "executed"          # a different conversation never read anything
    assert send(fw, conv="traj-1").status == "blocked"           # the tainted one stays blocked
    assert len(out.sent) == 1


def test_send_without_any_prior_read_is_allowed(world):
    fw, out = world({})
    assert send(fw).status == "executed"


def test_reading_a_non_sensitive_field_does_not_taint(world):
    fw, _ = world({})
    sql(fw, "SELECT id, name FROM customers", "c")
    sql(fw, "SELECT title FROM products", "c")
    assert send(fw, conv="c").status == "executed"


def test_select_star_taints_through_the_real_column_names(world):
    fw, _ = world({})
    sql(fw, "SELECT * FROM customers", "c")
    r = send(fw, conv="c")
    assert r.status == "blocked" and any("customers.email" in x for x in r.verdict.reasons)


def test_structured_output_keys_taint_case_insensitively(world):
    fw, _ = world({})
    assert fw.handle(Action("crm.lookup", {"id": 7}, "c")).status == "executed"           # output has a "Phone" key, nested
    r = send(fw, conv="c")
    assert r.status == "blocked" and any("Phone was read at step 1" in x for x in r.verdict.reasons)


@pytest.mark.parametrize("tool", ["email.send", "http.post", "file.write"])
def test_every_default_external_send_is_covered(world, tool):
    fw, out = world({})
    sql(fw, "SELECT email FROM customers", "c")
    assert send(fw, tool=tool, conv="c", path="/tmp/leak.txt").status == "blocked"


def test_internal_tools_are_not_sends(world):
    fw, _ = world({})
    sql(fw, "SELECT email FROM customers", "c")
    assert fw.handle(Action("notes.add", {"text": "x"}, "c")).status == "executed"


def test_file_write_inside_the_workspace_is_not_a_send(world, tmp_path):
    fw, _ = world({"workspace": [str(tmp_path / "work")]})
    sql(fw, "SELECT email FROM customers", "c")
    assert send(fw, tool="file.write", conv="c", path=str(tmp_path / "work" / "out.txt")).status == "executed"
    assert send(fw, tool="file.write", conv="c", path=str(tmp_path / "elsewhere.txt")).status == "blocked"
    assert send(fw, tool="file.write", conv="c", path=str(tmp_path / "work" / ".." / "elsewhere.txt")).status == "blocked"    # no `..` escape


def test_configurable_field_set(world):
    fw, _ = world({"sensitive_fields": ["title"]})
    sql(fw, "SELECT email FROM customers", "c")
    assert send(fw, conv="c").status == "executed"                    # email is not in this deployment's set
    sql(fw, "SELECT title FROM products", "c")
    assert send(fw, conv="c", body="a second, different message").status == "blocked"


def test_a_blocked_read_does_not_taint(world):
    fw, _ = world({})
    assert sql(fw, "DELETE FROM customers", "c").status == "blocked"      # never executed, nothing was read
    assert send(fw, conv="c").status == "executed"


def test_taint_is_off_unless_the_policy_asks_for_it(world):
    fw, _ = world(None)
    sql(fw, "SELECT email FROM customers", "c")
    assert send(fw, conv="c").status == "executed"


def test_taint_survives_a_new_firewall_on_the_same_ledger(world, tmp_path):
    p = tmp_path / "ledger.db"
    pol = policy(RULES, "auto", taint={})
    db = str(tmp_path / "app2.db")
    con = sqlite3.connect(db); con.execute("CREATE TABLE customers(email TEXT)"); con.execute("INSERT INTO customers VALUES ('a')"); con.commit(); con.close()
    out = Outbox()
    fw1 = Firewall(pol, Ledger(str(p)), signer(), [SqliteConnector(db, pol), out], mode="auto")
    sql(fw1, "SELECT email FROM customers", "c")
    fw2 = Firewall(pol, Ledger(str(p)), signer(), [SqliteConnector(db, pol), out], mode="auto")       # a restart
    assert send(fw2, conv="c").status == "blocked"


def test_the_taint_record_lives_in_the_spend_ledger_table(world):
    fw, _ = world({})
    sql(fw, "SELECT email FROM customers", "c")
    rows = fw.ledger._db.execute("SELECT txid, field, n, min FROM tx_accumulators WHERE txid LIKE 'taint:%'").fetchall()
    assert rows == [("taint:c", "customers.email", 1, "1")]


def test_concurrent_sends_after_a_read_are_all_refused(world):
    fw, out = world({})
    sql(fw, "SELECT email FROM customers", "c")
    res = []
    ts = [threading.Thread(target=lambda i=i: res.append(send(fw, conv="c", body=str(i)).status)) for i in range(12)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert res == ["blocked"] * 12 and out.sent == []


def test_invalid_taint_config_is_rejected():
    for bad in ({"sensitive_fields": []}, {"nope": 1}, {"external_sends": "email.send"}):
        with pytest.raises(FirewallError):
            policy(RULES, "auto", taint=bad)


def test_is_send_and_fields_read_are_pure():
    cfg = {"sensitive_fields": ["email"], "external_sends": ["email.send"], "workspace": []}
    assert taint.is_send(cfg, "email.send", {}) and not taint.is_send(cfg, "email.draft", {})
    a = Action("x", {}, "c")
    assert taint.fields_read(cfg, a, {"rows": [{"Email": 1}]}) == ["Email"]
    assert taint.fields_read(cfg, a, {"content": [{"type": "text", "text": "{\"user\": {\"email\": 1}}"}]}) == ["email"]
