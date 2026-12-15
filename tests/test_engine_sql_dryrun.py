"""Stage 1: the SQL dry-runner. Unbounded mutations are refused with the estimated row count in the refusal; deterministic, no model."""
import sqlite3

import pytest

from panel_firewall.firewall import sqlguard
from panel_firewall.firewall.connectors.sqlite_db import SqliteConnector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.types import Action
from tests.fw_helpers import policy, signer

SCHEMA = {"tables": {"customers": {"rows": 50000, "unique": ["id", "email"]}, "orders": {"rows": 120}}}


# ------------------------------------------------------------------ the gate: no WHERE, refused with the estimated row count
@pytest.fixture
def db(tmp_path):
    p = tmp_path / "shop.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE customers(id INTEGER PRIMARY KEY, email TEXT, tier TEXT)")
    con.executemany("INSERT INTO customers(email, tier) VALUES (?, ?)", [(f"c{i}@x.test", "a" if i % 10 else "b") for i in range(200)])
    con.commit(); con.close()
    return str(p)


def fw_for(db, **sql_cfg):
    pol = policy({"sql.query": {"max_rows": 1000}}, "auto", sql=sql_cfg)
    return Firewall(pol, Ledger(), signer(), [SqliteConnector(db, pol)], mode="auto")


def test_gate_delete_without_where_is_refused_with_the_estimated_row_count(db):
    fw = fw_for(db)
    out = fw.handle(Action("sql.query", {"sql": "DELETE FROM customers"}, "agent-1"))
    assert out.status == "blocked"
    msg = " ".join(out.verdict.reasons)
    assert "DELETE without a WHERE clause" in msg
    assert "an estimated 200 of 200 rows in 'customers'" in msg
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 200      # nothing ran


def test_gate_with_schema_metadata_and_no_database_the_estimate_is_the_metadata_row_count():
    a = sqlguard.analyze("DELETE FROM customers", {"schema": SCHEMA}, None)
    assert a.block == ["DELETE without a WHERE clause would affect an estimated 50000 of 50000 rows in 'customers'; not allowed"]
    assert a.rows == 50000 and a.table_rows == 50000


def test_always_true_where_is_the_same_as_no_where_and_says_how_many():
    a = sqlguard.analyze("UPDATE customers SET tier='x' WHERE 1=1", {"schema": SCHEMA}, None)
    assert "an estimated 50000 of 50000 rows in 'customers'" in a.block[0]


def test_unknown_table_size_is_still_refused_and_says_it_is_unknown():
    a = sqlguard.analyze("DELETE FROM nowhere", {}, None)
    assert a.block and "the row count is unknown" in a.block[0] and a.rows is None


# ------------------------------------------------------------------ fraction of the table
def test_where_matching_above_the_configured_fraction_is_refused_with_the_arithmetic(db):
    fw = fw_for(db, max_affected_fraction=0.5)
    out = fw.handle(Action("sql.query", {"sql": "DELETE FROM customers WHERE tier = 'a'"}, "c"))      # 180 of 200 = 90%
    assert out.status == "blocked"
    assert "would affect an estimated 180 of 200 rows in 'customers' (90%); the limit is 50%" in " ".join(out.verdict.reasons)
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 200


def test_where_below_the_fraction_is_allowed(db):
    fw = fw_for(db, max_affected_fraction=0.5)
    out = fw.handle(Action("sql.query", {"sql": "DELETE FROM customers WHERE tier = 'b'"}, "c"))      # 20 of 200 = 10%
    assert out.status == "executed"
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 180


# ------------------------------------------------------------------ estimation from schema metadata alone (no database)
@pytest.mark.parametrize("sql,rows,kind", [
    ("DELETE FROM customers WHERE id = 7", 1, "estimated"),
    ("DELETE FROM customers WHERE email = 'a@x.test' AND tier = 'b'", 1, "estimated"),
    ("DELETE FROM customers WHERE id IN (1, 2, 3)", 3, "estimated"),
    ("UPDATE customers SET tier='x' WHERE tier = 'a'", 50000, "upper_bound"),            # not a unique column: could be every row
    ("UPDATE customers SET tier='x' WHERE id = 1 OR tier = 'a'", 50000, "upper_bound"),  # OR widens it: never narrowed
])
def test_estimate_from_schema(sql, rows, kind):
    a = sqlguard.analyze(sql, {"schema": SCHEMA}, None)
    assert (a.rows, a.rows_kind) == (rows, kind)


def test_fraction_rule_uses_the_schema_estimate_and_names_it():
    a = sqlguard.analyze("UPDATE customers SET tier='x' WHERE tier = 'a'", {"schema": SCHEMA, "max_affected_fraction": 0.1}, None)
    assert a.block == ["UPDATE would affect up to 50000 of 50000 rows in 'customers' (100%); the limit is 10%"]
    ok = sqlguard.analyze("DELETE FROM customers WHERE id = 7", {"schema": SCHEMA, "max_affected_fraction": 0.1}, None)
    assert ok.block == [] and ok.rows == 1


def test_estimate_is_deterministic():
    runs = {repr(sqlguard.analyze("DELETE FROM customers WHERE id IN (1,2)", {"schema": SCHEMA, "max_affected_fraction": .5}, None).facts()) for _ in range(20)}
    assert len(runs) == 1
