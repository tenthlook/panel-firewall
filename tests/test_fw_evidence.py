"""Audit evidence export: control mapping, policy in force, approver, and chain status."""
import csv
import io
import json

from panel_firewall.firewall import evidence
from panel_firewall.firewall.cli import main
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.policy import parse_policy
from tests.fw_helpers import act, make_fw

TEXT = ("version: v1\nactions:\n  fake.pay: {max_amount: 100, consent_over_amount: 50}\n  fake.read: {risk: read}\n"
        "  fake.admin: {require_consent: true, effects: [privilege_escalation]}\n")


def fw_for(tmp_path):
    fw = make_fw(actions={"fake.pay": {"max_amount": 100, "consent_over_amount": 50}, "fake.read": {"risk": "read"},
                          "fake.admin": {"require_consent": True, "effects": ["privilege_escalation"]}})
    fw.ledger = Ledger(tmp_path / "l.db")
    fw.policy = parse_policy({"version": "v1", "mode": "auto", "actions": {"fake.pay": {"max_amount": 100, "consent_over_amount": 50}, "fake.read": {"risk": "read"},
                                                                          "fake.admin": {"require_consent": True, "effects": ["privilege_escalation"]}}}, "a" * 64)
    fw.policy.text = TEXT
    return fw


def test_rows_map_to_controls_with_policy_approver_and_chain_status(tmp_path):
    fw = fw_for(tmp_path)
    fw.handle(act("fake.read", key="r1"))                                    # plain read
    fw.handle(act(amount=10, key="p1"))                                      # automatic small write
    held = fw.handle(act(amount=75, key="p2"))                               # needs a human
    fw.ledger.approve(held.approval_id, "alice")
    fw.handle(act(amount=75, key="p2"))                                      # executes with alice's approval
    fw.handle(act(amount=500, key="p3"))                                     # blocked
    rows, meta = evidence.build_rows(fw.ledger)
    by = {(r["action"], r["outcome"]): r for r in rows}
    assert meta["chain_valid"] and meta["receipts_total"] == len(rows)
    read = by[("fake.read", "executed")]
    assert read["controls"] == evidence.CONTROLS["logging_and_monitoring"] and read["approver"] == "none (automatic)"
    auto = [r for r in rows if r["action"] == "fake.pay" and r["outcome"] == "executed" and r["approver"] == "none (automatic)"][0]
    approved = [r for r in rows if r["approver"] == "alice"][0]
    assert "Change approval" in approved["controls"] and "Privileged access authorization" in approved["controls"] and "Logging and monitoring" in approved["controls"]
    assert approved["policy_version"] == "v1" and approved["policy_sha256"] == "a" * 64 and approved["policy_in_force_since_utc"].endswith("Z")
    blocked = by[("fake.pay", "blocked")]
    assert blocked["decision"] == "BLOCKED" and blocked["controls"] == evidence.CONTROLS["logging_and_monitoring"]
    assert "Change approval" not in auto["controls"]


def test_privileged_rule_from_the_stored_policy_marks_admin_actions(tmp_path):
    fw = fw_for(tmp_path)
    rule = {"require_consent": True, "effects": ["privilege_escalation"]}
    fw.policy = parse_policy({"version": "v3", "mode": "auto", "actions": {"fake.pay": rule}}, "c" * 64)
    fw.policy.text = "version: v3\nactions:\n  fake.pay: {require_consent: true, effects: [privilege_escalation]}\n"
    held = fw.handle(act(amount=1, key="a1"))
    fw.ledger.approve(held.approval_id, "bob")
    fw.handle(act(amount=1, key="a1"))
    rows, _ = evidence.build_rows(fw.ledger)
    assert rows[0]["approver"] == "bob" and "Privileged access authorization" in rows[0]["controls"] and "Change approval" in rows[0]["controls"]


def test_export_shows_the_policy_that_was_in_force_then_not_now(tmp_path):
    fw = fw_for(tmp_path)
    fw.handle(act(amount=10, key="x1"))
    fw.policy = parse_policy({"version": "v2", "mode": "auto", "actions": {"fake.pay": {"max_amount": 1}}}, "b" * 64)
    fw.policy.text = "version: v2\nactions:\n  fake.pay: {max_amount: 1}\n"
    fw.handle(act(amount=10, key="x2"))
    rows, _ = evidence.build_rows(fw.ledger)
    assert [r["policy_version"] for r in rows] == ["v1", "v2"] and rows[0]["decision"] == "ALLOWED" and rows[1]["decision"] == "BLOCKED"


def test_cli_csv_and_json_and_broken_chain(tmp_path, capsys):
    import sqlite3
    fw = fw_for(tmp_path)
    for i in range(3): fw.handle(act(amount=5 + i, key=f"k{i}"))
    led = str(tmp_path / "l.db")
    out = tmp_path / "e.csv"
    assert main(["export-evidence", "--ledger", led, "--out", str(out)]) == 0
    body = out.read_text()
    assert "# chain_valid: True" in body
    rows = list(csv.DictReader(io.StringIO("\n".join(l for l in body.splitlines() if not l.startswith("#")))))
    assert len(rows) == 3 and set(rows[0]) == set(evidence.COLUMNS)
    j = tmp_path / "e.json"
    assert main(["export-evidence", "--ledger", led, "--out", str(j), "--format", "json"]) == 0
    assert json.loads(j.read_text())["meta"]["chain_valid"] is True
    c = sqlite3.connect(led); c.executescript("DROP TRIGGER events_no_delete;")
    c.execute("DELETE FROM events WHERE seq=(SELECT seq FROM events WHERE event='receipt' ORDER BY seq LIMIT 1 OFFSET 1)"); c.commit(); c.close()
    assert main(["export-evidence", "--ledger", led, "--out", str(out)]) == 1                 # an export of a broken log says so and fails
    assert "# chain_valid: False" in out.read_text()
