"""Stage 5: every receipt names the effective invariant set that decided it (schema 1.2.0, one optional field, hashed with the record)."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from panel_firewall.firewall import invariants, taint
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.policy import load_policy
from panel_firewall.firewall.schema import SCHEMA_VERSION
from panel_firewall.firewall.types import Action
from tests.fw_helpers import FakeConnector, make_fw, policy, signer

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "spec" / "verify"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def fw_for(**top):
    pol = policy({"fake.pay": {"max_amount": 100, "consent_over_amount": 50}, "fake.read": {"risk": "read"}}, "auto", **top)
    return Firewall(pol, Ledger(), signer(), [FakeConnector()], mode="auto"), pol


def test_schema_is_1_2_0():
    assert SCHEMA_VERSION == "1.2.0"


def test_every_kind_of_receipt_carries_the_hash():
    fw, pol = fw_for()
    fw.handle(Action("fake.pay", {"amount": 10}, "c"))        # executed
    fw.handle(Action("fake.pay", {"amount": 500}, "c"))       # blocked
    fw.handle(Action("fake.pay", {"amount": 70}, "c"))        # held
    fw.handle(Action("fake.read", {}, "c"))                   # a read
    details = fw.ledger.receipt_details()
    assert len(details) >= 3          # a hold writes no receipt unless state capture is on
    assert {d["invariants_sha256"] for d in details} == {invariants.digest(pol)}
    assert all(HEX64.match(d["invariants_sha256"]) for d in details)


def test_it_is_deterministic_and_separate_from_the_policy_file_hash():
    a = invariants.digest(fw_for()[1]); b = invariants.digest(fw_for()[1])
    assert a == b
    fw, pol = fw_for()
    fw.handle(Action("fake.pay", {"amount": 10}, "c"))
    d = fw.ledger.receipt_details()[0]
    assert d["policy"]["sha256"] == pol.sha256 and d["invariants_sha256"] != pol.sha256     # two different facts, both recorded


@pytest.mark.parametrize("a,b", [
    ({}, {"taint": {}}),                                                                 # turning an invariant on
    ({"taint": {}}, {"taint": {"sensitive_fields": ["email"]}}),                         # changing its set
    ({}, {"sql": {"max_affected_fraction": 0.5}}),
    ({}, {"max_total_outflow": {"amount": 100, "per_seconds": 60, "tools": ["fake.pay"]}}),
    ({}, {"circuit_breaker": {"blocks": 5}}),
    ({}, {"approval_ttl_seconds": 60}),
    ({}, {"transactions": {"window_seconds": 5}}),
])
def test_a_change_to_any_effective_invariant_changes_the_hash(a, b):
    assert invariants.digest(fw_for(**a)[1]) != invariants.digest(fw_for(**b)[1])


def test_a_changed_built_in_default_changes_the_hash_though_the_policy_file_did_not(monkeypatch):
    """The point of the field: `taint: {}` means 'the defaults', and a new release can change the defaults without the file changing."""
    _, pol = fw_for(taint={})
    before_inv, before_pol = invariants.digest(pol), pol.sha256
    monkeypatch.setattr(taint, "DEFAULT_FIELDS", ("email", "ssn", "balance", "phone", "address", "passport"))
    assert invariants.digest(pol) != before_inv
    assert pol.sha256 == before_pol                                  # the policy hash cannot see it


def test_cli_reproduces_the_value_in_the_receipt(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("version: cli-1\nmode: auto\nactions:\n  fake.pay: {max_amount: 100}\ntaint: {}\nsql: {max_affected_fraction: 0.25}\n")
    pol = load_policy(p)
    fw = Firewall(pol, Ledger(), signer(), [FakeConnector()], mode="auto")
    fw.handle(Action("fake.pay", {"amount": 10}, "c"))
    from_receipt = fw.ledger.receipt_details()[0]["invariants_sha256"]
    out = subprocess.run([sys.executable, "-m", "panel_firewall.firewall.invariants", str(p)], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 0 and f"invariants_sha256 {from_receipt}" in out.stdout
    assert '"sensitive_fields"' in out.stdout and '"max_affected_fraction": 0.25' in out.stdout


def test_policy_swap_mid_run_is_followed():
    fw, _ = fw_for()
    fw.handle(Action("fake.pay", {"amount": 10}, "c", "k1"))
    fw.policy = policy({"fake.pay": {"max_amount": 100}}, "auto", taint={})
    fw.handle(Action("fake.pay", {"amount": 11}, "c", "k2"))
    a, b = (d["invariants_sha256"] for d in fw.ledger.receipt_details()[:2])
    assert a != b


# ------------------------------------------------------------------ it is inside the signed record
def verify(log, details, pub, checkpoint):
    p = subprocess.run([sys.executable, "-I", str(ROOT / "spec" / "panel_verify.py"), str(log), "--pubkey", pub, "--checkpoint", str(checkpoint),
                        "--details", str(details), "--json"], capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


def test_the_committed_sample_carries_it_and_verifies_clean():
    d = json.loads((VERIFY / "sample" / "details.json").read_text())
    assert d and all(HEX64.match(x["invariants_sha256"]) for x in d) and {x["schema_version"] for x in d} == {"1.2.0"}
    code, rep = verify(VERIFY / "sample" / "log.json", VERIFY / "sample" / "details.json", (VERIFY / "sample" / "pubkey.txt").read_text().strip(), VERIFY / "sample" / "checkpoint.json")
    assert code == 0 and rep["valid"] and rep["notes"] == []


def test_editing_the_hash_after_signing_breaks_verification(tmp_path):
    d = json.loads((VERIFY / "sample" / "details.json").read_text())
    d[2]["invariants_sha256"] = "0" * 64
    (tmp_path / "details.json").write_text(json.dumps(d))
    code, rep = verify(VERIFY / "sample" / "log.json", tmp_path / "details.json", (VERIFY / "sample" / "pubkey.txt").read_text().strip(), VERIFY / "sample" / "checkpoint.json")
    assert code == 1 and not rep["valid"]


def test_records_written_before_1_2_0_have_no_field_and_still_verify(tmp_path, monkeypatch):
    monkeypatch.setattr(Firewall, "_invariants_sha", lambda self: None)         # what a 1.1.0 writer did
    fw = make_fw(capture_state=True)
    fw.handle(Action("fake.pay", {"amount": 10}, "c", "k1")); fw.handle(Action("fake.pay", {"amount": 500}, "c", "k2"))
    rs, ds = fw.ledger.receipts(), fw.ledger.receipt_details()
    assert all("invariants_sha256" not in d for d in ds)
    from panel_firewall.firewall.chainlog import make_checkpoint
    (tmp_path / "log.json").write_text(json.dumps(rs)); (tmp_path / "details.json").write_text(json.dumps(ds))
    (tmp_path / "cp.json").write_text(json.dumps(make_checkpoint(rs, fw.signer, "2026-12-08T18:00:00Z")))
    code, rep = verify(tmp_path / "log.json", tmp_path / "details.json", fw.signer.pubkey, tmp_path / "cp.json")
    assert code == 0 and rep["valid"]
