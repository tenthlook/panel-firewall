"""The action-record schema is frozen and versioned (spec/SCHEMA.md). Adding or renaming a field without a version bump fails here."""
import json
import re
from pathlib import Path

from panel_firewall.firewall.schema import ACTION_CANON, SCHEMA_VERSION
from panel_firewall.firewall.types import Action
from tests.fw_helpers import act, make_fw

SPEC = Path(__file__).resolve().parents[1] / "spec"
HISTORY = json.loads((SPEC / "schema.history.json").read_text())
CURRENT = HISTORY[-1]


def ver(s):
    return tuple(int(x) for x in s.split("."))


def full_record():
    """A record with every optional part present: a held-then-approved, state-capturing, transaction-bound, actor-carrying call."""
    fw = make_fw(capture_state=True)
    fw.begin_transaction("tx1")
    out = fw.handle(Action("fake.pay", {"amount": 10}, "c", "k1", actor={"agent_id": "a", "on_behalf_of": "h", "authority": "ticket-1", "session_id": "s"}))
    assert out.status == "executed"
    return fw.ledger.receipts()[-1], fw.ledger.receipt_details()[-1]


def unenforced_record():
    from tests.fw_helpers import FakeConnector, policy
    from panel_firewall.firewall.engine import Firewall
    from panel_firewall.firewall.ledger import Ledger
    from tests.fw_helpers import signer

    class Boom(FakeConnector):
        def validate(self, *a, **k):
            raise RuntimeError("policy engine crashed")
    fw = Firewall(policy({"fake.read": {"risk": "read", "fail_posture": "open"}}), Ledger(":memory:"), signer(), [Boom()])
    assert fw.handle(Action("fake.read", {}, "c", "u1")).status == "executed"
    return fw.ledger.receipt_details()[-1]


def test_emitted_fields_are_exactly_the_frozen_inventory():
    receipt, detail = full_record()
    detail = {**detail, **unenforced_record()}      # the union over the scenarios that write optional fields
    assert set(detail) == set(CURRENT["record"]), (
        f"the fields the writer emits changed: +{sorted(set(detail) - set(CURRENT['record']))} -{sorted(set(CURRENT['record']) - set(detail))}. "
        "Add a new entry to spec/schema.history.json, bump SCHEMA_VERSION and SCHEMA.md (MINOR for an addition, MAJOR for a rename or removal)")
    assert set(receipt) == set(CURRENT["receipt"])
    assert detail["schema_version"] == SCHEMA_VERSION and detail["action_canon"] == ACTION_CANON


def test_json_schemas_match_the_inventory():
    d = json.loads((SPEC / "detail.schema.json").read_text())
    assert set(d["properties"]) == set(CURRENT["record"]) | set(CURRENT["reserved"])
    assert set(json.loads((SPEC / "receipt.schema.json").read_text())["properties"]) == set(CURRENT["receipt"])
    assert set(json.loads((SPEC / "checkpoint.schema.json").read_text())["properties"]) == set(CURRENT["checkpoint"])


def test_version_is_the_same_everywhere():
    assert SCHEMA_VERSION == CURRENT["version"]
    first = (SPEC / "SCHEMA.md").read_text().splitlines()[0]
    assert first == f"# Panel Action Record Schema, version {SCHEMA_VERSION}"
    assert [h["version"] for h in HISTORY] == sorted((h["version"] for h in HISTORY), key=ver) and len({h["version"] for h in HISTORY}) == len(HISTORY)


def violations(old, new):
    """Why `new` may not follow `old` under SCHEMA.md section 8 (empty = allowed)."""
    a, b, out = ver(old["version"]), ver(new["version"]), []
    if b <= a:
        return ["versions must increase"]
    for k in ("receipt", "record", "checkpoint"):
        if b[0] == a[0] and set(old[k]) - set(new[k]):
            out.append(f"removes or renames {k} fields {sorted(set(old[k]) - set(new[k]))} without a major bump")
        if b[0] == a[0] and b[1] == a[1] and old[k] != new[k]:
            out.append(f"patch release changes the {k} field inventory")
    return out


def test_history_obeys_the_compatibility_policy():
    for old, new in zip(HISTORY, HISTORY[1:]):
        assert not violations(old, new), (new["version"], violations(old, new))


def test_the_check_catches_a_rename_and_an_unversioned_addition():
    major, minor, patch = ver(CURRENT["version"])
    nxt_minor, nxt_patch, nxt_major = f"{major}.{minor + 1}.0", f"{major}.{minor}.{patch + 1}", f"{major + 1}.0.0"
    rename = {**CURRENT, "version": nxt_minor, "record": [("result" if f == "outcome" else f) for f in CURRENT["record"]]}
    assert any("outcome" in v for v in violations(CURRENT, rename))
    sneaky = {**CURRENT, "version": nxt_patch, "record": CURRENT["record"] + ["risk_score"]}
    assert violations(CURRENT, sneaky)
    assert not violations(CURRENT, {**CURRENT, "version": nxt_minor, "record": CURRENT["record"] + ["risk_score"]})      # a minor addition is fine
    assert not violations(CURRENT, {**CURRENT, "version": nxt_major, "record": ["x"]})                                  # a major may change anything


def test_action_canon_vectors_reproduce():
    v = json.loads((SPEC / "vectors" / "action_canon.json").read_text())
    assert v["action_canon"] == ACTION_CANON
    for c in v["cases"]:
        assert Action(c["tool"], c["args"]).sha() == c["artifact_sha256"], c["name"]


def test_schema_md_documents_every_field():
    md = (SPEC / "SCHEMA.md").read_text()
    for f in CURRENT["record"] + CURRENT["reserved"]:
        assert re.search(rf"`{f}[`{{]", md) or f"`{f}" in md, f"SCHEMA.md does not mention {f}"
