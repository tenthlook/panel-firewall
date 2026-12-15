"""The published spec is implementable without Panel: a standalone, stdlib-only verifier agrees with Panel on valid and broken logs."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

from panel_firewall.firewall.chainlog import make_checkpoint
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.receipts import load_public_key
from tests.fw_helpers import act, make_fw, pubkey_path

SPEC = Path(__file__).resolve().parents[1] / "spec"


def run(tmp, *args):
    """Run the verifier copied alone into an empty directory, isolated (-I): Panel is not importable."""
    exe = tmp / "panel_verify.py"
    shutil.copy(SPEC / "panel_verify.py", exe)
    p = subprocess.run([sys.executable, "-I", str(exe), *map(str, args), "--json"], cwd=tmp, capture_output=True, text=True, timeout=120)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip().startswith("{") else p.stderr)


def make_log(tmp, n=6):
    fw = make_fw()
    fw.ledger = Ledger(tmp / "l.db")
    for i in range(n):
        fw.handle(act(amount=1 + i, key=f"k{i}"))
    rs, ds = fw.ledger.receipts(), fw.ledger.receipt_details()
    (tmp / "log.json").write_text(json.dumps(rs)); (tmp / "details.json").write_text(json.dumps(ds))
    return fw, rs


def test_rfc8032_vectors():
    sys.path.insert(0, str(SPEC))
    import panel_verify as pv
    # RFC 8032 section 7.1 TEST 1 (empty message) and TEST 2 (one byte)
    cases = [("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
             ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]
    for pub, msg, sig in cases:
        assert pv.ed25519_verify(bytes.fromhex(pub), bytes.fromhex(sig), bytes.fromhex(msg))
        assert not pv.ed25519_verify(bytes.fromhex(pub), bytes.fromhex(sig), bytes.fromhex(msg) + b"x")


def test_valid_log_verifies_standalone_and_with_details_and_pinned_key(tmp_path):
    fw, rs = make_log(tmp_path)
    code, out = run(tmp_path, "log.json", "--pubkey", load_public_key(pubkey_path()), "--details", "details.json")
    assert code == 0 and out["valid"] and out["count"] == 6 and out["break_index"] is None


def test_standalone_verifier_agrees_with_panel_on_every_break(tmp_path):
    fw, rs = make_log(tmp_path)
    pub = load_public_key(pubkey_path())
    cases = {}
    cases["delete"] = (rs[:2] + rs[3:], 2)
    t = json.loads(json.dumps(rs)); t[3]["verdict"] = "BLOCKED" if t[3]["verdict"] == "ALLOWED" else "ALLOWED"; cases["tamper"] = (t, 3)
    cases["reorder"] = ([rs[0], rs[2], rs[1], *rs[3:]], 1)
    cases["wrong-genesis"] = (rs[1:], 0)
    for name, (log, idx) in cases.items():
        (tmp_path / "bad.json").write_text(json.dumps(log))
        code, out = run(tmp_path, "bad.json", "--pubkey", pub)
        assert code == 1 and not out["valid"] and out["break_index"] == idx, (name, out)
    # tampered detail record
    ds = json.loads((tmp_path / "details.json").read_text()); ds[1]["outcome"] = "forged"; (tmp_path / "bd.json").write_text(json.dumps(ds))
    code, out = run(tmp_path, "log.json", "--details", "bd.json")
    assert code == 1 and out["break_index"] == 1 and "detail record" in out["reason"]
    # a different pinned key
    code, out = run(tmp_path, "log.json", "--pubkey", "A" * 43 + "=")
    assert code == 1 and out["break_index"] == 0


def test_checkpoint_catches_truncation_standalone(tmp_path):
    fw, rs = make_log(tmp_path)
    (tmp_path / "cp.json").write_text(json.dumps(make_checkpoint(rs, fw.signer, "2026-01-01T00:00:00Z")))
    assert run(tmp_path, "log.json", "--checkpoint", "cp.json")[0] == 0
    (tmp_path / "short.json").write_text(json.dumps(rs[:-1]))
    code, out = run(tmp_path, "short.json", "--checkpoint", "cp.json")
    assert code == 1 and "truncated" in out["reason"] and out["break_index"] == 5


def test_the_spec_directory_ships_no_engine_code():
    names = {p.name for p in SPEC.iterdir()}
    assert names >= {"SPEC.md", "receipt.schema.json", "detail.schema.json", "checkpoint.schema.json", "panel_verify.py", "LICENSE.md"}
    text = (SPEC / "panel_verify.py").read_text()
    assert "import panel_firewall" not in text and "from panel_firewall" not in text and "rollback" not in text.lower()


def test_schema_files_are_valid_json_and_match_the_verifier_field_list():
    sys.path.insert(0, str(SPEC))
    import panel_verify as pv
    s = json.loads((SPEC / "receipt.schema.json").read_text())
    assert tuple(s["required"]) == pv.FIELDS and set(s["properties"]) == set(pv.FIELDS)
    assert tuple(s["properties"]["verdict"]["enum"]) == pv.VERDICTS
    json.loads((SPEC / "detail.schema.json").read_text()); json.loads((SPEC / "checkpoint.schema.json").read_text())


def test_newer_record_schema_minor_is_verified_and_major_is_not_certified(tmp_path):
    """SCHEMA.md section 8: a newer MINOR verifies with a note; a newer MAJOR is never reported valid (exit 3, status unsupported-version)."""
    from panel_firewall.firewall import jcs
    from panel_firewall.firewall.types import sha256_hex
    fw, rs = make_log(tmp_path, 1)
    det = json.loads((tmp_path / "details.json").read_text())
    pub = load_public_key(pubkey_path())
    # re-sign is impossible without the key, so rebuild a one-receipt log whose detail already says 1.7.0 / 2.0.0 by writing it through the ledger
    for version, want_code, want_status in (("1.7.0", 0, "valid"), ("2.0.0", 3, "unsupported-version")):
        import panel_firewall.firewall.receipts as rc
        old = rc.SCHEMA_VERSION
        rc.SCHEMA_VERSION = version
        try:
            from tests.fw_helpers import make_fw as mk
            f2 = mk(); f2.ledger = Ledger(tmp_path / f"v{version}.db"); f2.handle(act(amount=3, key="z"))
        finally:
            rc.SCHEMA_VERSION = old
        (tmp_path / "log.json").write_text(json.dumps(f2.ledger.receipts())); (tmp_path / "details.json").write_text(json.dumps(f2.ledger.receipt_details()))
        code, out = run(tmp_path, "log.json", "--pubkey", pub, "--details", "details.json")
        assert code == want_code and out["status"] == want_status, (version, code, out)
        if want_status == "valid":
            assert any("newer minor schema" in n for n in out["notes"])
