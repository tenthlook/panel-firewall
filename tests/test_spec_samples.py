"""The published sample evidence: the verifier passes the good chain and fails, in the documented way, on the tampered and truncated copies; samples are reproducible."""
import json
import subprocess
import sys
from pathlib import Path

VERIFY = Path(__file__).resolve().parents[1] / "spec" / "verify"
V = VERIFY.parent / "panel_verify.py"


def run(d):
    p = subprocess.run([sys.executable, "-I", str(V), str(VERIFY / d / "log.json"), "--pubkey", (VERIFY / d / "pubkey.txt").read_text().strip(),
                        "--checkpoint", str(VERIFY / d / "checkpoint.json"), "--details", str(VERIFY / d / "details.json"), "--json"], capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


def test_good_tampered_truncated():
    c, r = run("sample")
    assert c == 0 and r["valid"] and r["count"] == 9 and r["notes"] == []
    c, r = run("sample-tampered")
    assert c == 1 and r["break_index"] == 3 and "signature" in r["reason"]
    c, r = run("sample-truncated")
    assert c == 1 and r["count"] == 6 and "truncated" in r["reason"] and "9 receipts" in r["reason"]


def test_samples_are_reproducible_byte_for_byte(tmp_path):
    sys.path.insert(0, str(VERIFY))
    import make_sample as m
    led, signer = m.build(tmp_path)
    assert json.loads((VERIFY / "sample" / "log.json").read_text()) == led.receipts()
    assert json.loads((VERIFY / "sample" / "details.json").read_text()) == led.receipt_details()
    assert (VERIFY / "sample" / "pubkey.txt").read_text().strip() == signer.pubkey


def test_policy_lookup_matches_the_ledger_and_detects_a_doctored_history(tmp_path):
    sys.path.insert(0, str(VERIFY))
    import policy_at
    hist = json.loads((VERIFY / "sample" / "policy_history.json").read_text())
    at = policy_at.when("2026-12-08T14:02:00Z")
    assert policy_at.lookup(hist, at)["version"] == "refunds-v2"
    assert policy_at.lookup(hist, policy_at.when("2026-12-08T10:00:00Z"))["version"] == "refunds-v1"
    assert policy_at.lookup(hist, policy_at.when("2026-12-08T08:00:00Z")) is None
    assert policy_at.lookup(hist, at, known_at=policy_at.when("2026-12-08T12:00:00Z"))["version"] == "refunds-v1"     # as the log knew it at noon
    bad = tmp_path / "h.json"
    bad.write_text(json.dumps([{**hist[0], "text": hist[0]["text"].replace("500", "5000000")}, *hist[1:]]))
    p = subprocess.run([sys.executable, "-I", str(VERIFY / "policy_at.py"), str(bad), "--at", "2026-12-08T10:00:00Z"], capture_output=True, text=True)
    assert p.returncode == 1 and "MISMATCH" in p.stdout
