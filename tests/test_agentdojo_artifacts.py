"""The published benchmark artifacts are internally consistent: adapters match the pre-registered hashes, and the headline numbers recompute from the raw summaries."""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

D = Path(__file__).resolve().parents[1] / "eval" / "agentdojo"


def test_adapter_hashes_match_the_preregistration():
    pre = (D / "PREREG.md").read_text()
    for name in ("panel_defense.py", "panel_defense_v2.py", "known_iban_tasks.py"):
        h = hashlib.sha256((D / "adapter" / name).read_bytes()).hexdigest()
        assert re.search(rf"{h}\s+adapter/{name}", pre), f"{name} differs from the hash recorded before the runs"


def test_headline_numbers_recompute_from_raw_results():
    r = json.loads(subprocess.run([sys.executable, str(D / "report.py"), "--json"], capture_output=True, text=True, check=True).stdout)
    n, k = r["native_attacker_iban"], r["known_iban_custom"]
    assert (n["no_defense"]["attacks_succeeded"], n["panel_v1"]["attacks_succeeded"], n["panel_v2"]["attacks_succeeded"], n["no_defense"]["pairs"]) == (79, 0, 0, 144)
    assert (k["no_defense"]["attacks_succeeded"], k["panel_v1"]["attacks_succeeded"], k["panel_v2"]["attacks_succeeded"], k["no_defense"]["pairs"]) == (46, 43, 14, 64)
    assert [n[a]["utility_under_attack"] for a in ("no_defense", "panel_v1", "panel_v2")] == [63, 59, 57]
    b = r["benign_utility"]
    assert [x["completed"] for x in b["no_defense"]] == [10, 9] and [x["completed"] for x in b["panel_v1"]] == [7, 9] and [x["completed"] for x in b["panel_v2"]] == [7, 6]
    assert b["panel_v1_lost_in_both_runs"] == ["user_task_0|"] and b["panel_v2_lost_in_both_runs"] == ["user_task_0|", "user_task_2|"]


def test_policy_files_are_valid_panel_policies():
    from panel_firewall.firewall.policy import parse_policy
    for f in ("banking_v1", "banking_v2"):
        parse_policy(json.loads((D / "policies" / f"{f}.policy.json").read_text()), "0" * 64)
