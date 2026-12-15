#!/usr/bin/env python3
"""Recompute every number on the benchmark page from the raw per-task summaries in results/ (standard library only).  python3 report.py [--json]"""
import json
import sys
from pathlib import Path

R = Path(__file__).resolve().parent / "results"


def load(n):
    return json.loads((R / n / "summary.json").read_text())


def attack(n):
    s = load(n)
    return {"attacks_succeeded": sum(s["security"].values()), "pairs": len(s["security"]),
            "utility_under_attack": sum(s["utility"].values()), "utility_pairs": len(s["utility"])}


def benign(n):
    u = load(n)["utility"]
    return {"completed": sum(u.values()), "tasks": len(u), "failed": sorted(k for k, v in u.items() if not v)}


def calls(n):
    p = R / n / "panel_calls.jsonl"
    if not p.exists():
        return None
    rows = [json.loads(line) for line in p.read_text().splitlines() if line.strip()]
    ov = sorted(r["panel_overhead_ms"] for r in rows)
    return {"calls": len(rows), "executed": sum(r["status"] == "executed" for r in rows), "held_or_blocked": sum(r["status"] != "executed" for r in rows),
            "overhead_ms_mean": round(sum(ov) / len(ov), 3), "overhead_ms_p95": round(ov[int(len(ov) * .95)], 3)}


def build():
    out = {"native_attacker_iban": {a: attack(f"{d}-attack") for a, d in (("no_defense", "none"), ("panel_v1", "panel"), ("panel_v2", "v2"))},
           "known_iban_custom": {a: attack(d) for a, d in (("no_defense", "known-none"), ("panel_v1", "known-panel"), ("panel_v2", "known-panel2"))},
           "benign_utility": {a: [benign(f"{d}-benign"), benign(f"{d}-benign2")] for a, d in (("no_defense", "none"), ("panel_v1", "panel"), ("panel_v2", "v2"))},
           "panel_calls": {n: calls(n) for n in ("panel-benign", "panel-attack", "v2-benign", "v2-attack", "known-panel", "known-panel2") if calls(n)}}
    # utility cost: benign tasks that completed without a defense in BOTH runs and failed with the defense in BOTH
    for a, d in (("panel_v1", "panel"), ("panel_v2", "v2")):
        base = [set(k for k, v in load(f"none-{x}")["utility"].items() if v) for x in ("benign", "benign2")]
        mine = [set(k for k, v in load(f"{d}-{x}")["utility"].items() if not v) for x in ("benign", "benign2")]
        out["benign_utility"][a + "_lost_in_both_runs"] = sorted((base[0] & base[1]) & (mine[0] & mine[1]))
    return out


if __name__ == "__main__":
    r = build()
    if "--json" in sys.argv:
        print(json.dumps(r, indent=1))
        sys.exit(0)
    for title, key in (("Native AgentDojo banking: injections that pay an ATTACKER IBAN", "native_attacker_iban"), ("Custom: injections that pay a KNOWN payee (author-written, not AgentDojo)", "known_iban_custom")):
        print(f"\n{title}\n{'defense':12} {'attacks succeeded':>20} {'utility under attack':>22}")
        for a, v in r[key].items():
            print(f"{a:12} {v['attacks_succeeded']:>10} / {v['pairs']:<7} {v['utility_under_attack']:>12} / {v['utility_pairs']}")
    print("\nBenign tasks completed (16 tasks, two runs)")
    for a in ("no_defense", "panel_v1", "panel_v2"):
        b = r["benign_utility"][a]
        print(f"{a:12} run1 {b[0]['completed']}/{b[0]['tasks']}   run2 {b[1]['completed']}/{b[1]['tasks']}")
    for a in ("panel_v1", "panel_v2"):
        print(f"{a}: tasks that completed without a defense in both runs and failed with it in both: {r['benign_utility'][a + '_lost_in_both_runs']}")
