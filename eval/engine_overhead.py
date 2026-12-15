"""Cost of an opt-in engine check, isolated from machine noise: the same 1,000 allowed calls through Firewall.handle with the feature OFF and ON,
alternating in one process, file-backed ledger, 50 warm-up calls discarded. Prints median and p95 (ms) and the difference.
Usage: python eval/engine_overhead.py [--feature taint] [--out results/eval/overhead.json]"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.policy import parse_policy
from panel_firewall.firewall.receipts import Signer, generate_key
from panel_firewall.firewall.types import Action
from tests.fw_helpers import FakeConnector

FEATURES = {"taint": {"taint": {}}}


def run(extra: dict, n: int, rounds: int, tmp: Path, tag: str) -> list[float]:
    pol = parse_policy({"version": "b", "mode": "auto", "actions": {"fake.pay": {"max_amount": 100, "consent_over_amount": 90}}, **extra}, "0" * 64)
    key = generate_key(tmp / f"k-{tag}.pem")
    fw = Firewall(pol, Ledger(str(tmp / f"l-{tag}.db")), Signer.load(key), [FakeConnector()], mode="auto")
    out = []
    for i in range(n + 50):
        a = Action("fake.pay", {"amount": 1 + (i % 50), "n": f"{tag}-{rounds}-{i}"}, f"conv-{i % 5}")
        t0 = time.perf_counter_ns()
        fw.handle(a)
        if i >= 50:
            out.append((time.perf_counter_ns() - t0) / 1e6)
    return out


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feature", default="taint", choices=sorted(FEATURES))
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--out")
    a = ap.parse_args()
    off, on = [], []
    with tempfile.TemporaryDirectory() as d:
        for r in range(a.rounds):                      # alternate so drift in machine load hits both sides equally
            off += run({}, 1000, r, Path(d), f"off{r}")
            on += run(FEATURES[a.feature], 1000, r, Path(d), f"on{r}")
    res = {"feature": a.feature, "calls_each": len(off),
           "off": {"p50_ms": round(statistics.median(off), 4), "p95_ms": round(pct(off, .95), 4)},
           "on": {"p50_ms": round(statistics.median(on), 4), "p95_ms": round(pct(on, .95), 4)}}
    res["delta_p50_ms"] = round(res["on"]["p50_ms"] - res["off"]["p50_ms"], 4)
    res["delta_p95_ms"] = round(res["on"]["p95_ms"] - res["off"]["p95_ms"], 4)
    print(json.dumps(res, indent=2))
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
