"""Median / p95 of Firewall.handle for an action checked against `sum(amount)` over a transaction with N prior steps, vs no aggregate rule.
Usage: python eval/bench_aggregates.py"""
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from panel_firewall.firewall.types import Action
from tests.test_fw_expr import tx_fw


def run(rule, steps, reps=25):
    xs = []
    for _ in range(reps):
        fw = tx_fw({"refund": rule}); fw.begin_transaction("b")
        for i in range(steps): fw.handle(Action("refund", {"amount": 1, "order_id": f"o{i}"}, "s"))
        for j in range(5):                                         # time the check at depth `steps`
            t = time.perf_counter(); fw.handle(Action("refund", {"amount": 1, "order_id": f"m{j}"}, "s")); xs.append((time.perf_counter() - t) * 1e3)
    xs.sort()
    return statistics.median(xs), xs[int(0.95 * len(xs))]


if __name__ == "__main__":
    print("steps | no aggregate rule (median, p95 ms) | sum(amount) rule (median, p95 ms)")
    for n in (10, 50, 200):
        a, b = run({"max_amount": 10 ** 9}, n), run({"block_if": [{"expr": "sum(amount) > 100000"}]}, n)
        print(f"{n:5d} | {a[0]:.3f}, {a[1]:.3f} | {b[0]:.3f}, {b[1]:.3f}")
