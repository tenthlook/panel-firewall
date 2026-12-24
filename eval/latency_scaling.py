"""Does Firewall.handle slow down as the ledger grows? The published latency method (eval/latency.py: allowed calls to a fake connector,
file-backed ledger, perf_counter_ns around each call, warm-up discarded), run against ledgers that already hold N receipts.

    PYTHONPATH=. python eval/latency_scaling.py --sizes 1000,10000,100000 --out results/eval/latency_scaling.json

Prefill: N allowed calls through the real Firewall.handle into a fresh file-backed ledger (100 calls per conversation, so the ledger looks
like many sessions, not one), then the ledger is closed and reopened, as a restarted server would.
Measured, on that ledger:
  handle       the published method unchanged: 1,050 distinct allowed calls, the first 50 discarded
  transaction  the same call inside an explicit transaction: begin_transaction + handle + end_transaction, timed together;
               210 calls (--tx-calls), the first 10 discarded (each call is its own transaction)
Power state and load are recorded with each run; compare sizes within one run, not across power states.
"""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from panel_firewall.firewall.engine import Firewall  # noqa: E402
from panel_firewall.firewall.ledger import Ledger  # noqa: E402
from panel_firewall.firewall.receipts import Signer, generate_key  # noqa: E402
from panel_firewall.firewall.types import Action  # noqa: E402
from tests.fw_helpers import FakeConnector  # noqa: E402
from tests.fw_helpers import policy as mkpolicy  # noqa: E402


def sh(cmd: str) -> str:
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        return "unknown"


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def stats(ns):
    ms = [x / 1e6 for x in ns]
    return {"n": len(ms), "p50_ms": round(statistics.median(ms), 4), "p95_ms": round(pct(ms, 95), 4), "p99_ms": round(pct(ms, 99), 4),
            "max_ms": round(max(ms), 4)}


def build(n: int, d: Path, key) -> Path:
    path = d / f"ledger-{n}.sqlite"
    fw = Firewall(mkpolicy({"fake.pay": {"max_amount": 10**9, "consent_over_amount": 10**9}}), Ledger(path), Signer.load(key),
                  [FakeConnector()], mode="auto")
    for i in range(n):
        assert fw.handle(Action("fake.pay", {"amount": 1 + i % 997, "ref": f"pre{i}"}, f"pre-{i // 100}")).status == "executed"
    fw.ledger.close()
    return path


def receipts(path: Path) -> int:
    import sqlite3
    con = sqlite3.connect(path)
    try:
        return con.execute("SELECT COUNT(*) FROM events WHERE event='receipt'").fetchone()[0]
    finally:
        con.close()


def measure(path: Path, key, tx_calls: int = 210) -> dict:
    fw = Firewall(mkpolicy({"fake.pay": {"max_amount": 10**9, "consent_over_amount": 10**9}}), Ledger(path), Signer.load(key),
                  [FakeConnector()], mode="auto")
    ns = []
    for i in range(1050):
        act = Action("fake.pay", {"amount": 1 + i}, "lat")
        t0 = time.perf_counter_ns()
        o = fw.handle(act)
        dt = time.perf_counter_ns() - t0
        assert o.status == "executed"
        if i >= 50:
            ns.append(dt)
    tx = []
    for i in range(tx_calls):
        act = Action("fake.pay", {"amount": 1 + i, "ref": f"tx{i}"}, f"txc{i}")
        t0 = time.perf_counter_ns()
        fw.begin_transaction(f"bench-{i}")
        o = fw.handle(act)
        fw.end_transaction(f"bench-{i}")
        dt = time.perf_counter_ns() - t0
        assert o.status == "executed"
        if i >= 10:
            tx.append(dt)
    fw.ledger.close()
    return {"handle": stats(ns), "transaction": stats(tx)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="1000,10000,100000")
    ap.add_argument("--out", required=True)
    ap.add_argument("--tx-calls", type=int, default=210, help="explicit-transaction calls per size, the first 10 discarded")
    a = ap.parse_args()
    tmp = Path(tempfile.mkdtemp(prefix="panel-lat-scale-"))
    key = generate_key(tmp / "k.pem")
    out = {"machine": {"model": sh("sysctl -n hw.model"), "cpu": sh("sysctl -n machdep.cpu.brand_string"), "cores": sh("sysctl -n hw.ncpu"),
                       "os": sh("sw_vers -productVersion"), "python": sys.version.split()[0], "platform": platform.platform()},
           "commit": sh(f"git -C {ROOT} rev-parse --short HEAD"), "method": __doc__.split("\n\n", 2)[2].strip(), "runs": []}
    for n in [int(x) for x in a.sizes.split(",")]:
        t0 = time.time()
        path = build(n, tmp, key)
        built = round(time.time() - t0, 1)
        power = sh("pmset -g batt | head -1")
        before = receipts(path)
        r = measure(path, key, a.tx_calls)
        row = {"prefill_calls": n, "receipts_before": before, "prefill_seconds": built, "power": power,
               "battery": sh("pmset -g batt | sed -n 2p"), "load_avg": sh("sysctl -n vm.loadavg"), **r}
        out["runs"].append(row)
        print(json.dumps(row), flush=True)
        path.unlink()
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
