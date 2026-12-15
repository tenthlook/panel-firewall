"""Check, execute and record are not three separate steps: a step RESERVES its delta in the same write as the check.

Every test here fires calls in parallel (threads on one Firewall, or separate processes on one ledger file) with a pause between
check and record, so on a firewall without reservations every call reads the same "nothing spent yet" and all of them pass."""
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.types import Action, ActionSchema, Result
from tests import fw_helpers
from tests.reservation_worker import make, policy_for

THREADS, PROCS = 24, 6
AMOUNT, CAP = 40, 200            # exactly 5 of $40 fit under a $200 cap


def run_threads(fw, mode, txid=None, n=THREADS):
    out, gate = [], threading.Barrier(n)

    def one(i):
        if txid:
            fw.transactions.boundary.set(txid)
        gate.wait()
        tool = "pay_b" if mode == "outflow" and i % 2 else "pay"
        return fw.handle(Action(tool, {"amount": AMOUNT, "n": i}, f"c{i}", f"k{i}")).status

    with ThreadPoolExecutor(n) as ex:
        out = list(ex.map(one, range(n)))
    return out


def run_procs(tmp_path, mode, txid=None, procs=PROCS, per=4):
    key = fw_helpers._KEY
    ledger = tmp_path / "ledger.db"
    fw = make(ledger, key, mode, CAP)
    if txid:
        fw.begin_transaction(txid)
        fw.transactions.boundary.set(None)
    start = time.time() + 3
    ps = [subprocess.Popen([sys.executable, "-m", "tests.reservation_worker", str(ledger), str(key), mode, str(start), str(per), str(AMOUNT), str(CAP), *([txid] if txid else [])],
                           stdout=subprocess.PIPE, text=True, cwd=fw_helpers.ROOT) for _ in range(procs)]
    outs = [p.communicate(timeout=120)[0].split() for p in ps]
    assert all(p.returncode == 0 for p in ps)
    return fw, [s for o in outs for s in o]


def executed(statuses):
    return sum(1 for s in statuses if s == "executed")


MODES = ["max_total_amount", "tx_sum", "outflow"]


def thread_fw(mode, tmp_path):
    return make(tmp_path / "t.db", fw_helpers._KEY, mode, CAP)


@pytest.mark.parametrize("mode", MODES)
def test_24_threads_exactly_the_right_number_pass(mode, tmp_path):
    fw = thread_fw(mode, tmp_path)
    txid = None
    if mode == "tx_sum":
        txid = "t1"
        fw.begin_transaction(txid)
    st = run_threads(fw, mode, txid)
    n_ok = executed(st)
    want = 5            # 5 x $40 = $200; rate_limit max=200 is calls, so use its own expectation below
    if mode == "rate_limit":
        want = CAP
        assert n_ok == THREADS            # 24 < 200 calls: nothing may be blocked
        return
    assert n_ok == want, (mode, st)
    assert sum(1 for s in st if s == "blocked") == THREADS - want


@pytest.mark.parametrize("mode", ["max_total_amount", "tx_sum", "outflow"])
def test_6_processes_exactly_the_right_number_pass(mode, tmp_path):
    txid = "t6" if mode == "tx_sum" else None
    fw, st = run_procs(tmp_path, mode, txid)
    assert len(st) == PROCS * 4
    assert executed(st) == 5, (mode, st)
    assert len(fw.ledger.executed_for("pay", 0)) + len(fw.ledger.executed_for("pay_b", 0)) == 5


def test_rate_limit_counts_parallel_calls(tmp_path):
    fw = make(tmp_path / "r.db", fw_helpers._KEY, "rate_limit", 5)
    st = run_threads(fw, "rate_limit")
    assert executed(st) == 5 and sum(1 for s in st if s == "blocked") == THREADS - 5


class FlakyPay(Connector):
    def __init__(self):
        self.fail = True

    def describe_actions(self):
        return [ActionSchema("pay", "pay", {}, (), "write")]

    def execute(self, action, mode):
        if self.fail and action.args.get("boom"):
            return Result(False, error="upstream 500")
        return Result(True, "id", {"ok": True})


def test_failed_execution_releases_its_reservation(tmp_path):
    from tests.reservation_worker import parse_policy
    pol = parse_policy({"version": "r", "mode": "auto", "actions": {"pay": {"max_total_amount": {"amount": 100, "per_seconds": 3600}}}}, "0" * 64)
    fw = Firewall(pol, Ledger(tmp_path / "f.db"), fw_helpers.signer(), [FlakyPay()])
    assert fw.handle(Action("pay", {"amount": 80, "boom": True}, "c", "a")).status == "failed"
    assert fw.ledger.active_reservations() == []                       # released, not leaked
    assert fw.handle(Action("pay", {"amount": 80}, "c", "b")).status == "executed"   # the failed $80 does not count against the cap
    assert fw.handle(Action("pay", {"amount": 80}, "c", "d")).status == "blocked"    # but the executed one does
    assert fw.ledger.active_reservations() == []


def test_blocked_and_held_calls_do_not_hold_a_reservation(tmp_path):
    from tests.reservation_worker import parse_policy
    pol = parse_policy({"version": "r", "mode": "auto", "actions": {"pay": {"consent_over_amount": 10, "max_total_amount": {"amount": 100, "per_seconds": 3600}}}}, "0" * 64)
    fw = Firewall(pol, Ledger(tmp_path / "h.db"), fw_helpers.signer(), [FlakyPay()])
    assert fw.handle(Action("pay", {"amount": 50}, "c", "h")).status == "needs_consent"
    assert fw.ledger.active_reservations() == []
    assert fw.handle(Action("pay", {"amount": 500}, "c", "x")).status == "blocked"
    assert fw.ledger.active_reservations() == []


def test_unknown_outcome_keeps_its_reservation(tmp_path):
    from tests.reservation_worker import parse_policy

    class Unknown(FlakyPay):
        def execute(self, action, mode):
            return Result(False, error="timeout", unknown=True)

    pol = parse_policy({"version": "r", "mode": "auto", "actions": {"pay": {"max_total_amount": {"amount": 100, "per_seconds": 3600}}}}, "0" * 64)
    fw = Firewall(pol, Ledger(tmp_path / "u.db"), fw_helpers.signer(), [Unknown()])
    fw.handle(Action("pay", {"amount": 80}, "c", "u"))
    # it may have happened, so the $80 still counts: a second $80 must not be allowed through
    assert fw.handle(Action("pay", {"amount": 80}, "c", "v")).status == "blocked"


def test_sequential_behaviour_unchanged(tmp_path):
    fw = thread_fw("max_total_amount", tmp_path)
    got = [fw.handle(Action("pay", {"amount": AMOUNT, "n": i}, "c", f"s{i}")).status for i in range(7)]
    assert got == ["executed"] * 5 + ["blocked"] * 2
    assert fw.ledger.active_reservations() == []
    assert "cumulative" in fw.handle(Action("pay", {"amount": 1, "n": 99}, "c", "z")).verdict.reasons[0]
