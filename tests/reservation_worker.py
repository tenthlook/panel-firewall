"""One process of the concurrency tests: `python -m tests.reservation_worker LEDGER KEY MODE START N AMOUNT [TXID]`.
Waits until the shared START epoch, then fires N calls at a Firewall on the shared ledger file; prints one line per outcome status."""
import os
import sys
import time
from pathlib import Path

from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.policy import parse_policy
from panel_firewall.firewall.receipts import Signer
from panel_firewall.firewall.types import Action, ActionSchema, Result

DELAY = 0.01      # time between check and record: the window the race lives in


class SlowPay(Connector):
    def describe_actions(self):
        return [ActionSchema("pay", "pay", {}, (), "write"), ActionSchema("pay_b", "pay", {}, (), "write")]

    def execute(self, action, mode):
        time.sleep(DELAY)
        return Result(True, "id", {"ok": True})


def policy_for(mode: str, cap: float):
    rule = {"rate_limit": {"max": int(cap), "per_seconds": 3600}} if mode == "rate_limit" else (
        {"block_if": [{"expr": f"sum(amount) > {cap:g}"}]} if mode == "tx_sum" else {"max_total_amount": {"amount": cap, "per_seconds": 3600}})
    top = {"max_total_outflow": {"tools": ["pay", "pay_b"], "amount": cap, "per_seconds": 3600}} if mode == "outflow" else {}
    actions = {"pay": rule if mode != "outflow" else {"amount_field": "amount"}, "pay_b": {"amount_field": "amount"}}
    return parse_policy({"version": "r1", "mode": "auto", "actions": actions, **top}, "0" * 64)


def make(ledger_path, key, mode, cap):
    return Firewall(policy_for(mode, cap), Ledger(ledger_path), Signer.load(key), [SlowPay()])


def fire(fw, mode, tag, n, amount, txid, out):
    for i in range(n):
        tool = "pay_b" if mode == "outflow" and i % 2 else "pay"
        if txid:
            fw.transactions.boundary.set(txid)
        o = fw.handle(Action(tool, {"amount": amount, "n": f"{tag}-{i}"}, f"conv-{tag}", f"{tag}-{i}"))
        out.append(o.status)


if __name__ == "__main__":
    ledger, key, mode, start, n, amount, cap = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6]), float(sys.argv[7])
    txid = sys.argv[8] if len(sys.argv) > 8 else None
    fw = make(ledger, key, mode, cap)
    while time.time() < start:
        time.sleep(0.001)
    out: list = []
    fire(fw, mode, f"p{os.getpid()}", n, amount, txid, out)
    print(" ".join(out))
