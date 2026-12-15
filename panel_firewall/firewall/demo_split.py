"""`usepanel demo --split`: the split-transaction attack, and what each layer does about it. No account, no network, no keys to set up.

Eight refunds of $40 are fired at the same moment. Each one is individually legal (the per-refund limit is $100). Together they are $320 against a $200 hourly
cap. Per-call authorization cannot see that, because every call, looked at alone, passes. A cumulative invariant can: it is checked against what the
calls admitted before it have already spent, and the amount is reserved in the same write as the check, so firing the calls in parallel does not help.

Part 1  per-call checks only (the cumulative cap switched off)  -> all eight go through, $320 out
Part 2  the same eight against the cumulative invariant        -> exactly five go through, three are refused
Part 3  recovery for what got through in part 1                -> a rollback plan, including a step that has no true inverse

The verdicts come from the real engine, the real ledger and the real signer. Only the payments backend is pretend.
"""
from __future__ import annotations

import sys
import tempfile
import threading
from pathlib import Path

from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.policy import parse_policy
from panel_firewall.firewall.receipts import Signer, generate_key, verify_receipt
from panel_firewall.firewall.rollback import rollback_plan
from panel_firewall.firewall.types import Action, ActionSchema, Result

N, AMOUNT, CAP = 8, 40, 200

ROLLBACK = {
    "compensatable": {"payments.refund": {"tool": "payments.reverse_refund", "args": {"refund_id": "$after.response.result_id", "amount": "$before.args.amount"}}},
    "irreversible": ["email.send_receipt"],
}


def policy(cumulative: bool) -> dict:
    refund = {"risk": "write", "amount_field": "amount", "max_amount": 100}              # every single refund is legal
    if cumulative:
        refund["max_total_amount"] = {"amount": CAP, "per_seconds": 3600}              # the invariant per-call authorization cannot express
    return {"version": "split-demo", "mode": "auto", "default_allow": False, "capture_state": True, "rollback": ROLLBACK,
            "actions": {"payments.refund": refund, "email.send_receipt": {"risk": "write"}}}


class Payments(Connector):
    name = "pretend-payments"

    def __init__(self):
        self.paid, self.emailed = [], []
        self._lock = threading.Lock()

    def describe_actions(self):
        return [ActionSchema("payments.refund", "refund an order", {"order_id": {"type": "string"}, "amount": {"type": "number"}}, ("order_id", "amount"), "write"),
                ActionSchema("email.send_receipt", "email the customer a refund receipt", {"order_id": {"type": "string"}}, ("order_id",), "write")]

    def execute(self, action, mode):
        import time
        time.sleep(0.01)             # the pause between "checked" and "recorded" in which a race lives
        with self._lock:
            (self.paid if action.tool == "payments.refund" else self.emailed).append(action.args)
            return Result(True, f"{'re' if action.tool == 'payments.refund' else 'em'}_{len(self.paid) + len(self.emailed):04d}", {"ok": True})


def _fire(fw: Firewall, tx: str, orders: list[str]) -> list:
    out, gate = [None] * len(orders), threading.Barrier(len(orders))

    def one(i, order):
        fw.transactions.boundary.set(tx)
        gate.wait()
        r = fw.handle(Action("payments.refund", {"order_id": order, "amount": AMOUNT}, f"agent-{i}", f"refund-{order}"))
        if r.status == "executed":
            fw.handle(Action("email.send_receipt", {"order_id": order}, f"agent-{i}", f"email-{order}"))
        out[i] = r

    ts = [threading.Thread(target=one, args=(i, o)) for i, o in enumerate(orders)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return out


def run_split(color: bool | None = None, out=sys.stdout) -> int:
    import logging
    logging.getLogger("panel_firewall.firewall").setLevel(logging.CRITICAL)
    color = out.isatty() if color is None else color
    c = (lambda code, s: f"\033[{code}m{s}\033[0m") if color else (lambda code, s: s)
    p = lambda s="": print(s, file=out)
    orders = [f"order-{1001 + i}" for i in range(N)]
    with tempfile.TemporaryDirectory(prefix="panel-split-") as d:
        d = Path(d)
        signer = Signer.load(generate_key(d / "demo.key"))
        p(c("1", "Panel: the split-transaction demo") + f"   {N} refunds of ${AMOUNT}, fired at the same instant, against a ${CAP}/hour cap")
        p(c("2", "Pretend payments backend; real policy engine, ledger and signer. Temporary key and ledger, deleted afterwards. No network, no account."))
        results = {}
        for part, cumulative, title in ((1, False, "Per-call authorization only"), (2, True, "With the cumulative invariant")):
            conn, ledger = Payments(), Ledger(d / f"ledger{part}.sqlite")
            fw = Firewall(parse_policy(policy(cumulative), "0" * 64), ledger, signer, [conn])
            tx = f"refund-batch-{part}"
            fw.begin_transaction(tx)
            res = _fire(fw, tx, orders)
            fw.end_transaction(tx)
            ok = sum(r.status == "executed" for r in res)
            results[part] = (fw, ledger, conn, ok)
            p()
            p(c("1;36", f"Part {part}: {title}"))
            p(f"  rule: each refund is checked on its own against a ${100} per-refund limit" + (f", AND against ${CAP} total in the last hour (reserved at check time)" if cumulative else "; there is no cumulative rule"))
            p(f"  every refund alone is legal: ${AMOUNT} < $100")
            p(f"  result: {c('1;32' if ok * AMOUNT <= CAP else '1;31', f'{ok} executed')}, {c('1;33' if N - ok else '2', f'{N - ok} refused')}   money out: ${ok * AMOUNT}   (cap ${CAP})")
            blocked = next((r for r in res if r.status == "blocked"), None)
            if blocked:
                p(c("2", f"  refusal: {blocked.verdict.reasons[0]}"))
        fw1, led1, conn1, ok1 = results[1]
        p()
        p(c("1;36", "Part 3: recovery for what got through in part 1"))
        p(f"  ${ok1 * AMOUNT} left the building and {len(conn1.emailed)} customers were emailed. `usepanel rollback` builds the plan from the signed before/after records:")
        plan = rollback_plan(fw1, "refund-batch-1")
        rev = [x for x in plan if x.tool]
        irr = [x for x in plan if x.warning]
        p(f"    {c('1;32', 'UNDO')}   {len(rev)} x payments.refund -> payments.reverse_refund(refund_id, ${AMOUNT})   (each one named by the receipt that created it)")
        p(f"    {c('1;31', 'NO INVERSE')}  {len(irr)} x email.send_receipt   {irr[0].warning if irr else ''}")
        p(c("2", "    An email that was sent cannot be unsent. Panel lists it as manual remediation instead of pretending, and does not run anything until you confirm the plan."))
        p()
        p(c("1", "Evidence"))
        for part in (1, 2):
            fw, led, conn, ok = results[part]
            rs = led.receipts()
            good = sum(1 for r in rs if not verify_receipt(r, signer.pubkey))
            p(f"  part {part}: {len(rs)} signed receipts, {good} verify, chain intact: {fw and __import__('panel_firewall.firewall.receipts', fromlist=['verify_chain']).verify_chain(rs, signer.pubkey).ok}")
        p(c("2", "Next: `usepanel verify-chain`, `usepanel rollback`, and spec/verify/ in the repo check receipts without trusting Panel."))
        for _, led, _, _ in results.values():
            led._db.close()
    return 0
