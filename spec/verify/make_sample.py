#!/usr/bin/env python3
"""Rebuilds the sample evidence in this directory, byte for byte (fixed key, fixed clock). Needs panel-firewall installed; the verifier does not.

  python3 make_sample.py        # rewrites sample/, sample-tampered/, sample-truncated/

SAMPLE KEY ONLY: the signing seed below is public, so these receipts prove nothing about anyone. They exist so you can watch the verifier work.
"""
import base64
import contextlib
import datetime as dt
import json
from pathlib import Path

import yaml

from panel_firewall.firewall.chainlog import make_checkpoint
from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.policy import parse_policy
from panel_firewall.firewall.receipts import Signer
from panel_firewall.firewall.types import Action, ActionSchema, Result, sha256_hex
from tenthlook_core import crypto

HERE = Path(__file__).resolve().parent
SEED = base64.b64encode(bytes([0x42]) * 32).decode()          # PUBLIC sample seed
DAY = dt.datetime(2026, 12, 8, 9, 0, tzinfo=dt.timezone.utc)   # a Tuesday

POLICY_A = """version: refunds-v1
mode: auto
default_allow: false
actions:
  support.lookup_order: {risk: read}
  support.refund: {risk: write, max_amount: 500}
"""
POLICY_B = """version: refunds-v2
mode: auto
default_allow: false
actions:
  support.lookup_order: {risk: read}
  support.refund: {risk: write, max_amount: 500, consent_over_amount: 50}
"""


class Desk(Connector):
    def describe_actions(self):
        return [ActionSchema("support.lookup_order", "look up", {}, (), "read"), ActionSchema("support.refund", "refund", {}, (), "write")]

    def execute(self, action, mode):
        return Result(True, "re_" + action.key()[-6:], {"ok": True})


def pol(text):
    p = parse_policy(yaml.safe_load(text), sha256_hex(text))
    p.text = text
    return p


@contextlib.contextmanager
def _deterministic_ids():
    """Receipt ids and automatic transaction ids are random UUIDs in production. For a reproducible sample they come from a counter instead."""
    import itertools
    import uuid

    import panel_firewall.firewall.transactions as tx
    import tenthlook_core.receipt as core
    n = itertools.count(1)
    fake = lambda: uuid.UUID(int=next(n))
    saved = (tx.uuid4, core.uuid)
    tx.uuid4 = fake
    core.uuid = type("U", (), {"uuid4": staticmethod(fake)})
    try:
        yield
    finally:
        tx.uuid4, core.uuid = saved


def build(tmp: Path):
    with _deterministic_ids():
        return _build(tmp)


def _build(tmp: Path):
    now = [DAY.timestamp()]
    tick = lambda: now.__setitem__(0, now[0] + 60) or now[0]
    led = Ledger(tmp / "sample.sqlite", clock=lambda: now[0])
    signer = Signer(SEED, crypto.public_from_private(SEED)[:16], "sample")
    fw = Firewall(pol(POLICY_A), led, signer, [Desk()], clock=lambda: now[0], capture_state=True)
    h = lambda tool, **a: fw.handle(Action(tool, a, "sample-agent", "k-" + "-".join(map(str, a.values()))))
    h("support.lookup_order", order_id="1042"); tick()
    h("support.refund", order_id="1042", amount=80); tick()
    h("support.refund", order_id="1043", amount=450); tick()
    h("support.refund", order_id="1044", amount=520); tick()            # blocked: over the $500 cap
    now[0] = (DAY + dt.timedelta(hours=4, minutes=30)).timestamp()      # 13:30: the policy is tightened
    fw.policy = pol(POLICY_B)
    h("support.lookup_order", order_id="1050"); now[0] = (DAY + dt.timedelta(hours=5, minutes=2)).timestamp()      # 14:02
    held = h("support.refund", order_id="1051", amount=80)              # held under v2 (over $50), would have run under v1
    tick(); led.approve(held.approval_id, "alice@example.com"); tick()
    h("support.refund", order_id="1051", amount=80); tick()             # the same action, now approved by a human
    h("support.refund", order_id="1052", amount=450); tick()            # blocked? no: held under v2
    h("support.refund", order_id="1053", amount=900); tick()            # blocked: over the cap
    return led, signer


def dump(path: Path, receipts, details, cp, pub, history):
    path.mkdir(parents=True, exist_ok=True)
    (path / "log.json").write_text(json.dumps(receipts, indent=1) + "\n")
    if details is not None:
        (path / "details.json").write_text(json.dumps(details, indent=1) + "\n")
    (path / "checkpoint.json").write_text(json.dumps(cp, indent=1) + "\n")
    (path / "pubkey.txt").write_text(pub + "\n")
    (path / "policy_history.json").write_text(json.dumps(history, indent=1) + "\n")


def main():
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        led, signer = build(Path(t))
        rs, ds = led.receipts(), led.receipt_details()
        cp = make_checkpoint(rs, signer, "2026-12-08T18:00:00Z")
        hist = [dict(zip(("sha256", "version", "valid_from", "recorded_at", "text"), r))
                for r in led._db.execute("SELECT sha256, version, valid_from, recorded_at, text FROM policy_versions ORDER BY id")]
        dump(HERE / "sample", rs, ds, cp, signer.pubkey, hist)
        bad = json.loads(json.dumps(rs))
        i = next(i for i, r in enumerate(bad) if r["verdict"] == "BLOCKED")
        bad[i]["verdict"] = "ALLOWED"                                   # someone rewrites a refusal into an approval
        dump(HERE / "sample-tampered", bad, ds, cp, signer.pubkey, hist)
        dump(HERE / "sample-truncated", rs[:-3], ds[:-3], cp, signer.pubkey, hist)   # the three newest receipts are gone; the checkpoint remembers
        led._db.close()
    print(f"wrote {len(rs)} receipts; tampered receipt #{i + 1}; truncated to {len(rs) - 3}")


if __name__ == "__main__":
    main()
