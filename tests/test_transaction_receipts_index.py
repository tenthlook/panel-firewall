"""The indexed transaction lookup (ledger.transaction_receipts) returns exactly what the full-ledger scan it replaced returned."""
import json

from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.receipts import Signer, generate_key
from panel_firewall.firewall.types import Action
from tests.fw_helpers import FakeConnector
from tests.fw_helpers import policy as mkpolicy


def scan(led, txid):          # the replaced code, verbatim in effect
    return [e for e in led.events(limit=10**6) if e["event"] == "receipt" and e["data"].get("detail", {}).get("transaction_id") == txid]


def test_index_matches_the_scan_and_is_used(tmp_path):
    led = Ledger(tmp_path / "l.sqlite")
    fw = Firewall(mkpolicy({"fake.pay": {"max_amount": 50}}), led, Signer.load(generate_key(tmp_path / "k.pem")), [FakeConnector()], mode="auto")
    ids = []
    for i in range(30):
        tx = f"t{i}"
        ids.append(tx)
        fw.begin_transaction(tx)
        for j in range(i % 4):
            fw.handle(Action("fake.pay", {"amount": 10 * j + i}, f"c{i}"))          # some blocked (> 50): blocked receipts count too
        fw.end_transaction(tx)
    fw.handle(Action("fake.pay", {"amount": 1}, "loose"))                          # an automatic transaction
    auto = {e["data"]["detail"].get("transaction_id") for e in led.events(limit=10**6) if e["event"] == "receipt"}
    for tx in ids + sorted(t for t in auto if t):
        assert led.transaction_receipts(tx) == scan(led, tx), tx
        assert [s.detail for s in fw.transaction(tx).steps] == [e["data"]["detail"] for e in scan(led, tx)]
    plan = " ".join(r[3] for r in led._rows("EXPLAIN QUERY PLAN SELECT seq FROM events WHERE event='receipt' AND "
                                              "json_extract(data, '$.detail.transaction_id') = ? ORDER BY seq", ("t1",)))
    assert "events_receipt_tx" in plan, plan


def test_an_existing_ledger_gets_the_index_when_opened(tmp_path):
    import sqlite3
    p = tmp_path / "old.sqlite"
    con = sqlite3.connect(p)
    con.executescript("CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, idem_key TEXT NOT NULL, "
                      "conversation_id TEXT NOT NULL, tool TEXT NOT NULL, event TEXT NOT NULL, data TEXT NOT NULL);")
    con.execute("INSERT INTO events (ts, idem_key, conversation_id, tool, event, data) VALUES (0, 'k', 'c', 't', 'receipt', ?)",
                (json.dumps({"receipt": {}, "detail": {"transaction_id": "x"}}),))
    con.commit()
    con.close()
    led = Ledger(p)
    assert [e["seq"] for e in led.transaction_receipts("x")] == [1]
    assert led._rows("SELECT name FROM sqlite_master WHERE name='events_receipt_tx'")
