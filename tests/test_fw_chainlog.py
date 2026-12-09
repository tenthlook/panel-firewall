"""verify-log: valid chain, deleted / tampered / reordered receipts with the exact break index, truncation via checkpoint, parallel writers."""
import json
import sqlite3
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

from panel_firewall.firewall.chainlog import make_checkpoint, verify_log
from panel_firewall.firewall.cli import main
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.receipts import GENESIS, load_public_key
from panel_firewall.firewall.types import canonical
from tests.fw_helpers import act, make_fw, pubkey_path
from tests.test_fw_receipts import _attack, _receipt_seqs

ROOT = Path(__file__).resolve().parents[1]


def _fw(path):
    fw = make_fw()
    fw.ledger = Ledger(path)
    return fw


def _chain(tmp_path, n=6):
    fw = _fw(tmp_path / "l.db")
    for i in range(n):
        fw.handle(act(amount=1 + i, key=f"k{i}"))
    return fw, str(tmp_path / "l.db")


def _pub():
    return load_public_key(pubkey_path())


def test_valid_chain_starts_at_genesis_and_verifies(tmp_path, capsys):
    fw, led = _chain(tmp_path)
    rs = fw.ledger.receipts()
    assert rs[0]["prev_receipt_sha256"] == GENESIS
    r = verify_log(rs, _pub())
    assert r.ok and r.count == 6 and r.break_index is None
    assert main(["verify-log", "--ledger", led, "--pubkey", pubkey_path()]) == 0
    assert "VALID: 6 receipts" in capsys.readouterr().out


def test_deleting_a_middle_receipt_reports_the_exact_index(tmp_path, capsys):
    fw, led = _chain(tmp_path)
    _attack(led, "DELETE FROM events WHERE seq=?", _receipt_seqs(led)[2])      # the third receipt (index 2)
    rs = Ledger(led).receipts()
    r = verify_log(rs, _pub())
    assert not r.ok and r.break_index == 2 and "deleted, inserted or reordered" in r.reason      # receipt now at index 2 points at the missing one
    assert main(["verify-log", "--ledger", led, "--pubkey", pubkey_path()]) == 1
    assert "BROKEN at receipt index 2" in capsys.readouterr().out


def test_tampering_with_one_receipt_reports_that_receipt(tmp_path):
    fw, led = _chain(tmp_path)
    seq = _receipt_seqs(led)[3]
    c = sqlite3.connect(led)
    forged = json.loads(c.execute("SELECT data FROM events WHERE seq=?", (seq,)).fetchone()[0])
    c.close()
    forged["receipt"]["verdict"] = "BLOCKED" if forged["receipt"]["verdict"] == "ALLOWED" else "ALLOWED"
    _attack(led, "UPDATE events SET data=? WHERE seq=?", canonical(forged), seq)
    r = verify_log(Ledger(led).receipts(), _pub())
    assert not r.ok and r.break_index == 3 and "edited" in r.reason


def test_reordering_two_receipts_fails(tmp_path):
    fw, led = _chain(tmp_path)
    a, b = _receipt_seqs(led)[1:3]
    c = sqlite3.connect(led)
    da = c.execute("SELECT data FROM events WHERE seq=?", (a,)).fetchone()[0]
    db = c.execute("SELECT data FROM events WHERE seq=?", (b,)).fetchone()[0]
    c.close()
    _attack(led, "UPDATE events SET data=? WHERE seq=?", db, a)       # swap the two stored receipts
    _attack(led, "UPDATE events SET data=? WHERE seq=?", da, b)
    r = verify_log(Ledger(led).receipts(), _pub())
    assert not r.ok and r.break_index == 1


def test_truncation_is_invisible_without_a_checkpoint_and_caught_with_one(tmp_path):
    fw, led = _chain(tmp_path)
    cp = make_checkpoint(fw.ledger.receipts(), fw.signer, "2026-01-01T00:00:00Z")
    assert verify_log(fw.ledger.receipts(), _pub(), cp).ok
    _attack(led, "DELETE FROM events WHERE seq=?", _receipt_seqs(led)[-1])       # delete the receipt for the last action
    rs = Ledger(led).receipts()
    assert verify_log(rs, _pub()).ok                                             # documented limit without a checkpoint
    r = verify_log(rs, _pub(), cp)
    assert not r.ok and "truncated" in r.reason and r.break_index == 5


def test_checkpoint_cannot_be_forged_or_edited(tmp_path):
    fw, led = _chain(tmp_path)
    cp = make_checkpoint(fw.ledger.receipts(), fw.signer, "2026-01-01T00:00:00Z")
    cp["count"] = 3
    assert not verify_log(fw.ledger.receipts(), _pub(), cp).ok


def test_cli_checkpoint_roundtrip(tmp_path):
    fw, led = _chain(tmp_path)
    cpf = str(tmp_path / "cp.json")
    assert main(["checkpoint", "--ledger", led, "--key", fw.signer.path, "--out", cpf]) == 0
    assert main(["verify-log", "--ledger", led, "--pubkey", pubkey_path(), "--checkpoint", cpf]) == 0
    _attack(led, "DELETE FROM events WHERE seq=?", _receipt_seqs(led)[-1])
    assert main(["verify-log", "--ledger", led, "--pubkey", pubkey_path(), "--checkpoint", cpf]) == 1


def test_many_threads_on_one_shared_ledger_do_not_fork_the_chain(tmp_path):
    fw = _fw(tmp_path / "l.db")
    N, M = 24, 15
    barrier = threading.Barrier(N)
    errs = []

    def go(i):
        barrier.wait()
        try:
            for j in range(M):
                fw.handle(act(amount=1 + (j % 5), key=f"t{i}-{j}"))
        except Exception as e:      # pragma: no cover
            errs.append(e)
    ts = [threading.Thread(target=go, args=(i,)) for i in range(N)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs
    rs = Ledger(tmp_path / "l.db").receipts()
    assert len(rs) == N * M
    r = verify_log(rs, _pub())
    assert r.ok, r.errors[:3]
    assert len({x["prev_receipt_sha256"] for x in rs}) == len(rs)         # no two receipts share a parent: no fork


def test_separate_processes_writing_one_ledger_do_not_fork_the_chain(tmp_path):
    led = tmp_path / "l.db"
    _fw(led)
    script = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(ROOT)!r})
        from tests.test_fw_chainlog import _fw
        from tests.fw_helpers import act
        fw = _fw({str(led)!r})
        for j in range(12):
            fw.handle(act(amount=1 + j % 5, key=f"p{{sys.argv[1]}}-{{j}}"))
    """)
    procs = [subprocess.Popen([sys.executable, "-c", script, str(i)], cwd=ROOT) for i in range(6)]
    assert [p.wait(timeout=120) for p in procs] == [0] * 6
    rs = Ledger(led).receipts()
    assert len(rs) == 72
    r = verify_log(rs)      # each child process generated its own test key, so check hash-chain consistency, not a pinned key
    assert r.ok, r.errors[:3]
    assert len({x["prev_receipt_sha256"] for x in rs}) == 72
