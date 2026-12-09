"""trace_sha256 uses RFC 8785 JCS, so it can be recomputed outside Python. Node is the second implementation."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from panel_firewall.firewall import jcs
from panel_firewall.firewall.ledger import Ledger
from tests.fw_helpers import act, make_fw

V = Path(__file__).resolve().parents[1] / "spec" / "vectors"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node not installed")


def node(*args):
    p = subprocess.run([NODE, str(V / "jcs_node.mjs"), *map(str, args)], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    return p.stdout.splitlines()


@needs_node
def test_python_jcs_equals_node_on_the_hard_values():
    values = json.loads((V / "jcs_values.json").read_text())
    assert [jcs.canonicalize(v) for v in values] == node("--canon", V / "jcs_values.json")


def test_known_ecmascript_number_forms():
    assert [jcs.number(x) for x in (5.0, 1e21, 1e20, 1e-7, 1e-6, -0.0, 0.1 + 0.2, 2 ** 53)] == [
        "5", "1e+21", "100000000000000000000", "1e-7", "0.000001", "0", "0.30000000000000004", "9007199254740992"]


@needs_node
def test_trace_sha256_of_a_real_log_is_reproduced_by_node(tmp_path):
    fw = make_fw(clock=lambda: 1_800_000_000.0)               # an integral-valued float time: the case Python's repr gets wrong for JCS
    fw.ledger = Ledger(tmp_path / "l.db", clock=lambda: 1_800_000_000.0)
    for i in range(5): fw.handle(act(amount=1.5 + i, key=f"k{i}"))
    (tmp_path / "d.json").write_text(json.dumps(fw.ledger.receipt_details()))
    expected = [r["trace_sha256"] for r in fw.ledger.receipts()]
    assert node(tmp_path / "d.json") == expected
    assert 1_800_000_000.0 == fw.ledger.receipt_details()[0]["timestamp"]


def test_the_vectors_pin_the_python_output_even_without_node():
    values = json.loads((V / "jcs_values.json").read_text())
    pinned = (V / "jcs_expected.txt").read_text().splitlines()
    assert [jcs.canonicalize(v) for v in values] == pinned
