"""Open-core boundary (spec/interfaces/README.md): the control plane is a client of four public interfaces and nothing else, and it is never in the decision path."""
import ast
import threading
from pathlib import Path

import pytest

from panel_firewall import interfaces
from panel_firewall.firewall.cloud import CloudError, CloudSync
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.types import Action
from tests.fw_helpers import FakeConnector, make_fw, policy, signer

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "panel_firewall"
CLOUD = PKG / "firewall" / "cloud.py"

# What the control-plane connector may import from Panel: the interfaces, shared value types, and the pure policy/summary helpers its own wire format needs.
ALLOWED_PANEL_IMPORTS = {"panel_firewall.interfaces", "panel_firewall.firewall.types", "panel_firewall.firewall.policy", "panel_firewall.firewall.summary"}
# The one documented exception: opt-in local telemetry and threat-feed pulls still reach the local ledger. They are open-core features (not the paid plane) living in the same file.
# Tracked here so it cannot grow: these two methods, and no others, may touch the raw firewall.
EXCEPTION_METHODS = {"upload_telemetry", "pull_threat_feed"}
EXCEPTION_IMPORTS = {"panel_firewall.firewall.telemetry", "panel_firewall.firewall.learn"}
RAW_ATTRS = {"ledger", "connectors", "signer", "transactions", "_db", "handle", "_receipt", "rollback_plan", "begin_transaction", "end_transaction"}


def _funcs(tree):
    return {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _imports(node):
    out = []
    for n in ast.walk(node):
        if isinstance(n, ast.ImportFrom) and n.module and n.module.startswith("panel_firewall"):
            out.append(n.module if n.module != "panel_firewall.firewall" else "panel_firewall.firewall." + n.names[0].name)
    return out


def test_there_is_no_privileged_ee_directory():
    assert not [p for p in ROOT.rglob("*") if p.name in ("ee", "enterprise", "ee_only") and ".venv" not in p.parts and ".git" not in p.parts and "node_modules" not in p.parts and p.is_dir()]


def test_control_plane_connector_imports_only_public_interfaces():
    tree = ast.parse(CLOUD.read_text())
    fs = _funcs(tree)
    exc_nodes = [fs[m] for m in EXCEPTION_METHODS]
    exc_ids = {id(x) for n in exc_nodes for x in ast.walk(n)}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module and n.module.startswith("panel_firewall"):
            mods = [n.module] if n.module != "panel_firewall.firewall" else [f"panel_firewall.firewall.{a.name}" for a in n.names]
            for m in mods:
                ok = any(m == a or m.startswith(a + ".") for a in ALLOWED_PANEL_IMPORTS) or (id(n) in exc_ids and m in EXCEPTION_IMPORTS)
                assert ok, f"cloud.py line {n.lineno} imports {m}: the control plane may use only the four public interfaces (and shared types)"


def test_control_plane_connector_never_touches_the_raw_firewall():
    tree = ast.parse(CLOUD.read_text())
    exc_ids = {id(x) for m in EXCEPTION_METHODS for x in ast.walk(_funcs(tree)[m])}
    bad = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and id(n) not in exc_ids:
            if n.attr in RAW_ATTRS and isinstance(n.value, ast.Attribute) and n.value.attr in ("fw", "_fw"):
                bad.append((n.lineno, n.attr))
            if isinstance(n.value, ast.Name) and n.value.id in ("fw", "firewall") and n.attr in RAW_ATTRS | {"policy", "mode"}:
                bad.append((n.lineno, n.attr))
            if isinstance(n.value, ast.Attribute) and n.value.attr == "fw" and isinstance(n.value.value, ast.Name) and n.value.value.id == "self":
                bad.append((n.lineno, "self.fw." + n.attr))
    assert not bad, f"cloud.py reaches into the firewall outside the public interfaces / the documented exception: {bad}"


def test_enforcement_point_handed_to_a_control_plane_exposes_only_the_four_interfaces():
    ep = interfaces.attach(make_fw())
    assert set(interfaces.EnforcementPoint.__slots__) == {"policy", "receipts", "holds", "rollback"}
    assert not hasattr(ep, "ledger") and not hasattr(ep, "connectors") and not hasattr(ep, "handle") and not hasattr(ep, "__dict__")


DECISION_PATH = ["engine", "policy", "expr", "ledger", "connector", "receipts", "transactions", "sqlguard", "anomaly", "types", "bundle", "state_capture", "rollback", "jcs"]
NETWORK = {"httpx", "requests", "urllib", "urllib.request", "socket", "http", "http.client", "webbrowser", "websockets", "aiohttp"}


@pytest.mark.parametrize("mod", DECISION_PATH)
def test_the_decision_path_cannot_reach_the_control_plane_or_the_network(mod):
    tree = ast.parse((PKG / "firewall" / f"{mod}.py").read_text())
    for n in ast.walk(tree):
        names = [a.name for a in n.names] if isinstance(n, ast.Import) else ([n.module] + [f"{n.module}.{a.name}" for a in n.names]) if isinstance(n, ast.ImportFrom) and n.module else []
        for m in names:
            assert m.split(".")[0] not in {x.split(".")[0] for x in NETWORK}, f"{mod}.py imports {m}: the decision path must not do network I/O"
            assert "firewall.cloud" not in m and "panel_firewall.interfaces" not in m and not m.endswith(".cloud"), f"{mod}.py imports the control plane ({m})"


class DeadClient:
    """A control plane that is unreachable: every call fails, and counts."""
    def __init__(self):
        self.calls = 0

    def __getattr__(self, name):
        def f(*a, **k):
            self.calls += 1
            raise CloudError("control plane unreachable")
        return f


def test_enforcement_continues_on_the_last_good_policy_when_the_control_plane_is_down(tmp_path):
    fw = make_fw()
    client = DeadClient()
    sync = CloudSync.__new__(CloudSync)
    sync.client, sync.ep, sync.fw, sync.clock = client, interfaces.attach(fw), fw, __import__("time").time
    sync._registered, sync.online, sync.state = {}, True, None
    before = fw.policy.sha256
    # the sync worker failing in every possible way must not touch the engine
    for fn in (sync.register_pending,):
        try:
            fn()
        except Exception:
            pass
    sync._offline(CloudError("down"))
    results = [fw.handle(Action("fake.pay", {"amount": a}, "c", f"k{i}")).status for i, a in enumerate((10, 60, 500))]
    assert results == ["executed", "needs_consent", "blocked"]          # decided locally, by the policy in force
    assert fw.policy.sha256 == before and client.calls == 0              # and the decision path never called the control plane


def test_a_slow_control_plane_does_not_slow_decisions():
    """handle() has no code path to the client at all (see the import test); here, a sync worker stuck inside a hung call does not block it."""
    fw = make_fw()
    release = threading.Event()

    class Hung:
        def __getattr__(self, n):
            return lambda *a, **k: release.wait(5)

    sync = CloudSync.__new__(CloudSync)
    sync.client, sync.ep, sync.fw, sync.clock, sync._registered, sync.online = Hung(), interfaces.attach(fw), fw, __import__("time").time, {}, True
    t = threading.Thread(target=lambda: [sync.client.events([]) for _ in range(1)], daemon=True)
    t.start()
    import time
    t0 = time.perf_counter()
    for i in range(20):
        assert fw.handle(Action("fake.pay", {"amount": 1}, "c", f"s{i}")).status == "executed"
    assert time.perf_counter() - t0 < 2.0
    release.set()


def test_interface_versions_are_declared_documented_and_consistent():
    import importlib
    for name, ver in interfaces.VERSIONS.items():
        assert importlib.import_module(f"panel_firewall.interfaces.{name}").VERSION == ver
        doc = (ROOT / "spec" / "interfaces" / name.replace("_", "-").replace("receipt-stream", "receipt-stream")).with_suffix(".md").read_text()
        assert f"version {ver}" in doc.lower().split("\n", 1)[0], f"{name}: the document's title must state version {ver}"


def test_approval_cannot_be_replayed_against_a_different_action():
    fw = Firewall(policy({"fake.pay": {"consent_over_amount": 10}}), Ledger(":memory:"), signer(), [FakeConnector()])
    held = fw.handle(Action("fake.pay", {"amount": 50}, "c", "a"))
    ep = interfaces.attach(fw)
    ok, msg = ep.holds.decide(held.approval_id, "approve", "alice", "0" * 64)          # a hash of some OTHER action
    assert not ok and "different action" in msg
    sha = ep.holds.list()[0]["action_sha"]
    assert ep.holds.decide(held.approval_id, "approve", "alice", sha)[0]
    assert fw.handle(Action("fake.pay", {"amount": 50}, "c", "a")).status == "executed"
    # the approval is for that exact call: the same key with different arguments is refused outright
    assert fw.handle(Action("fake.pay", {"amount": 99}, "c", "a")).status == "blocked"
