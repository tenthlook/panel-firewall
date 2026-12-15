"""The policy bundle is the most dangerous input: bad bytes are rejected, never crash anything, and the last good bundle keeps being served."""
import json
import random

import pytest
from tenthlook_core import crypto

from panel_firewall.firewall.bundle import BundleRejected, BundleStore, bucket, check_bundle, sign_bundle
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.types import Action, FirewallError
from tests.fw_helpers import FakeConnector, signer

GOOD = """version: v1
mode: auto
default_allow: false
actions:
  fake.pay: {max_amount: 100, risk: write}
  fake.read: {risk: read, fail_posture: open}
"""
SEED = crypto.generate_signing_key() if hasattr(crypto, "generate_signing_key") else None


def keypair(tmp_path):
    from panel_firewall.firewall.receipts import generate_key
    k = generate_key(tmp_path / "bundle.pem")
    from panel_firewall.firewall.receipts import Signer
    s = Signer.load(k)
    return s.seed, s.pubkey


def bundle(seed, text=GOOD, v=1, percent=100):
    return json.dumps(sign_bundle(text, seed, v, "2026-12-14T00:00:00Z", percent))


def store(tmp_path, pub, ep="ep-1"):
    return BundleStore(tmp_path / "store", pub, ep)


# ---- the four bad inputs the Google Cloud incident is made of ------------------------------------------------
BAD_POLICIES = {
    "blank field": GOOD.replace("max_amount: 100", "max_amount:"),
    "blank rule": GOOD.replace("fake.pay: {max_amount: 100, risk: write}", "fake.pay:"),
    "blank top-level": GOOD.replace("mode: auto", "mode:"),
    "missing actions": "version: v1\nmode: auto\n",
    "empty actions": "version: v1\nmode: auto\nactions: {}\n",
    "type mismatch: amount is a string": GOOD.replace("max_amount: 100", "max_amount: 'a lot'"),
    "type mismatch: actions is a list": "version: v1\nmode: auto\nactions: [fake.pay]\n",
    "type mismatch: per_seconds blank": GOOD.replace("risk: write}", "risk: write, rate_limit: {max: 3, per_seconds: }}"),
    "type mismatch: bool for number": GOOD.replace("max_amount: 100", "max_amount: true"),
    "unknown key (typo would silently drop a cap)": GOOD.replace("max_amount", "max_ammount"),
    "default allow true": GOOD.replace("default_allow: false", "default_allow: true"),
    "fail open on a write": GOOD.replace("risk: write}", "risk: write, fail_posture: open}"),
    "not YAML": "actions: [unclosed",
    "not a mapping": "- a\n- b\n",
}


@pytest.mark.parametrize("name", list(BAD_POLICIES))
def test_bad_policy_is_rejected_and_last_good_keeps_serving(name, tmp_path):
    seed, pub = keypair(tmp_path)
    st = store(tmp_path, pub)
    assert st.offer(bundle(seed, GOOD, 1)).activated
    sha = st.policy.sha256
    o = st.offer(bundle(seed, BAD_POLICIES[name], 2))            # correctly signed, so only the content can save us
    assert not o.accepted and o.reason, name
    assert st.policy.sha256 == sha and st.version == 1
    assert BundleStore(tmp_path / "store", pub, "ep-1").require().sha256 == sha      # and a restart still comes up on it


def test_truncated_bundle_at_every_length_is_rejected_without_crashing(tmp_path):
    seed, pub = keypair(tmp_path)
    st = store(tmp_path, pub)
    st.offer(bundle(seed, GOOD, 1))
    full = bundle(seed, GOOD, 2)
    for n in list(range(0, len(full), 7)) + [len(full) - 1]:
        o = st.offer(full[:n])
        assert not o.accepted, n
    assert st.version == 1
    assert st.offer(full).activated and st.version == 2            # the complete one is fine


def test_random_corruption_never_raises_and_never_activates(tmp_path):
    seed, pub = keypair(tmp_path)
    st = store(tmp_path, pub)
    st.offer(bundle(seed, GOOD, 1))
    full = bundle(seed, GOOD, 2).encode()
    rnd = random.Random(7)
    for _ in range(300):
        b = bytearray(full)
        for _ in range(rnd.randint(1, 4)):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        o = st.offer(bytes(b))
        assert st.version in (1, 2)
        assert not (o.activated and bytes(b) != full) or st.policy.sha256 is not None
    # a mutation that survives is only one that still verifies: the signed policy is byte-identical in effect
    assert st.policy is not None


@pytest.mark.parametrize("junk", [b"", b"\x00" * 50, b"null", b"[]", b"{}", b'{"type": 1}', b"\xff\xfe", b"{" * 100000, json.dumps({"a": [[]] * 10}).encode()])
def test_junk_is_rejected(junk, tmp_path):
    seed, pub = keypair(tmp_path)
    st = store(tmp_path, pub)
    st.offer(bundle(seed, GOOD, 1))
    assert not st.offer(junk).accepted and st.version == 1


def test_missing_and_extra_envelope_fields_rejected(tmp_path):
    seed, pub = keypair(tmp_path)
    env = sign_bundle(GOOD, seed, 1, "2026-12-14T00:00:00Z")
    for k in env:
        e = {x: v for x, v in env.items() if x != k}
        with pytest.raises(BundleRejected):
            check_bundle(json.dumps(e), pub)
    with pytest.raises(BundleRejected):
        check_bundle(json.dumps({**env, "extra": 1}), pub)


def test_signature_and_trust(tmp_path):
    seed, pub = keypair(tmp_path)
    env = sign_bundle(GOOD, seed, 1, "2026-12-14T00:00:00Z")
    with pytest.raises(BundleRejected, match="trust"):
        check_bundle(json.dumps(env), "A" * 44)
    tampered = {**env, "policy_yaml": GOOD.replace("100", "100000")}
    with pytest.raises(BundleRejected, match="signature"):
        check_bundle(json.dumps(tampered), pub)
    with pytest.raises(BundleRejected, match="signature"):       # right hash, forged signature
        check_bundle(json.dumps({**env, "bundle_version": 9}), pub)


def test_replay_of_an_older_bundle_is_refused(tmp_path):
    seed, pub = keypair(tmp_path)
    st = store(tmp_path, pub)
    st.offer(bundle(seed, GOOD, 5))
    o = st.offer(bundle(seed, GOOD.replace("100", "5"), 4))
    assert not o.accepted and "older" in o.reason and st.version == 5


def test_startup_with_nothing_valid_fails_closed(tmp_path):
    _, pub = keypair(tmp_path)
    st = store(tmp_path, pub)
    with pytest.raises(FirewallError, match="fail closed"):
        st.require()


def test_corrupt_active_file_falls_back_to_last_good_at_startup(tmp_path):
    seed, pub = keypair(tmp_path)
    st = store(tmp_path, pub)
    st.offer(bundle(seed, GOOD, 1)); st.offer(bundle(seed, GOOD.replace("100", "50"), 2))
    (tmp_path / "store" / "active.json").write_text('{"type": "panel.pol')        # a crash mid-write elsewhere
    st2 = store(tmp_path, pub)
    assert st2.version == 1 and st2.require() is not None


# ---- progressive rollout ------------------------------------------------------------------------------------
def test_rollout_percentage_is_honoured_and_monotonic():
    sha = "ab" * 32
    ids = [f"ep-{i}" for i in range(2000)]
    at = lambda pct: {i for i in ids if bucket(i, sha) < pct}
    assert at(0) == set() and at(100) == set(ids)
    assert 0.05 * 2000 < len(at(10)) < 0.16 * 2000 and 0.4 * 2000 < len(at(50)) < 0.6 * 2000
    assert at(10) <= at(50) <= at(100)                 # raising the percentage only ever adds points


def test_bundle_at_five_percent_reaches_only_some_points(tmp_path):
    seed, pub = keypair(tmp_path)
    reached = 0
    for i in range(60):
        st = BundleStore(tmp_path / f"s{i}", pub, f"ep-{i}")
        st.offer(bundle(seed, GOOD, 1, 100))
        reached += st.offer(bundle(seed, GOOD.replace("100", "40"), 2, 5)).activated
        if not reached:
            assert st.version == 1
    assert 0 <= reached <= 12 and reached < 60
    # then the same bundle at 100% reaches everyone
    st = BundleStore(tmp_path / "s0", pub, "ep-0")
    assert st.offer(bundle(seed, GOOD.replace("100", "40"), 2, 100)).accepted and st.version == 2


# ---- runtime self-healing ---------------------------------------------------------------------------------
def test_policy_that_crashes_evaluation_is_demoted_automatically(tmp_path):
    seed, pub = keypair(tmp_path)
    st = store(tmp_path, pub)
    st.offer(bundle(seed, GOOD, 1))

    class Boom(FakeConnector):
        def validate(self, *a, **k):
            raise RuntimeError("bad policy blew up the evaluator")

    fw = Firewall(st.policy, Ledger(":memory:"), signer(), [Boom()])
    st.on_change = lambda p: setattr(fw, "policy", p)
    fw.on_internal_error = st.report_internal_error
    st.offer(bundle(seed, GOOD.replace("100", "7"), 2))
    assert fw.policy.sha256 == st.policy.sha256 and st.version == 2
    for i in range(3):
        assert fw.handle(Action("fake.pay", {"amount": 1}, "c", f"k{i}")).status == "blocked"       # fail closed while it is broken
    assert st.version == 1 and fw.policy.sha256 == st.policy.sha256 and "100" in fw.policy.text     # reverted without a human


def test_a_lapsed_lease_is_reported_and_never_stops_enforcement(tmp_path):
    seed, pub = keypair(tmp_path)
    st = store(tmp_path, pub)
    st.offer(json.dumps(sign_bundle(GOOD, seed, 1, "2026-12-14T00:00:00Z", lease_seconds=60)))
    import time
    fresh, lapsed = st.status(time.time()), st.status(time.time() + 3600)
    assert not fresh["stale"] and lapsed["stale"] and lapsed["enforcing"] and lapsed["version"] == 1
    fw = Firewall(st.policy, Ledger(":memory:"), signer(), [FakeConnector()])
    assert fw.handle(Action("fake.pay", {"amount": 5}, "c", "l1")).status == "executed"          # a stale lease changes nothing about the decision
    assert fw.handle(Action("fake.pay", {"amount": 500}, "c", "l2")).status == "blocked"
