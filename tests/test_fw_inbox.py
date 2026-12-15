"""Approval inbox v1: built against rubber-stamping. Equal-cost approve/deny, action-hash binding, expiry, keyboard-first UI, Slack inline review, time-to-decision instrumentation,
receipt timeline verification state, rollback and policy views, enforcement health."""
import json
import re
import sys
import time
import urllib.error
import urllib.request

import pytest

from panel_firewall import interfaces
from panel_firewall.firewall import inbox, slack, ui_page, ui_views
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.pin import PinStore
from panel_firewall.firewall.types import Action
from panel_firewall.firewall.ui import start_background
from tests.fw_helpers import FakeConnector, policy, signer

PIN = "correct horse"
ROLLBACK = {"compensatable": {"fake.pay": {"tool": "fake.refund", "args": {"id": "$after.response.result_id", "amount": "$before.args.amount"}}}}


def make(tmp_path, clock=None, **top):
    led = Ledger(tmp_path / "l.db", clock=clock) if clock else Ledger(tmp_path / "l.db")
    pol = policy({"fake.pay": {"consent_over_amount": 10, "max_total_amount": {"amount": 100, "per_seconds": 3600}}}, rollback=ROLLBACK, capture_state=True, **top)
    return Firewall(pol, led, signer(), [FakeConnector()], clock=clock or time.time), pol


def pins(tmp_path):
    st = PinStore(tmp_path / "pin.json"); st.set_pin(PIN, n=2 ** 10); return st


def call(srv, path, method="GET", body=None, token=True):
    r = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", method=method, data=json.dumps(body).encode() if body is not None else None)
    if token:
        r.add_header("X-Panel-Token", srv.panel_token)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if "json" in resp.headers["Content-Type"] else raw)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def held(fw, amount=40, key="h1", **kw):
    return fw.handle(Action("fake.pay", {"amount": amount}, "c", key, **kw))


# ---------------------------------------------------------------- what the reviewer sees
def test_item_shows_the_consequence_not_just_the_request(tmp_path):
    fw, pol = make(tmp_path)
    fw.handle(Action("fake.pay", {"amount": 5}, "c", "ok1"))
    held(fw, 40, actor={"agent_id": "refund-bot", "on_behalf_of": "dana@acme.test", "authority": "ticket-77"})
    it = inbox.enrich(fw.ledger, pol, fw.ledger.pending()[0])
    assert it["args"] == {"amount": 40} and it["rule"] == "consent_over_amount"
    assert it["actor"]["agent_id"] == "refund-bot" and it["actor"]["on_behalf_of"] == "dana@acme.test" and it["actor"]["attested"] is False
    c = it["cumulative"][0]
    assert (c["used"], c["this"], c["after"], c["cap"], c["over"]) == (5.0, 40.0, 45.0, 100, False)
    assert it["reversibility"]["kind"] == "compensatable" and it["reversibility"]["preview"]["tool"] == "fake.refund" and it["reversibility"]["preview"]["args"]["amount"] == 40
    assert it["expires_at"] and not it["expired"] and it["diff"]["note"]


def test_over_limit_is_called_out_and_irreversible_is_flagged(tmp_path):
    fw, pol = make(tmp_path)
    fw.handle(Action("fake.pay", {"amount": 9}, "c", "a")); fw.handle(Action("fake.pay", {"amount": 9}, "c", "b"))
    pol.raw["rollback"] = {"irreversible": ["fake.pay"]}
    it = inbox.enrich(fw.ledger, pol, {"tool": "fake.pay", "args": {"amount": 95}, "reasons": ["x"], "approval_id": "0" * 10, "action_sha": "0" * 64, "ts": time.time()})
    assert it["cumulative"][0]["over"] and it["cumulative_breach"]
    assert it["reversibility"]["kind"] == "irreversible" and it["reversibility"]["badge"] == "No undo" and it["reversibility"]["preview"] is None
    assert inbox.reversibility(pol, "other.tool", {})["kind"] == "unclassified"          # not defined = treated as permanent, never as undoable


def test_reserved_but_unfinished_steps_count_against_the_limit_shown(tmp_path):
    fw, pol = make(tmp_path)
    fw.ledger.reserve("kx", "o", "c", "fake.pay", 70.0, None, {}, {"amount": 70})
    assert inbox.cumulative(fw.ledger, pol, {"tool": "fake.pay", "args": {"amount": 40}})[0]["used"] == 70.0


# ---------------------------------------------------------------- approve and deny cost exactly the same
def test_approve_and_deny_take_the_same_path_and_the_same_unlock(tmp_path):
    fw, pol = make(tmp_path)
    srv = start_background(fw.ledger, 0, "alice", pins(tmp_path), policy=pol)
    try:
        a, b = held(fw, 40, key="A"), held(fw, 41, key="B")
        sha = {p["approval_id"]: p["action_sha"] for p in fw.ledger.pending()}
        for what, aid in (("approve", a.approval_id), ("deny", b.approval_id)):                       # both are refused while locked, identically
            code, r = call(srv, f"/api/decide/{aid}", "POST", {"decision": what, "action_sha": sha[aid]})
            assert code == 403 and r["locked"]
        assert call(srv, "/api/unlock", "POST", {"pin": "wrong"})[0] == 403
        assert call(srv, "/api/unlock", "POST", {"pin": PIN})[0] == 200
        r1 = call(srv, f"/api/decide/{a.approval_id}", "POST", {"decision": "approve", "action_sha": sha[a.approval_id]})
        r2 = call(srv, f"/api/decide/{b.approval_id}", "POST", {"decision": "deny", "action_sha": sha[b.approval_id]})
        assert r1[0] == r2[0] == 200 and r1[1]["ok"] and r2[1]["ok"]                                   # one request each, same fields
        assert held(fw, 40, key="A").status == "executed" and held(fw, 41, key="B").status == "blocked"
    finally:
        srv.shutdown()


def test_the_ui_has_no_confirmation_step_and_equal_buttons():
    page = ui_page.PAGE
    assert page.count("decide('approve')") >= 1 and page.count("decide('deny')") >= 1
    assert "confirm(" not in page and "prompt(" not in page and "alert(" not in page
    css = re.search(r"\.decide button\{[^}]*\}", page).group(0)
    assert "approve" not in css.lower() and "deny" not in css.lower() and "#c00" not in css and "red" not in css and "green" not in css      # one style for both
    assert "ap.id='approve';dn.id='deny'" in page and page.index("'Approve  (a)'") < page.index("'Deny  (d)'")
    assert "innerHTML" not in page                                     # attacker-controlled arguments are only ever rendered with textContent


def test_keyboard_navigation_is_wired():
    js = re.search(r"<script>(.*)</script>", ui_page.PAGE, re.S).group(1)
    for key in ("'j'", "'k'", "'a'", "'d'", "'u'", "'?'"):
        assert f"k==={key}" in js
    assert "sel=-1" in js and "Nothing selected" in ui_page.PAGE       # nothing is pre-selected: no default-approve


@pytest.mark.skipif(not __import__("shutil").which("node"), reason="node not installed")
def test_the_page_script_parses(tmp_path):
    import subprocess
    (tmp_path / "ui.js").write_text(re.search(r"<script>(.*)</script>", ui_page.PAGE, re.S).group(1))
    assert subprocess.run(["node", "--check", str(tmp_path / "ui.js")], capture_output=True).returncode == 0


# ---------------------------------------------------------------- bound to the exact action hash
def test_a_decision_for_a_different_action_is_refused(tmp_path):
    fw, pol = make(tmp_path)
    srv = start_background(fw.ledger, 0, "alice", pins(tmp_path), policy=pol)
    try:
        h = held(fw, 40)
        call(srv, "/api/unlock", "POST", {"pin": PIN})
        code, r = call(srv, f"/api/decide/{h.approval_id}", "POST", {"decision": "approve", "action_sha": "f" * 64})
        assert code == 409 and "changed" in r["message"] and fw.ledger.pending()
        # and an approval minted for action A cannot release action B even through the ledger directly
        h2 = held(fw, 42, key="h2")
        tok = PinStore(tmp_path / "pin.json").mint(h.approval_id, fw.ledger.pending_action_sha(h.approval_id))
        ok, msg = fw.ledger.approve(h2.approval_id, "mallory", token=tok)
        assert not ok
    finally:
        srv.shutdown()


def test_holds_expire_and_an_expired_one_cannot_be_approved(tmp_path):
    now = [1000.0]
    fw, pol = make(tmp_path, clock=lambda: now[0], approval_ttl_seconds=60)
    fw.ledger.hold_ttl = 60
    h = held(fw, 40)
    now[0] += 61
    assert fw.ledger.pending()[0]["expired"] is True
    ok, msg = fw.ledger.approve(h.approval_id, "alice")
    assert not ok and "expired" in msg
    assert fw.ledger.approve(h.approval_id, "alice", deny=True)[0]                  # a deny is still recorded: closing it is never blocked


def test_an_expired_hold_is_replaced_by_a_fresh_one_on_retry(tmp_path):
    now = [1000.0]
    fw, pol = make(tmp_path, clock=lambda: now[0], approval_ttl_seconds=60)
    held(fw, 40)
    now[0] += 61
    assert held(fw, 40).status == "needs_consent"
    p = fw.ledger.pending()[0]
    assert not p["expired"] and fw.ledger.approve(p["approval_id"], "alice")[0]


# ---------------------------------------------------------------- time-to-decision is measured from the first build
def test_time_to_decision_is_recorded_per_surface(tmp_path):
    now = [1000.0]
    fw, pol = make(tmp_path, clock=lambda: now[0])
    h = held(fw, 40)
    now[0] += 30
    assert fw.ledger.record_view(h.approval_id, "ui") and not fw.ledger.record_view(h.approval_id, "ui")      # once per surface
    now[0] += 2
    ep = interfaces.attach(fw)
    sha = ep.holds.list()[0]["action_sha"]
    assert ep.holds.decide(h.approval_id, "approve", "alice", sha)[0]
    row = fw.ledger.hold_stats()[0]
    assert row["queue_wait_s"] == 32 and row["review_s"] == 2 and row["decision"] == "approved" and row["surface"] == "api"
    st = inbox.decision_stats(fw.ledger.hold_stats())
    assert st["approved_under_3s"] == 1 and st["review_s"]["p50"] == 2 and st["queue_wait_s"]["p50"] == 32


def test_ui_records_the_view_and_the_surface(tmp_path):
    fw, pol = make(tmp_path)
    srv = start_background(fw.ledger, 0, "alice", pins(tmp_path), policy=pol)
    try:
        h = held(fw, 40)
        assert call(srv, f"/api/viewed/{h.approval_id}", "POST")[1]["recorded"] is True
        call(srv, "/api/unlock", "POST", {"pin": PIN})
        call(srv, f"/api/decide/{h.approval_id}", "POST", {"decision": "deny", "action_sha": fw.ledger.pending()[0]["action_sha"]})
        row = fw.ledger.hold_stats()[0]
        assert row["surface"] == "ui" and row["review_s"] is not None and row["decision"] == "denied"
    finally:
        srv.shutdown()


# ---------------------------------------------------------------- Slack, inline
SECRET = "s3cret"


def slack_press(inter, hold, what, user="U1", ts=None, trigger="t-1", secret=SECRET, sha=None):
    ts = str(int(ts if ts is not None else time.time()))
    payload = {"type": "block_actions", "user": {"id": user}, "trigger_id": trigger,
               "actions": [{"action_id": f"panel_{what}", "value": f"{what}:{hold['approval_id']}:{sha or hold['action_sha']}"}]}
    from urllib.parse import urlencode
    raw = urlencode({"payload": json.dumps(payload)}).encode()
    return inter.handle(raw, {"X-Slack-Request-Timestamp": ts, "X-Slack-Signature": slack.sign(secret, ts, raw)}), raw, ts


def slack_setup(tmp_path):
    fw, pol = make(tmp_path)
    h = held(fw, 40)
    ep = interfaces.attach(fw)
    return fw, h, ep, slack.SlackInteractions(SECRET, {"U1"}, ep.holds)


def test_slack_message_is_symmetric_and_shows_the_consequence(tmp_path):
    fw, pol = make(tmp_path)
    held(fw, 40)
    msg = slack.hold_message(inbox.enrich(fw.ledger, pol, fw.ledger.pending()[0]))
    els = next(b for b in msg["blocks"] if b["type"] == "actions")["elements"]
    assert [e["text"]["text"] for e in els] == ["Approve", "Deny"] and all("style" not in e for e in els)      # neither is primary or danger
    text = "\n".join(b["text"]["text"] for b in msg["blocks"] if b["type"] == "section")
    assert "of 100" in text and "Undo:" in text and '"amount": 40' in text


def test_slack_approval_is_recorded_like_any_other(tmp_path):
    fw, h, ep, inter = slack_setup(tmp_path)
    hold = ep.holds.list()[0]
    (code, body), _, _ = slack_press(inter, hold, "approve")
    assert code == 200 and "Approved" in body["text"]
    assert fw.handle(Action("fake.pay", {"amount": 40}, "c", "h1")).status == "executed"
    ev = [e for e in fw.ledger.events() if e["event"] == "approved"][0]["data"]
    assert ev["who"] == "slack:U1" and ev["surface"] == "slack"


def test_slack_rejects_bad_signature_stale_replay_and_strangers(tmp_path):
    fw, h, ep, inter = slack_setup(tmp_path)
    hold = ep.holds.list()[0]
    assert slack_press(inter, hold, "approve", secret="wrong")[0][0] == 401
    assert slack_press(inter, hold, "approve", ts=time.time() - 3600)[0][0] == 401
    (code, body), _, _ = slack_press(inter, hold, "approve", user="U999")
    assert "not on this enforcement point's approver list" in body["text"] and fw.ledger.pending()
    (code, body), _, _ = slack_press(inter, hold, "approve", sha="0" * 64)                               # a button for some other action
    assert "different action" in body["text"] and fw.ledger.pending()
    assert slack_press(inter, hold, "approve")[0][0] == 200 and not fw.ledger.pending()
    (code, body), _, _ = slack_press(inter, hold, "approve", trigger="t-2")
    assert "already" in body["text"] or "no pending" in body["text"]


def test_slack_replay_of_the_same_interaction_is_refused(tmp_path):
    fw, h, ep, inter = slack_setup(tmp_path)
    hold = ep.holds.list()[0]
    (_, _), raw, ts = slack_press(inter, hold, "deny")
    h2 = held(fw, 41, key="h2")                                  # a new hold; replaying yesterday's bytes cannot decide it
    code, body = inter.handle(raw, {"X-Slack-Request-Timestamp": ts, "X-Slack-Signature": slack.sign(SECRET, ts, raw)})
    assert fw.ledger.pending_action_sha(h2.approval_id) is not None


# ---------------------------------------------------------------- the four later views
def test_receipt_timeline_shows_verification_state_and_catches_tampering(tmp_path):
    fw, pol = make(tmp_path)
    for i in range(4):
        fw.handle(Action("fake.pay", {"amount": 1 + i}, "c", f"k{i}"))
    t = ui_views.receipt_timeline(fw.ledger, time.time())
    assert t["all_verified"] and t["shown"] == t["total"] >= 4 and all(r["verified"] for r in t["receipts"])
    fw.ledger._db.execute("DROP TRIGGER events_no_update")
    row = fw.ledger._db.execute("SELECT seq, data FROM events WHERE event='receipt' ORDER BY seq LIMIT 1 OFFSET 1").fetchone()
    d = json.loads(row[1]); d["receipt"]["verdict"] = "BLOCKED"
    fw.ledger._db.execute("UPDATE events SET data=? WHERE seq=?", (json.dumps(d), row[0]))
    t = ui_views.receipt_timeline(fw.ledger, time.time())
    assert not t["all_verified"] and t["first_break"] == 1 and any(not r["verified"] for r in t["receipts"])
    assert ui_views.receipt_timeline(fw.ledger, time.time() + 30 * 86400)["shown"] == 0              # outside the 7-day window nothing is shown (and nothing is deleted)
    assert ui_views.receipt_timeline(fw.ledger, time.time() + 30 * 86400)["total"] >= 4


def test_evidence_export(tmp_path):
    fw, pol = make(tmp_path)
    fw.handle(Action("fake.pay", {"amount": 3}, "c", "k"))
    body, ctype = ui_views.evidence(fw.ledger, "json")
    assert ctype == "application/json" and json.loads(body)
    assert ui_views.evidence(fw.ledger, "csv")[1] == "text/csv"


def test_rollback_view_has_plan_scope_and_affected_records(tmp_path):
    fw, pol = make(tmp_path)
    pol.raw["rollback"] = {**ROLLBACK, "irreversible": ["fake.read"]}
    fw.begin_transaction("tx1")
    fw.handle(Action("fake.pay", {"amount": 3, "order_id": "o-9"}, "c", "k1"))
    fw.end_transaction("tx1")
    v = ui_views.rollback_view(fw.ledger, pol)
    t = next(x for x in v["transactions"] if x["transaction_id"] == "tx1")
    assert t["undoable"] == 1 and t["tools"] == ["fake.pay"] and t["affected"][0]["order_id"] == "o-9" and t["steps"][0]["compensating"]["tool"] == "fake.refund"
    assert "nothing runs from this page" in v["run_with"]


def test_policy_view_current_as_of_diff_and_shadow(tmp_path):
    now = [1000.0]
    fw, pol = make(tmp_path, clock=lambda: now[0])
    fw.handle(Action("fake.pay", {"amount": 3}, "c", "k1"))
    sha1 = fw.ledger.latest_policy_record()["sha256"]
    now[0] += 100
    pol2 = policy({"fake.pay": {"consent_over_amount": 5}}); pol2.sha256 = "1" * 64; pol2.text = "version: t2\nactions:\n  fake.pay: {consent_over_amount: 5}\n"
    fw.policy = pol2
    fw.handle(Action("fake.pay", {"amount": 3}, "c", "k2"))
    v = ui_views.policy_view(fw.ledger, pol2, at=1050.0, a=sha1, b=pol2.sha256)
    assert len(v["history"]) == 2 and v["as_of"]["sha256"] == sha1 and v["current"]["sha256"] == pol2.sha256 and any(line.startswith("+") for line in v["diff"])


def test_health_view_has_latency_failclosed_and_unenforced_counts(tmp_path):
    fw, pol = make(tmp_path)
    for i in range(20):
        fw.handle(Action("fake.pay", {"amount": 1}, "c", f"k{i}"))
    h = ui_views.health_view(fw.ledger, time.time() + 1)
    assert h["last_hour"]["calls"] == 20 and h["last_hour"]["p50_ms"] is not None and h["last_hour"]["p99_ms"] >= h["last_hour"]["p50_ms"]
    assert h["last_hour"]["fail_closed"] == 0 and h["frozen"] is False and h["unenforced_receipts"] == 0


def test_health_counts_calls_blocked_because_panel_could_not_decide(tmp_path):
    class Boom(FakeConnector):
        def validate(self, *a, **k):
            raise RuntimeError("x")
    fw = Firewall(policy({"fake.pay": {}}), Ledger(tmp_path / "b.db"), signer(), [Boom()])
    fw.handle(Action("fake.pay", {"amount": 1}, "c", "z"))
    assert fw.ledger.health()["fail_closed"] == 1


def test_hold_stats_cli(tmp_path, capsys):
    from panel_firewall.firewall import cli
    fw, pol = make(tmp_path)
    h = held(fw, 40)
    fw.ledger.record_view(h.approval_id, "ui")
    fw.ledger.approve(h.approval_id, "alice", deny=True, proof={"surface": "cli"})
    ns = type("A", (), {"policy": None, "ledger": str(tmp_path / "l.db"), "days": 1.0, "json": False})()
    assert cli.cmd_hold_stats(ns) == 0
    assert "1 holds decided" in capsys.readouterr().out
