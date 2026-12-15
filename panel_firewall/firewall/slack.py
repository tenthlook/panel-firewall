"""Review and decide a held action inside Slack, without bouncing to a web UI.

  * `hold_message(hold)` builds a Block Kit message: the exact arguments, the rule, the running total against the limit, the undo badge, and two buttons, Approve and Deny, that are
    IDENTICAL in size, style, position-independent wording and number of clicks (one). Neither is styled as primary or danger, because styling is a nudge.
  * `post(webhook_url, message)` sends it with an incoming webhook (outbound only; nothing about the hold leaves except what the message shows).
  * `SlackInteractions.handle(raw_body, headers)` is the endpoint Slack calls when a button is pressed. It accepts a press only if: the request signature verifies (HMAC-SHA256 with the
    app's signing secret, `v0=`), its timestamp is within five minutes, the Slack user is on the approver list, the button's value names the SAME action hash that is still pending, and
    the interaction id has not been used before. The decision is then recorded exactly like any other (the approval-hold interface), with surface "slack".
  Run it where Slack can reach it (`usepanel slack-serve`); it is a small stdlib HTTP server and needs an ingress YOU provide. Socket Mode (outbound-only) is not implemented.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

TOLERANCE = 300


def _txt(s, n=2900):
    s = str(s)
    return s if len(s) <= n else s[:n] + " ...(truncated)"


def hold_message(h: dict) -> dict:
    """h is an enriched hold (approval_hold.list(enriched=True))."""
    a = h.get("actor") or {}
    lines = [f"*{h['tool']}*  held by rule `{h.get('rule', 'policy')}`",
             f"Agent: {a.get('agent_id', 'not stated')}   Acting for: {a.get('on_behalf_of', 'not stated')}" + ("" if a.get("attested") or not a.get("on_behalf_of") else "  _(asserted, not verified)_")]
    for c in h.get("cumulative") or []:
        u = " calls" if c["unit"] == "calls" else ""
        lines.append(f"{c['limit']}: used {c['used']:g}{u} + this {c['this']:g}{u} = {c['after']:g}{u} of {c['cap']:g}{u}" + ("   *OVER THE LIMIT*" if c["over"] else ""))
    r = h.get("reversibility") or {}
    lines.append(f"Undo: *{r.get('badge', 'not defined')}*")
    if h.get("expires_at"):
        lines.append(f"Expires <!date^{int(h['expires_at'])}^{{time}}|soon>")
    value = f"{h['approval_id']}:{h['action_sha']}"          # the button names the exact action; a press for any other hash is refused
    btn = lambda text, act: {"type": "button", "text": {"type": "plain_text", "text": text}, "action_id": f"panel_{act}", "value": f"{act}:{value}"}   # no style: neither is primary or danger
    return {"text": f"Panel: {h['tool']} is waiting for a decision",
            "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": _txt("\n".join(lines))}},
                       {"type": "section", "text": {"type": "mrkdwn", "text": "```" + _txt(json.dumps(h.get("args"), indent=2, sort_keys=True, ensure_ascii=False), 1500) + "```"}},
                       {"type": "actions", "block_id": f"panel_{h['approval_id']}", "elements": [btn("Approve", "approve"), btn("Deny", "deny")]}]}


def post(webhook_url: str, message: dict, timeout: float = 5.0) -> bool:
    import httpx
    try:
        return httpx.post(webhook_url, json=message, timeout=timeout).status_code == 200
    except httpx.HTTPError:
        return False


def sign(secret: str, ts: str, body: bytes) -> str:
    return "v0=" + hmac.new(secret.encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()


class SlackInteractions:
    def __init__(self, signing_secret: str, approvers: set[str], holds, clock=time.time):
        if not signing_secret or not approvers:
            raise ValueError("a signing secret and at least one approver id are required")
        self.secret, self.approvers, self.holds, self.clock = signing_secret, set(approvers), holds, clock

    def handle(self, raw: bytes, headers: dict) -> tuple[int, dict]:
        ts, sig = headers.get("X-Slack-Request-Timestamp", ""), headers.get("X-Slack-Signature", "")
        try:
            if abs(self.clock() - int(ts)) > TOLERANCE:
                return 401, {"error": "stale request"}
        except ValueError:
            return 401, {"error": "bad timestamp"}
        if not hmac.compare_digest(sig, sign(self.secret, ts, raw)):
            return 401, {"error": "bad signature"}
        try:
            payload = json.loads(parse_qs(raw.decode())["payload"][0])
            act = payload["actions"][0]
            what, aid, sha = act["value"].split(":", 2)
            user = payload["user"]["id"]
            nonce = f"{payload.get('trigger_id') or payload.get('container', {}).get('message_ts', '')}:{what}:{aid}"
        except (KeyError, IndexError, ValueError, json.JSONDecodeError):
            return 400, {"error": "unreadable interaction"}
        if what not in ("approve", "deny"):
            return 400, {"error": "unknown action"}
        if user not in self.approvers:
            return 200, {"response_type": "ephemeral", "text": f"<@{user}> is not on this enforcement point's approver list; nothing was decided."}
        self.holds.record_view(aid, "slack") if hasattr(self.holds, "record_view") else None
        ok, msg = self.holds.decide(aid, what, f"slack:{user}", sha, reason="decided in Slack", proof={"slack_nonce": nonce, "surface": "slack"})
        return 200, {"response_type": "in_channel", "replace_original": True,
                     "text": f"{'Approved' if what == 'approve' else 'Denied'} by <@{user}>" if ok else f"Not decided: {msg}"}


def make_server(inter: SlackInteractions, port: int = 8790, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            if self.path != "/slack/interact":
                self.send_response(404); self.end_headers(); return
            raw = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20))
            code, body = inter.handle(raw, {k: v for k, v in self.headers.items()})
            data = json.dumps(body).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    return ThreadingHTTPServer((host, port), H)
