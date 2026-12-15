"""Local approval endpoint + UI (`usepanel ui`). Binds to 127.0.0.1 ONLY.

This and `usepanel approve` are the only ways consent enters the ledger. Hardening for a page that shows
attacker-influenced text (tool arguments are written by the agent):
  * everything from the ledger is rendered with textContent (never innerHTML);
  * every /api request needs the per-run token (printed once to the human's terminal), so a web page open in the
    browser cannot drive it; the Host header must be localhost/127.0.0.1 (DNS-rebinding defence);
  * no CORS headers are ever sent.
Approving also needs the approval PIN (`usepanel pin set`), typed into the form on this page and checked with a lockout;
Deny does not. Without a PIN set, approving here is refused.
Limit: anything running as the same OS user (including an agent with a shell) can read the token or run `usepanel approve`.
Keep the agent in a separate OS user/sandbox if it has shell access.
"""
from __future__ import annotations

import getpass
import json
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.pin import ApprovalGate, PinError, PinStore
from panel_firewall.firewall.types import FirewallError

from panel_firewall.firewall.ui_page import PAGE

HOST_RE = re.compile(r"^(127\.0\.0\.1|localhost)(:\d+)?$")


UNLOCK_SECONDS = 300


def make_server(ledger: Ledger, port: int = 8765, approver: str | None = None, host: str = "127.0.0.1",
                token: str | None = None, pin_store: PinStore | None = None, policy=None, clock=None) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise FirewallError("the Panel UI binds to localhost only")
    token = token or secrets.token_urlsafe(24)
    who_default = approver or getpass.getuser()
    gate = ApprovalGate(ledger, pin_store)
    clock = clock or ledger.clock
    unlocked_until = [0.0]
    if policy is not None and getattr(policy, "raw", None):
        ledger.hold_ttl = float(policy.raw.get("approval_ttl_seconds", 3600))
    from panel_firewall.firewall import inbox, ui_views

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _send(self, code: int, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
            self.end_headers()
            self.wfile.write(data)

        def _guard(self) -> bool:
            if not HOST_RE.match(self.headers.get("Host", "")):
                self._send(403, {"error": "bad Host header"}); return False
            return True

        def _auth(self) -> bool:
            if not secrets.compare_digest(self.headers.get("X-Panel-Token", ""), token):
                self._send(401, {"error": "missing or wrong token"}); return False
            return True

        def do_GET(self):
            if not self._guard():
                return
            u = urlparse(self.path)
            if u.path == "/":
                return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            if not self._auth():
                return
            q = parse_qs(u.query)
            if u.path == "/api/pending":
                return self._send(200, {"pending": ledger.pending()})
            if u.path == "/api/inbox":
                items = [inbox.enrich(ledger, policy, h) if policy else {**h, "cumulative": [], "reversibility": {"kind": "unclassified", "badge": "Undo not defined", "preview": None, "note": "Start the UI with --policy to see limits and undo."},
                                                                          "diff": inbox.diff(ledger, h), "rule": "policy", "reason_text": h.get("reasons", []), "cumulative_breach": False} for h in ledger.pending()]
                return self._send(200, {"items": items, "unlocked": clock() < unlocked_until[0], "unlocked_for": max(0, int(unlocked_until[0] - clock())),
                                        "stats": inbox.decision_stats(ledger.hold_stats(clock() - 7 * 86400))})
            if u.path == "/api/timeline":
                return self._send(200, ui_views.receipt_timeline(ledger, clock()))
            if u.path == "/api/evidence":
                body, ctype = ui_views.evidence(ledger, (q.get("format") or ["json"])[0])
                return self._send(200, body.encode(), ctype)
            if u.path == "/api/rollback":
                return self._send(200, ui_views.rollback_view(ledger, policy) if policy else {"transactions": [], "error": "start the UI with --policy"})
            if u.path == "/api/policy":
                at = float(q["at"][0]) if q.get("at") and re.fullmatch(r"\d+(\.\d+)?", q["at"][0]) else None
                return self._send(200, ui_views.policy_view(ledger, policy, at, (q.get("a") or [None])[0], (q.get("b") or [None])[0]))
            if u.path == "/api/health":
                return self._send(200, ui_views.health_view(ledger, clock()))
            if u.path == "/api/feed":
                since = int((q.get("since") or ["0"])[0] or 0)
                return self._send(200, {"events": [e for e in ledger.events(since_seq=since, limit=200) if e["event"] != "receipt"]})
            if u.path == "/api/receipts":
                return self._send(200, {"receipts": ledger.receipts()})
            self._send(404, {"error": "not found"})

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}") if n else {}

        def do_POST(self):
            if not self._guard() or not self._auth():
                return
            path = urlparse(self.path).path
            if path in ("/api/unlock", "/api/lock") or path.startswith(("/api/viewed/", "/api/decide/")):
                return self._post_inbox(path)
            m = re.fullmatch(r"/api/(approve|deny)/([0-9a-f]{10})", urlparse(self.path).path)
            if not m:
                return self._send(404, {"error": "not found"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}") if n else {}
            except (ValueError, json.JSONDecodeError):
                return self._send(400, {"error": "bad json"})
            who = body.get("who") if isinstance(body.get("who"), str) and body.get("who").strip() else who_default
            pin = body.get("pin") if isinstance(body.get("pin"), str) else None
            try:
                ok, msg = gate.decide(m.group(2), who, pin, deny=(m.group(1) == "deny"))
            except PinError as e:
                code = 429 if e.locked_for else 403
                return self._send(code, {"ok": False, "message": str(e), "retry_after": int(e.locked_for)})
            self._send(200 if ok else 409, {"ok": ok, "message": msg, "who": who})

        def _post_inbox(self, path):
            try:
                body = self._body()
            except (ValueError, json.JSONDecodeError):
                return self._send(400, {"error": "bad json"})
            if path == "/api/lock":
                unlocked_until[0] = 0.0
                return self._send(200, {"ok": True})
            if path == "/api/unlock":
                try:
                    pin_store_.verify(body.get("pin") if isinstance(body.get("pin"), str) else "")
                except PinError as e:
                    return self._send(429 if e.locked_for else 403, {"ok": False, "message": str(e), "retry_after": int(e.locked_for)})
                unlocked_until[0] = clock() + UNLOCK_SECONDS
                return self._send(200, {"ok": True, "unlocked_for": UNLOCK_SECONDS})
            aid = path.rsplit("/", 1)[1]
            if not re.fullmatch(r"[0-9a-f]{10}", aid):
                return self._send(404, {"error": "not found"})
            if path.startswith("/api/viewed/"):
                return self._send(200, {"ok": True, "recorded": ledger.record_view(aid, "ui")})
            # /api/decide/<id>: approve and deny take EXACTLY the same path, the same fields and the same checks
            decision, sha = body.get("decision"), body.get("action_sha")
            if decision not in ("approve", "deny"):
                return self._send(400, {"ok": False, "message": "decision must be approve or deny"})
            if clock() >= unlocked_until[0]:
                return self._send(403, {"ok": False, "message": "locked: enter the approval PIN once to decide holds in this session", "locked": True})
            bound = ledger.pending_action_sha(aid)
            if bound is None:
                return self._send(409, {"ok": False, "message": f"no pending action with id {aid}"})
            if sha != bound:       # what the person saw is not what is pending any more: nothing is decided
                return self._send(409, {"ok": False, "message": "the held action changed since this page loaded; reload and review it again"})
            who = body.get("who") if isinstance(body.get("who"), str) and body.get("who").strip() else who_default
            try:
                token = None if decision == "deny" else pin_store_.mint(aid, bound, deny=False)
                ok, msg = ledger.approve(aid, who, deny=(decision == "deny"), reason=str(body.get("reason") or "")[:300], token=token, proof={"surface": "ui"})
            except PinError as e:
                return self._send(403, {"ok": False, "message": str(e)})
            self._send(200 if ok else 409, {"ok": ok, "message": msg, "decision": decision, "who": who})

    pin_store_ = gate.store
    srv = ThreadingHTTPServer((host, port), H)
    srv.panel_token = token  # type: ignore[attr-defined]
    return srv


def serve_forever(ledger: Ledger, port: int, approver: str | None = None, pin_store: PinStore | None = None, policy=None) -> None:
    srv = make_server(ledger, port, approver, pin_store=pin_store, policy=policy)
    print(f"Panel UI: http://127.0.0.1:{srv.server_address[1]}/?t={srv.panel_token}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def start_background(ledger: Ledger, port: int = 0, approver: str | None = None, pin_store: PinStore | None = None, policy=None, clock=None):
    srv = make_server(ledger, port, approver, pin_store=pin_store, policy=policy, clock=clock)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
