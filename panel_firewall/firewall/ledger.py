"""The shared action ledger: append-only SQLite, used by every connector.

One table, `events`. Rows are only ever INSERTed; triggers make UPDATE and DELETE fail. The state of an action is
derived from its events. Idempotency is enforced two ways: `claim()` is an atomic check-then-insert inside
BEGIN IMMEDIATE, and a partial UNIQUE index allows at most one `executed` event per idempotency key, so even a bug
elsewhere cannot record two executions.

Events per key: requested, pending (needs consent; carries the action), approved / denied (who, when; written ONLY by
the out-of-band channels: `usepanel approve`, the local UI/HTTP endpoint), claimed (about to call the system of
record), executed (after success only), failed (after an error; the key may then be retried), blocked, dry_run,
receipt (the signed receipt).
A key left in `claimed` with no outcome (crash mid-call) is NOT retried automatically: its outcome is unknown.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from panel_firewall.firewall.types import canonical, sha256_hex

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, idem_key TEXT NOT NULL, conversation_id TEXT NOT NULL,
  tool TEXT NOT NULL, event TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_key ON events(idem_key, seq);
CREATE INDEX IF NOT EXISTS events_conv ON events(conversation_id, seq);
CREATE INDEX IF NOT EXISTS events_conv_event ON events(conversation_id, event, seq);
CREATE UNIQUE INDEX IF NOT EXISTS one_execution ON events(idem_key) WHERE event = 'executed';
CREATE INDEX IF NOT EXISTS events_receipt_tx ON events(json_extract(data, '$.detail.transaction_id'), seq) WHERE event = 'receipt';
CREATE TABLE IF NOT EXISTS tx_accumulators (   -- running aggregates per open transaction: exact (Decimal text), updated in the SAME write as the step
  txid TEXT NOT NULL, field TEXT NOT NULL, n INTEGER NOT NULL, sum TEXT NOT NULL, min TEXT, max TEXT, bad INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (txid, field));
CREATE TABLE IF NOT EXISTS reservations (   -- a step's cumulative delta, taken in the SAME write as the check that admitted it; released on failure/denial
  idem_key TEXT PRIMARY KEY, owner TEXT NOT NULL, ts REAL NOT NULL, conversation_id TEXT NOT NULL, tool TEXT NOT NULL,
  amount REAL, txid TEXT, fields TEXT NOT NULL, args TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'active');   -- state: active | unknown (outcome unknown: keeps counting)
CREATE TABLE IF NOT EXISTS metrics (   -- operational telemetry for the health view: NOT evidence, not hash-chained, safe to prune
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, tool TEXT NOT NULL, latency_us INTEGER NOT NULL, status TEXT NOT NULL,
  fail_closed INTEGER NOT NULL DEFAULT 0, unknown INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS metrics_ts ON metrics(ts);
CREATE TABLE IF NOT EXISTS policy_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT NOT NULL, version TEXT NOT NULL, text TEXT NOT NULL,
  valid_from REAL NOT NULL,     -- valid time: when this policy was in force in the real world
  recorded_at REAL NOT NULL);   -- transaction time: when the ledger learned of it
CREATE INDEX IF NOT EXISTS policy_versions_sha ON policy_versions(sha256, id);
CREATE TRIGGER IF NOT EXISTS policy_versions_no_update BEFORE UPDATE ON policy_versions BEGIN SELECT RAISE(ABORT, 'policy records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS policy_versions_no_delete BEFORE DELETE ON policy_versions BEGIN SELECT RAISE(ABORT, 'policy records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
"""


def approval_id(idem_key: str) -> str:
    return sha256_hex(idem_key)[:10]


class Ledger:
    def __init__(self, path: str | Path = ":memory:", clock=time.time):
        self.path, self.clock = str(path), clock
        self._lock = threading.RLock()
        self.hold_ttl: float | None = None     # seconds a hold stays approvable (policy `approval_ttl_seconds`); None = no expiry
        self.guard = None      # set by pin.ApprovalGate: when present, approvals need a valid single-use PIN token
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=15)
        if self.path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=15000")
        self._db.executescript(SCHEMA)

    def fork(self) -> "Ledger":
        """A private in-memory copy of this ledger as of now (a consistent snapshot via the SQLite backup API, which only READS the source).
        Everything is in it: events, accumulators, reservations, taint, policy records. Writes to the copy never reach this ledger."""
        f = Ledger(":memory:", clock=self.clock)
        with self._lock:
            self._db.backup(f._db)
        f.hold_ttl = self.hold_ttl
        return f

    # ------------------------------------------------------------------ writes
    def append(self, idem_key: str, conversation_id: str, tool: str, event: str, data: dict | None = None) -> int:
        with self._lock:
            cur = self._db.execute("INSERT INTO events(ts, idem_key, conversation_id, tool, event, data) VALUES (?,?,?,?,?,?)",
                                   (self.clock(), idem_key, conversation_id, tool, event, canonical(data or {})))
            return cur.lastrowid

    def append_receipt(self, idem_key: str, conversation_id: str, tool: str, build) -> dict:
        """Write a chained receipt. `build(prev_receipt_sha256)` returns (receipt, detail). The chain head is read and the new
        receipt inserted inside one BEGIN IMMEDIATE, so concurrent writers (other processes on the same ledger file) cannot
        fork the chain. The event stores {"receipt", "detail"}."""
        from tenthlook_core import receipt as core
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("""SELECT data FROM events WHERE event='receipt' AND json_extract(data,'$.receipt') IS NOT NULL
                                          ORDER BY seq DESC LIMIT 1""").fetchone()
                prev = core.receipt_hash(json.loads(row[0])["receipt"]) if row else core.GENESIS
                receipt, detail = build(prev)
                self._db.execute("INSERT INTO events(ts, idem_key, conversation_id, tool, event, data) VALUES (?,?,?,?,?,?)",
                                 (self.clock(), idem_key, conversation_id, tool, "receipt", canonical({"receipt": receipt, "detail": detail})))
                self._db.execute("COMMIT")
                return receipt
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def append_step(self, idem_key: str, conversation_id: str, tool: str, event: str, data: dict, txid: str, fields: set, executed: bool, release: tuple | None = None,
                    taint: list | None = None) -> int:
        """Append a transaction step AND fold it into the transaction's running aggregates in one SQLite write transaction, so the accumulator
        can never disagree with the events (no staleness, nothing to invalidate). Only executed steps are folded in."""
        from decimal import Decimal

        from panel_firewall.firewall.expr import to_decimal
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cur = self._db.execute("INSERT INTO events(ts, idem_key, conversation_id, tool, event, data) VALUES (?,?,?,?,?,?)",
                                       (self.clock(), idem_key, conversation_id, tool, event, canonical(data or {})))
                if release:      # the reservation stops counting in the SAME write that makes the step count: never both, never neither
                    self._db.execute("DELETE FROM reservations WHERE idem_key=? AND owner=? AND state='active'", release)
                args = data.get("args") if isinstance(data.get("args"), dict) else {}
                for f in (fields if executed else ()):
                    if f not in args or args[f] is None: continue
                    d = to_decimal(args[f])
                    row = self._db.execute("SELECT n, sum, min, max, bad FROM tx_accumulators WHERE txid=? AND field=?", (txid, f)).fetchone()
                    if d is None:
                        self._db.execute("INSERT INTO tx_accumulators(txid, field, n, sum, bad) VALUES (?,?,0,'0',1) ON CONFLICT(txid, field) DO UPDATE SET bad = bad + 1", (txid, f))
                    elif row is None:
                        self._db.execute("INSERT INTO tx_accumulators(txid, field, n, sum, min, max) VALUES (?,?,1,?,?,?)", (txid, f, str(d), str(d), str(d)))
                    else:
                        n, tot, lo, hi, _ = row
                        self._db.execute("UPDATE tx_accumulators SET n=?, sum=?, min=?, max=? WHERE txid=? AND field=?",
                                         (n + 1, str(Decimal(tot) + d), str(d if lo is None else min(Decimal(lo), d)), str(d if hi is None else max(Decimal(hi), d)), txid, f))
                if taint and executed:      # sensitive fields this step exposed: folded into the same accumulator table, in this same write
                    step = self._db.execute("SELECT COUNT(DISTINCT idem_key) FROM events WHERE conversation_id=? AND event='requested'", (conversation_id,)).fetchone()[0]
                    for label in taint:
                        self._db.execute("INSERT INTO tx_accumulators(txid, field, n, sum, min, max) VALUES (?,?,1,'0',?,?) "
                                         "ON CONFLICT(txid, field) DO UPDATE SET n = n + 1, max = excluded.max", ("taint:" + conversation_id, label, str(step), str(step)))
                self._db.execute("COMMIT")
                return cur.lastrowid
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def taint_for(self, conversation_id: str) -> dict:
        """{field label: {"n": reads, "first_step": ordinal of the first read, "last_step": ...}} for one trajectory."""
        return {f: {"n": n, "first_step": int(lo), "last_step": int(hi)} for f, n, lo, hi in
                self._db.execute("SELECT field, n, min, max FROM tx_accumulators WHERE txid=?", ("taint:" + conversation_id,))}

    # ------------------------------------------------------------------ reservations (atomic check + reserve)
    @contextmanager
    def exclusive(self):
        """One SQLite write transaction (BEGIN IMMEDIATE) around a check and its reservation. Other threads AND other processes on the same
        ledger file wait here, so no two checks can read the same totals. Only reads and `reserve()` may run inside."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def reserve(self, idem_key: str, owner: str, conversation_id: str, tool: str, amount, txid, fields: dict, args: dict) -> bool:
        """Take the reservation (call inside `exclusive()`). False when this key already holds one (a concurrent retry of the same action)."""
        cur = self._db.execute("INSERT OR IGNORE INTO reservations(idem_key, owner, ts, conversation_id, tool, amount, txid, fields, args) VALUES (?,?,?,?,?,?,?,?,?)",
                               (idem_key, owner, self.clock(), conversation_id, tool, amount, txid, canonical(fields), canonical(args)))
        return cur.rowcount == 1

    def release(self, idem_key: str, owner: str) -> None:
        """Give an unexecuted reservation back (blocked later, denied, held for a human, failed). A no-op for one that is gone or was marked unknown."""
        with self._lock:
            self._db.execute("DELETE FROM reservations WHERE idem_key=? AND owner=? AND state='active'", (idem_key, owner))

    def mark_reservation_unknown(self, idem_key: str, owner: str) -> None:
        """The call may or may not have happened (timeout): keep counting it. It is never retried automatically, so it is never released."""
        with self._lock:
            self._db.execute("UPDATE reservations SET state='unknown' WHERE idem_key=? AND owner=?", (idem_key, owner))

    def active_reservations(self) -> list[dict]:
        return [dict(zip(("idem_key", "tool", "amount", "state"), r)) for r in self._rows("SELECT idem_key, tool, amount, state FROM reservations ORDER BY ts")]

    _NOT_EXECUTED = "NOT EXISTS (SELECT 1 FROM events e WHERE e.idem_key = r.idem_key AND e.event = 'executed')"

    def reserved_for(self, tool: str, since_ts: float, conversation_id: str | None = None, exclude_key: str | None = None) -> list[tuple[float, float | None]]:
        """(ts, amount) of reservations of `tool` that have not yet become an executed event: counted exactly like executed actions."""
        q, a = f"SELECT r.ts, r.amount FROM reservations r WHERE r.tool=? AND r.ts>? AND r.idem_key != ? AND {self._NOT_EXECUTED}", [tool, since_ts, exclude_key or ""]
        if conversation_id is not None:
            q, a = q + " AND r.conversation_id=?", a + [conversation_id]
        return [(r[0], r[1]) for r in self._rows(q + " ORDER BY r.ts", a)]

    def reserved_with_field(self, tool: str, field: str, value, since_ts: float, exclude_key: str | None = None) -> list[float]:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", field):
            return []
        v = value if isinstance(value, (int, float, str)) and not isinstance(value, bool) else json.dumps(value)
        q = f"SELECT r.ts FROM reservations r WHERE r.tool=? AND r.ts>? AND r.idem_key != ? AND json_extract(r.args, ?) = ? AND {self._NOT_EXECUTED} ORDER BY r.ts"
        return [r[0] for r in self._rows(q, (tool, since_ts, exclude_key or "", f'$."{field}"', v))]

    def reserved_tx_aggregates(self, txid: str, fields: set, exclude_key: str | None = None) -> dict:
        """The not-yet-recorded steps of an open transaction, folded like the accumulators: {field: {n, sum, min, max, bad}}."""
        from decimal import Decimal
        out: dict = {}
        for (fj,) in self._rows("SELECT r.fields FROM reservations r WHERE r.txid=? AND r.idem_key != ?", (txid, exclude_key or "")):
            for f, v in json.loads(fj).items():
                if f not in fields:
                    continue
                d = Decimal(v)
                o = out.setdefault(f, {"n": 0, "sum": Decimal(0), "min": None, "max": None, "bad": 0})
                o["n"] += 1
                o["sum"] += d
                o["min"] = d if o["min"] is None else min(o["min"], d)
                o["max"] = d if o["max"] is None else max(o["max"], d)
        return out

    def tx_aggregates(self, txid: str, fields: set) -> dict:
        from decimal import Decimal
        out = {}
        for f, n, tot, lo, hi, bad in self._db.execute(
                f"SELECT field, n, sum, min, max, bad FROM tx_accumulators WHERE txid=? AND field IN ({','.join('?' * len(fields)) or 'NULL'})", (txid, *fields)):
            out[f] = {"n": n, "sum": Decimal(tot), "min": None if lo is None else Decimal(lo), "max": None if hi is None else Decimal(hi), "bad": bad}
        return out

    # ------------------------------------------------------------------ bi-temporal policy records
    def record_policy(self, sha256: str, version: str, text: str, valid_from: float | None = None) -> dict:
        """Append a policy record and return it. Records are never edited: a correction is a NEW row (same valid_from, later recorded_at),
        and `policy_as_of(.., known_at=T)` shows what the ledger believed at T. When `valid_from` is None the policy came into force now."""
        with self._lock:
            now = self.clock()
            vf = now if valid_from is None else float(valid_from)
            cur = self._db.execute("INSERT INTO policy_versions(sha256, version, text, valid_from, recorded_at) VALUES (?,?,?,?,?)",
                                   (sha256, version, text, vf, now))
            return {"id": cur.lastrowid, "sha256": sha256, "version": version, "valid_from": vf, "recorded_at": now}

    def latest_policy_record(self) -> dict | None:
        """The most recently recorded policy (the one the ledger believes is in force now), or None."""
        r = self._db.execute("SELECT id, sha256, version, valid_from, recorded_at FROM policy_versions ORDER BY id DESC LIMIT 1").fetchone()
        return None if r is None else dict(zip(("id", "sha256", "version", "valid_from", "recorded_at"), r))

    def policy_as_of(self, valid_at: float, known_at: float | None = None) -> dict | None:
        """The policy text in force at real-world time `valid_at`, as the ledger knew it at `known_at` (default: now, i.e. current knowledge).
        Picks the record with the latest valid_from <= valid_at, ties broken by the latest recorded_at."""
        q = "SELECT id, sha256, version, text, valid_from, recorded_at FROM policy_versions WHERE valid_from <= ?"
        a: list = [valid_at]
        if known_at is not None:
            q += " AND recorded_at <= ?"
            a.append(known_at)
        r = self._db.execute(q + " ORDER BY valid_from DESC, id DESC LIMIT 1", a).fetchone()
        return None if r is None else dict(zip(("id", "sha256", "version", "text", "valid_from", "recorded_at"), r))

    def policy_by_sha(self, sha256: str) -> dict | None:
        r = self._db.execute("SELECT id, sha256, version, text, valid_from, recorded_at FROM policy_versions WHERE sha256=? ORDER BY id DESC LIMIT 1", (sha256,)).fetchone()
        return None if r is None else dict(zip(("id", "sha256", "version", "text", "valid_from", "recorded_at"), r))

    def state_as_of(self, valid_at: float, known_at: float | None = None, tool: str | None = None) -> dict:
        """State captures only: for each entity, the newest captured state (an after_state) observed at or before `valid_at` that the ledger had
        recorded by `known_at`. Entity = the first of order_id/payment_id/record_id/id in the action's args, else the tool name.
        -> {entity: {"state", "valid_time", "recorded_at", "receipt_sha256"}}"""
        from tenthlook_core import receipt as core
        out: dict = {}
        for e in self.events(limit=10**6):
            if e["event"] != "receipt" or "receipt" not in e["data"]:
                continue
            d = e["data"]["detail"]
            st = d.get("after_state") or {}
            vt = st.get("captured_at")
            if not st or vt is None or vt > valid_at or (known_at is not None and e["ts"] > known_at) or (tool and d.get("tool") != tool):
                continue
            args = d.get("action", {}).get("args", {})
            ent = next((f"{k}={args[k]}" for k in ("order_id", "payment_id", "record_id", "id") if k in args), d.get("tool"))
            if ent not in out or vt >= out[ent]["valid_time"]:
                out[ent] = {"state": st, "valid_time": vt, "recorded_at": e["ts"], "receipt_sha256": core.receipt_hash(e["data"]["receipt"])}
        return out

    def claim(self, idem_key: str, conversation_id: str, tool: str) -> tuple[str, dict | None]:
        """Atomically decide whether the caller may execute. Returns (outcome, prior):
        'claimed' (go ahead), 'executed' (prior = the executed event data; do NOT run), 'in_flight' (someone else is
        mid-call, or crashed mid-call: do not run)."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                last = self._db.execute("""SELECT event, data FROM events WHERE idem_key=? AND event IN
                                           ('claimed','executed','failed') ORDER BY seq DESC LIMIT 1""", (idem_key,)).fetchone()
                if last and last[0] == "executed":
                    out = ("executed", json.loads(last[1]))
                elif last and last[0] == "claimed":
                    out = ("in_flight", None)
                else:
                    self._db.execute("INSERT INTO events(ts, idem_key, conversation_id, tool, event, data) VALUES (?,?,?,?,?,?)",
                                     (self.clock(), idem_key, conversation_id, tool, "claimed", "{}"))
                    out = ("claimed", None)
                self._db.execute("COMMIT")
                return out
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def pending_action_sha(self, aid: str) -> str | None:
        """action_sha of the still-pending action with this approval id, else None."""
        with self._lock:
            row = self._db.execute("""SELECT idem_key, data FROM events WHERE event='pending'
                                      AND json_extract(data,'$.approval_id')=? ORDER BY seq DESC LIMIT 1""", (aid,)).fetchone()
            if not row or self.consent_state(row[0]) != "pending":
                return None
            return json.loads(row[1])["action_sha"]

    def approve(self, aid: str, who: str, deny: bool = False, reason: str = "", token: dict | None = None,
                proof: dict | None = None) -> tuple[bool, str]:
        """Out-of-band consent. Only a `pending` key can be approved/denied, once. When `self.guard` is set (the CLI and the
        UI always set it), an APPROVAL needs a token minted after a correct PIN: bound to this approval id + action sha, not
        expired, and its nonce never used before (single use). Denials never need one."""
        who = (who or "").strip()
        if not who:
            return False, "who is required"
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                out = self._approve_locked(aid, who, deny, reason, token, proof)
                self._db.execute("COMMIT")
                return out
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def _approve_locked(self, aid, who, deny, reason, token, proof=None) -> tuple[bool, str]:
        row = self._db.execute("""SELECT idem_key, conversation_id, tool, data, ts FROM events WHERE event='pending'
                                  AND json_extract(data,'$.approval_id')=? ORDER BY seq DESC LIMIT 1""", (aid,)).fetchone()
        if not row:
            return False, f"no pending action with id {aid}"
        key, conv, tool, data, held_ts = row
        st = self.consent_state(key)
        if st != "pending":
            return False, f"action {aid} is already {st}"
        if not deny and self.hold_ttl and self.clock() - held_ts > self.hold_ttl:
            return False, f"refused: this hold expired {int(self.clock() - held_ts - self.hold_ttl)}s ago; it was waiting too long to be a reliable decision. The agent must retry to raise a fresh one"
        sha = json.loads(data)["action_sha"]
        extra: dict = dict(proof or {})      # e.g. the Panel Cloud decision's nonce and signature (verified by the caller)
        for nk in ("cloud_nonce", "slack_nonce"):
            if extra.get(nk) and self._db.execute(f"""SELECT 1 FROM events WHERE event IN ('approved','denied')
                                                         AND json_extract(data,'$.{nk}')=? LIMIT 1""", (extra[nk],)).fetchone():
                return False, "refused: this remote decision was already used"
        if self.guard is not None and not deny:
            why = self.guard.check_token(token, aid, sha, deny)
            if why:
                return False, f"refused: {why}"
            used = self._db.execute("""SELECT 1 FROM events WHERE event IN ('approved','denied')
                                       AND json_extract(data,'$.token_nonce')=? LIMIT 1""", (token["nonce"],)).fetchone()
            if used:
                return False, "refused: approval token was already used"
            extra = {**extra, "token_nonce": token["nonce"], "pin_verified": True}
        self.append(key, conv, tool, "denied" if deny else "approved",
                    {"approval_id": aid, "who": who, "reason": reason, "action_sha": sha, **extra})
        return True, "denied" if deny else "approved"

    def close(self):
        with self._lock:
            self._db.close()

    # ------------------------------------------------------------------ reads
    def _rows(self, q: str, args=()) -> list[tuple]:
        with self._lock:
            return self._db.execute(q, args).fetchall()

    def events(self, idem_key: str | None = None, conversation_id: str | None = None, since_seq: int = 0,
               limit: int = 1000) -> list[dict]:
        q, a = "SELECT seq, ts, idem_key, conversation_id, tool, event, data FROM events WHERE seq > ?", [since_seq]
        if idem_key:
            q, a = q + " AND idem_key=?", a + [idem_key]
        if conversation_id:
            q, a = q + " AND conversation_id=?", a + [conversation_id]
        rows = self._rows(q + " ORDER BY seq LIMIT ?", (*a, limit))
        return [{"seq": r[0], "ts": r[1], "idem_key": r[2], "conversation_id": r[3], "tool": r[4], "event": r[5],
                 "data": json.loads(r[6])} for r in rows]

    def transaction_receipts(self, transaction_id: str) -> list[dict]:
        """Receipt events whose detail names this transaction, in ledger order. Indexed (events_receipt_tx): a transaction boundary no
        longer reads and parses the whole ledger, and there is no row cap (the scan it replaces stopped at the first 10**6 events)."""
        rows = self._rows("SELECT seq, ts, idem_key, conversation_id, tool, event, data FROM events WHERE event='receipt' "
                          "AND json_extract(data, '$.detail.transaction_id') = ? ORDER BY seq", (transaction_id,))
        return [{"seq": r[0], "ts": r[1], "idem_key": r[2], "conversation_id": r[3], "tool": r[4], "event": r[5],
                 "data": json.loads(r[6])} for r in rows]

    def has_event(self, idem_key: str, event: str) -> bool:
        return bool(self._rows("SELECT 1 FROM events WHERE idem_key=? AND event=? LIMIT 1", (idem_key, event)))

    def recent_events(self, conversation_id: str, event: str, since_ts: float, limit: int = 25) -> list[dict]:
        """Newest first: this conversation's `event` rows at or after `since_ts`. Bounded: a long conversation never costs a per-call scan of its whole history."""
        rows = self._rows("SELECT seq, ts, idem_key, conversation_id, tool, event, data FROM events WHERE conversation_id=? AND event=? AND ts>=? ORDER BY seq DESC LIMIT ?",
                          (conversation_id, event, since_ts, limit))
        return [{"seq": r[0], "ts": r[1], "idem_key": r[2], "conversation_id": r[3], "tool": r[4], "event": r[5], "data": json.loads(r[6])} for r in rows]

    def consent_state(self, idem_key: str) -> str | None:
        """pending | approved | denied | None (never needed consent)."""
        r = self._rows("""SELECT event FROM events WHERE idem_key=? AND event IN ('pending','approved','denied')
                          ORDER BY seq DESC LIMIT 1""", (idem_key,))
        return r[0][0] if r else None

    def approved_for(self, idem_key: str, action_sha: str) -> dict | None:
        """The approval event, if the latest consent event for this key is an approval of THIS exact action."""
        r = self._rows("""SELECT event, data FROM events WHERE idem_key=? AND event IN ('pending','approved','denied')
                          ORDER BY seq DESC LIMIT 1""", (idem_key,))
        if r and r[0][0] == "approved":
            d = json.loads(r[0][1])
            if d.get("action_sha") == action_sha:
                return d
        return None

    def prior_execution(self, idem_key: str) -> dict | None:
        r = self._rows("SELECT data FROM events WHERE idem_key=? AND event='executed'", (idem_key,))
        return json.loads(r[0][0]) if r else None

    def executed_under_shadow(self, idem_key: str) -> bool:
        """True when the recorded execution of this key ran in shadow mode (the `requested` event just before it says mode=shadow)."""
        r = self._rows("""SELECT json_extract(r.data,'$.mode') FROM events r WHERE r.idem_key=? AND r.event='requested'
                          AND r.seq < (SELECT MIN(seq) FROM events WHERE idem_key=? AND event='executed')
                          ORDER BY r.seq DESC LIMIT 1""", (idem_key, idem_key))
        return bool(r) and r[0][0] == "shadow"

    def action_sha_for_key(self, idem_key: str) -> str | None:
        r = self._rows("""SELECT json_extract(data,'$.action_sha') FROM events WHERE idem_key=? AND event IN
                          ('pending','claimed','executed','requested') AND json_extract(data,'$.action_sha') IS NOT NULL
                          ORDER BY seq LIMIT 1""", (idem_key,))
        return r[0][0] if r else None

    def pending(self) -> list[dict]:
        out = []
        for r in self._rows("SELECT idem_key FROM events WHERE event='pending' GROUP BY idem_key"):
            if self.consent_state(r[0]) == "pending" and not self.prior_execution(r[0]):
                ev = [e for e in self.events(idem_key=r[0]) if e["event"] == "pending"][-1]
                exp = ev["ts"] + self.hold_ttl if self.hold_ttl else None
                out.append({"approval_id": ev["data"]["approval_id"], "tool": ev["tool"], "ts": ev["ts"],
                            "conversation_id": ev["conversation_id"], "args": ev["data"].get("args"),
                            "reasons": ev["data"].get("reasons", []), "action_sha": ev["data"]["action_sha"],
                            "actor": ev["data"].get("actor"), "expires_at": exp, "expired": bool(exp and self.clock() > exp)})
        return sorted(out, key=lambda p: p["ts"])

    def hold_expired(self, idem_key: str) -> bool:
        """True when the latest pending event of this key is older than the hold TTL (it can no longer be approved)."""
        if not self.hold_ttl:
            return False
        r = self._rows("SELECT ts FROM events WHERE idem_key=? AND event='pending' ORDER BY seq DESC LIMIT 1", (idem_key,))
        return bool(r) and self.clock() - r[0][0] > self.hold_ttl

    # ------------------------------------------------------------------ approval-latency instrumentation (measured from the first build)
    def record_view(self, approval_id: str, surface: str) -> bool:
        """First time a human-facing surface (ui, slack, cli, cloud) shows this hold: one `hold_viewed` event, so time-to-decision is measurable. Idempotent per (hold, surface)."""
        with self._lock:
            row = self._db.execute("""SELECT idem_key, conversation_id, tool, ts FROM events WHERE event='pending' AND json_extract(data,'$.approval_id')=? ORDER BY seq DESC LIMIT 1""", (approval_id,)).fetchone()
            if not row or self.consent_state(row[0]) != "pending":
                return False
            if self._db.execute("""SELECT 1 FROM events WHERE idem_key=? AND event='hold_viewed' AND json_extract(data,'$.surface')=? AND seq > (SELECT MAX(seq) FROM events WHERE idem_key=? AND event='pending') LIMIT 1""",
                                (row[0], surface, row[0])).fetchone():
                return False
            self.append(row[0], row[1], row[2], "hold_viewed", {"approval_id": approval_id, "surface": surface})
            return True

    def hold_stats(self, since_ts: float = 0.0) -> list[dict]:
        """One row per decided hold: when it was held, first shown, decided; by whom and where; and the two durations that matter."""
        out = []
        for key, aid, ts, tool in self._rows("SELECT idem_key, json_extract(data,'$.approval_id'), ts, tool FROM events WHERE event='pending' AND ts>=? ORDER BY seq", (since_ts,)):
            d = self._rows("""SELECT event, ts, data FROM events WHERE idem_key=? AND event IN ('approved','denied') AND seq > (SELECT MAX(seq) FROM events x WHERE x.idem_key=? AND x.event='pending' AND x.ts<=?) ORDER BY seq LIMIT 1""", (key, key, ts))
            if not d:
                continue
            v = self._rows("SELECT MIN(ts) FROM events WHERE idem_key=? AND event='hold_viewed' AND ts>=?", (key, ts))
            viewed = v[0][0] if v and v[0][0] is not None else None
            data = json.loads(d[0][2])
            out.append({"approval_id": aid, "tool": tool, "held_at": ts, "first_viewed_at": viewed, "decided_at": d[0][1], "decision": d[0][0],
                        "surface": data.get("surface", "unknown"), "queue_wait_s": round(d[0][1] - ts, 3),
                        "review_s": None if viewed is None else round(max(0.0, d[0][1] - viewed), 3)})
        return out

    # ------------------------------------------------------------------ operational metrics (enforcement health)
    def record_metric(self, tool: str, latency_us: int, status: str, fail_closed: bool, unknown: bool) -> None:
        try:
            with self._lock:
                self._db.execute("INSERT INTO metrics(ts, tool, latency_us, status, fail_closed, unknown) VALUES (?,?,?,?,?,?)",
                                 (self.clock(), tool, latency_us, status, int(fail_closed), int(unknown)))
        except Exception:
            pass      # telemetry must never affect a decision

    def health(self, since_ts: float = 0.0) -> dict:
        rows = self._rows("SELECT latency_us, status, fail_closed, unknown FROM metrics WHERE ts>=? ORDER BY latency_us", (since_ts,))
        n = len(rows)
        pct = lambda p: round(rows[min(n - 1, int(p / 100 * (n - 1) + 0.5))][0] / 1000, 3) if n else None
        by = {}
        for _l, st, _fc, _u in rows:
            by[st] = by.get(st, 0) + 1
        return {"calls": n, "p50_ms": pct(50), "p99_ms": pct(99), "max_ms": round(rows[-1][0] / 1000, 3) if n else None, "by_status": by,
                "fail_closed": sum(r[2] for r in rows), "timeouts_or_unknown": sum(r[3] for r in rows)}

    def executed_for(self, tool: str, since_ts: float, conversation_id: str | None = None) -> list[tuple[float, float | None]]:
        """(ts, amount) of EXECUTED actions of `tool`. Across the whole ledger (every session) unless `conversation_id` is given."""
        q, a = "SELECT ts, json_extract(data,'$.amount') FROM events WHERE event='executed' AND tool=? AND ts>?", [tool, since_ts]
        if conversation_id is not None:
            q, a = q + " AND conversation_id=?", a + [conversation_id]
        return [(r[0], r[1]) for r in self._rows(q + " ORDER BY seq", a)]

    def executed_with_field(self, tool: str, field: str, value, since_ts: float, conversation_id: str | None = None) -> list[float]:
        """Timestamps of EXECUTED actions of `tool` whose request carried args[field] == value (shadow executions count: they really ran).
        Across every session unless `conversation_id` is given."""
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", field):
            return []
        v = value if isinstance(value, (int, float, str)) and not isinstance(value, bool) else json.dumps(value)
        q = """SELECT e.ts FROM events e JOIN events r ON r.idem_key = e.idem_key AND r.event = 'requested'
               WHERE e.event = 'executed' AND e.tool = ? AND e.ts > ? AND json_extract(r.data, ?) = ?"""
        a = [tool, since_ts, f'$.args."{field}"', v]
        if conversation_id is not None:
            q, a = q + " AND e.conversation_id = ?", a + [conversation_id]
        return [r[0] for r in self._rows(q + " ORDER BY e.seq", a)]

    # ------------------------------------------------------------------ circuit breaker
    BREAKER_KEY = "circuit-breaker"

    def trip_count(self, since_ts: float) -> int:
        """Enforced blocks (not human denials, not blocks caused by an active freeze) since `since_ts`."""
        return self._rows("SELECT COUNT(*) FROM events WHERE event='blocked' AND ts>? AND json_extract(data,'$.trip')=1", (since_ts,))[0][0]

    def freeze_state(self) -> dict | None:
        """The active freeze (its event data plus `seq` and `ts`), or None when writes are not frozen."""
        rows = self._rows("SELECT seq, ts, event, data FROM events WHERE idem_key=? ORDER BY seq DESC LIMIT 1", (self.BREAKER_KEY,))
        if not rows or rows[0][2] != "freeze":
            return None
        return {**json.loads(rows[0][3]), "seq": rows[0][0], "ts": rows[0][1]}

    def freeze(self, reason: str, blocks: int, per_seconds: float) -> bool:
        """Record a freeze unless one is already active. Returns True if this call froze."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                if self.freeze_state() is not None:
                    self._db.execute("COMMIT"); return False
                self.append(self.BREAKER_KEY, "", "*", "freeze", {"reason": reason, "blocks": blocks, "per_seconds": per_seconds})
                self._db.execute("COMMIT"); return True
            except BaseException:
                self._db.execute("ROLLBACK"); raise

    def unfreeze(self, who: str, token: dict | None = None, proof: dict | None = None) -> tuple[bool, str]:
        """A human lifts the freeze. With a PIN guard installed (CLI / UI) it needs a token minted after a correct PIN, bound to this
        exact freeze and used once, like an approval. A verified Panel Cloud decision is passed as `proof` (single-use nonce)."""
        who = (who or "").strip()
        if not who:
            return False, "who is required"
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                fs = self.freeze_state()
                if fs is None:
                    self._db.execute("ROLLBACK"); return False, "writes are not frozen"
                ref = f"freeze-{fs['seq']}"
                extra = dict(proof or {})
                if extra.get("cloud_nonce") and self._db.execute("SELECT 1 FROM events WHERE event='unfreeze' AND json_extract(data,'$.cloud_nonce')=? LIMIT 1", (extra["cloud_nonce"],)).fetchone():
                    self._db.execute("ROLLBACK"); return False, "refused: this cloud decision was already used"
                if self.guard is not None and not extra.get("cloud_nonce"):
                    why = self.guard.check_token(token, ref, ref, False)
                    if why:
                        self._db.execute("ROLLBACK"); return False, f"refused: {why}"
                    if self._db.execute("SELECT 1 FROM events WHERE event IN ('approved','denied','unfreeze') AND json_extract(data,'$.token_nonce')=? LIMIT 1", (token["nonce"],)).fetchone():
                        self._db.execute("ROLLBACK"); return False, "refused: approval token was already used"
                    extra = {**extra, "token_nonce": token["nonce"], "pin_verified": True}
                self.append(self.BREAKER_KEY, "", "*", "unfreeze", {"who": who, "freeze_seq": fs["seq"], **extra})
                self._db.execute("COMMIT"); return True, "unfrozen"
            except BaseException:
                self._db.execute("ROLLBACK"); raise

    def executed_in_conversation(self, conversation_id: str) -> list[dict]:
        return [e for e in self.events(conversation_id=conversation_id, limit=100000) if e["event"] == "executed"]

    def receipts(self) -> list[dict]:
        """Signed tenthlook-core receipts, oldest first (the chain). Pre-chain receipts from earlier versions are not included."""
        return [e["data"]["receipt"] for e in self.events(limit=10**6) if e["event"] == "receipt" and "receipt" in e["data"]]

    def receipt_details(self) -> list[dict]:
        """The detail record behind each receipt's trace_sha256, in the same order as receipts()."""
        return [e["data"]["detail"] for e in self.events(limit=10**6) if e["event"] == "receipt" and "receipt" in e["data"]]
