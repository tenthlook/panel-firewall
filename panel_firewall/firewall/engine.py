"""The firewall: intercept -> verify -> consent -> execute (once) -> log -> receipt.

Fail closed: any exception while validating, any unknown tool, bad argument shape or ledger problem is a BLOCK with a
reason; nothing here passes a call through on error. Consent is only ever read from the ledger (written by
`usepanel approve` / the local UI), never from the tool call itself.
"""
from __future__ import annotations

import logging
import time
import uuid
from contextlib import nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from decimal import Decimal

from panel_firewall.firewall import anomaly, taint, telemetry
from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.counterexample import cx, num
from panel_firewall.firewall.ledger import Ledger, approval_id
from panel_firewall.firewall.policy import (
    LedgerState,
    Policy,
    uses_aggregates,
    window_needed,
)
from panel_firewall.firewall.receipts import Signer, make_receipt
from panel_firewall.firewall.schema import clean_actor
from panel_firewall.firewall.types import (
    ENFORCE_MODES as ENFORCE,
    ALLOW,
    BLOCK,
    NEEDS_CONSENT,
    Action,
    FirewallError,
    Result,
    Verdict,
    canonical,
)

log = logging.getLogger("panel_firewall.firewall")


@dataclass
class Outcome:
    status: str                    # executed | replayed | blocked | needs_consent | dry_run | failed | in_flight
    verdict: Verdict
    result: Result | None = None
    approval_id: str | None = None
    receipt: dict | None = None
    idempotency_key: str = ""
    shadow: dict | None = None     # shadow mode only: {"would": "block"|"ask", "reasons": [...]}; never shown to the agent

    def to_dict(self) -> dict:
        return {"status": self.status, "verdict": self.verdict.to_dict(), "approval_id": self.approval_id,
                "result": self.result.to_dict() if self.result else None, "idempotency_key": self.idempotency_key,
                "receipt": self.receipt, "shadow": self.shadow}


class Firewall:
    def __init__(self, policy: Policy, ledger: Ledger, signer: Signer, connectors: list[Connector], mode: str | None = None,
                 clock=time.time, consent_wait: float = 0.0, sleep=time.sleep, capture_state: bool | None = None):
        if signer is None:
            raise FirewallError("a signing key is required (run `usepanel keygen`)")
        self.policy, self.ledger, self.signer, self.connectors = policy, ledger, signer, connectors
        self.mode = mode or policy.mode
        self.clock, self.consent_wait, self.sleep = clock, consent_wait, sleep
        self._pol_ref = None
        self.capture_state = capture_state if capture_state is not None else policy.raw.get("capture_state", self.mode == "shadow")
        from panel_firewall.firewall.transactions import TransactionManager
        self.transactions = TransactionManager(self)
        self.on_internal_error = None      # callable() set by a BundleStore: counts evaluation crashes so a bad bundle is taken out by itself
        self.ledger.hold_ttl = float(policy.raw.get("approval_ttl_seconds", 3600))
        self._resv: ContextVar = ContextVar("panel_reservation", default=None)   # per call: {"key", "owner"} of the reservation this call holds

    @property
    def world(self):
        """`fw.world.simulate(plan)`: test a candidate sequence against the live state without executing, recording or signing anything (world.py)."""
        from panel_firewall.firewall.world import World
        return World(self)

    def rollback_plan(self, transaction_id):
        from panel_firewall.firewall.rollback import rollback_plan
        return rollback_plan(self, transaction_id)

    def begin_transaction(self, transaction_id, expected_steps=None, session="default", parent_transaction_id=None):
        return self.transactions.begin(transaction_id, expected_steps, session, parent_transaction_id)

    def end_transaction(self, transaction_id):
        return self.transactions.end(transaction_id)

    def transaction(self, transaction_id):
        return self.transactions.get(transaction_id)

    # -------------------------------------------------------------- helpers
    def connector_for(self, tool: str) -> Connector | None:
        for c in self.connectors:
            if c.owns(tool):
                return c
        return None

    def _risk(self, tool: str, c: Connector | None) -> str:
        rule = self.policy.rule_for(tool) or {}
        if rule.get("risk"):
            return rule["risk"]
        if c:
            for a in c.describe_actions():
                if a.name == tool:
                    return a.risk
        return "write"

    def _state(self, tool: str, now: float, action: Action | None = None) -> LedgerState:
        rule = self.policy.rule_for(tool) or {}
        w = window_needed(rule)
        led = self.ledger
        me = action.key() if action is not None else None       # an action never counts against itself (a concurrent retry of the same key)
        # "Committed" = executed + reserved: a reservation is a step that passed its check and has not finished yet. Counting it is what makes
        # N parallel calls see each other.
        st = LedgerState(led.executed_for(tool, now - w) + led.reserved_for(tool, now - w, None, me) if w else [])
        conv = action.conversation_id if action is not None else None
        if w and conv is not None and any((rule.get(k) or {}).get("cross_session", True) is False for k in ("rate_limit", "max_total_amount")):
            st.executed_conv = led.executed_for(tool, now - w, conv) + led.reserved_for(tool, now - w, conv, me)
        ev = rule.get("entity_velocity")
        if ev and action is not None and isinstance(action.args, dict) and action.args.get(ev["field"]) not in (None, ""):
            since = now - float(ev["per_seconds"])
            st.entity = led.executed_with_field(tool, ev["field"], action.args[ev["field"]], since) + led.reserved_with_field(tool, ev["field"], action.args[ev["field"]], since, me)
        if action is not None and uses_aggregates(rule):
            st.tx_acc = self._tx_acc(me)
        dg = rule.get("duplicate_guard")
        if dg and action is not None and isinstance(action.args, dict) and action.args.get(dg["field"]) not in (None, ""):
            since = now - float(dg["within_seconds"])
            st.same_field = led.executed_with_field(tool, dg["field"], action.args[dg["field"]], since) + led.reserved_with_field(tool, dg["field"], action.args[dg["field"]], since, me)
        return st

    def _tx_acc(self, exclude_key: str | None = None) -> dict:
        """Running aggregates of the EXECUTED steps of the open transaction (exact accumulators kept in the ledger; blocked / pending attempts
        never count) plus the steps that hold a reservation but have not been recorded yet."""
        txid = self.transactions.current.get()
        if not (txid and self.transactions.agg_fields):
            return {}
        acc = self.ledger.tx_aggregates(txid, self.transactions.agg_fields)
        for f, r in self.ledger.reserved_tx_aggregates(txid, self.transactions.agg_fields, exclude_key).items():
            a = acc.get(f)
            if a is None:
                acc[f] = r
            else:
                lo = [x for x in (a["min"], r["min"]) if x is not None]
                hi = [x for x in (a["max"], r["max"]) if x is not None]
                acc[f] = {"n": a["n"] + r["n"], "sum": a["sum"] + r["sum"], "min": min(lo) if lo else None, "max": max(hi) if hi else None, "bad": a["bad"]}
        return acc

    def _needs_reservation(self, tool: str, rule: dict | None) -> bool:
        """True when this tool's verdict depends on what OTHER calls have done (a cumulative / rate / velocity / duplicate / aggregate rule)."""
        mo = self.policy.raw.get("max_total_outflow")
        if mo and tool in mo["tools"]:
            return True
        rule = rule or {}
        return any(k in rule for k in ("rate_limit", "max_total_amount", "entity_velocity", "duplicate_guard")) or uses_aggregates(rule)

    def _reservation_fields(self, action: Action) -> dict:
        from panel_firewall.firewall.expr import to_decimal
        out = {}
        for f in self.transactions.agg_fields:
            if f in action.args and action.args[f] is not None:
                d = to_decimal(action.args[f])
                if d is not None:
                    out[f] = str(d)
        return out

    # -------------------------------------------------------------- cross-tool outflow
    def _outflow_reasons(self, action: Action, now: float) -> list[tuple[str, dict]]:
        """`max_total_outflow`: money out summed across the listed tools, every session. Returns block reasons (empty = fine or not applicable)."""
        mo = self.policy.raw.get("max_total_outflow")
        if not mo or action.tool not in mo["tools"]:
            return []
        if self._risk(action.tool, self.connector_for(action.tool)) == "read":
            return []
        amt = self._amount(action)
        if amt is None or amt < 0 or amt != amt or amt == float("inf"):
            af = (self.policy.rule_for(action.tool) or {}).get("amount_field", "amount")
            return [(f"total outflow: '{af}' is missing or not a finite non-negative number, so it cannot be counted against the outflow cap",
                     cx("outflow_amount_invalid", field=af))]
        since, me = now - float(mo["per_seconds"]), action.key()
        total = sum(a or 0 for t in mo["tools"] for _ts, a in self.ledger.executed_for(t, since) + self.ledger.reserved_for(t, since, None, me))
        if total + amt > mo["amount"]:
            return [(f"total outflow: {total + amt:g} across {', '.join(mo['tools'])} in {mo['per_seconds']:g}s would exceed {mo['amount']:g}",
                     cx("outflow_cap", cumulative=num(total + amt), already=num(total), this_action=num(amt), maximum=num(mo["amount"]),
                        excess=num(total + amt - mo["amount"]), max_allowable=num(max(0, mo["amount"] - total)), per_seconds=num(mo["per_seconds"]),
                        tools=list(mo["tools"])))]
        return []

    # -------------------------------------------------------------- circuit breaker
    def _taint_labels(self, action: Action, out: Outcome) -> list[str] | None:
        cfg = taint.settings(self.policy)
        if cfg is None or out.status != "executed" or out.result is None:
            return None
        try:
            return taint.fields_read(cfg, action, out.result.output) or None
        except Exception:
            log.exception("taint: could not read the result's fields")
            return None

    def _taint_reasons(self, action: Action) -> list[tuple[str, dict]]:
        """Block reasons when `action` is an external send and an earlier step of this conversation read a sensitive field. Same shape as `_outflow_reasons`."""
        cfg = taint.settings(self.policy)
        if cfg is None or not taint.is_send(cfg, action.tool, action.args):
            return []
        seen = self.ledger.taint_for(action.conversation_id)
        return [(f"{field} was read at step {info['first_step']}; {action.tool} would send data out of this conversation after that read",
                 cx("taint", field=field, read_at_step=info["first_step"], tool=action.tool))
                for field, info in sorted(seen.items(), key=lambda kv: kv[1]["first_step"])]

    def _breaker(self) -> dict | None:
        """The policy's circuit-breaker settings (defaults filled in), or None when it is off. It never acts in shadow mode."""
        cb = self.policy.raw.get("circuit_breaker")
        if cb is None or cb.get("enabled") is False or self.mode == "shadow":
            return None
        return {"blocks": int(cb.get("blocks", 3)), "per_seconds": float(cb.get("per_seconds", 60))}

    def frozen(self) -> dict | None:
        return self.ledger.freeze_state() if self._breaker() else None

    def _maybe_trip(self, now: float) -> None:
        cb = self._breaker()
        if not cb or self.ledger.freeze_state() is not None:
            return
        n = self.ledger.trip_count(now - cb["per_seconds"])
        if n < cb["blocks"]:
            return
        reason = f"circuit breaker tripped: {n} blocked actions in {cb['per_seconds']:g}s (limit {cb['blocks']}); every tool that is not a read is frozen"
        if self.ledger.freeze(reason, n, cb["per_seconds"]):
            log.error("[circuit breaker] %s. A human must run `usepanel unfreeze`.", reason)
            telemetry.record_breaker_trip(self.policy, self.ledger, now)
            self._breaker_receipt("frozen", reason, n, cb["per_seconds"], None)

    def _breaker_receipt(self, outcome: str, reason: str, n: int, per: float, who: str | None) -> dict | None:
        a = Action("panel.circuit_breaker", {"blocks": n, "per_seconds": per}, "circuit-breaker")
        return self._receipt(a, f"breaker-{outcome}-{int(self.clock() * 1000)}", Verdict(BLOCK if outcome == "frozen" else ALLOW, [reason]), outcome, None, who)

    def unfreeze(self, who: str, token: dict | None = None, proof: dict | None = None) -> tuple[bool, str]:
        fs = self.ledger.freeze_state()
        ok, msg = self.ledger.unfreeze(who, token, proof)
        if ok and fs:
            self._breaker_receipt("unfrozen", f"circuit breaker lifted by {who}", fs.get("blocks", 0), fs.get("per_seconds", 0), who)
        return ok, msg

    def _amount(self, action: Action) -> float | None:
        rule = self.policy.rule_for(action.tool) or {}
        v = action.args.get(rule.get("amount_field", "amount")) if isinstance(action.args, dict) else None
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

    def _policy_ref(self) -> dict:
        """The ledger's record of the policy in force RIGHT NOW (recorded on first use, and again whenever the active policy content changes,
        e.g. a cloud sync). Signed into every receipt's detail, so a receipt names the exact version, never "current policy"."""
        pol = self.policy
        ref = self._pol_ref
        if ref is None or ref["sha256"] != pol.sha256:
            ref = self.ledger.latest_policy_record()
            if ref is None or ref["sha256"] != pol.sha256:       # first use, or the policy content changed (also A -> B -> A)
                ref = self.ledger.record_policy(pol.sha256, pol.version, pol.text or canonical(pol.raw))
            self._pol_ref = ref
        return {k: ref[k] for k in ("sha256", "version", "valid_from", "recorded_at")}

    def _invariants_sha(self) -> str:
        """SHA-256 of the effective invariant set for the policy in force (invariants.py); recomputed only when the active policy object changes."""
        memo = getattr(self, "_inv_memo", None)
        if memo is None or memo[0] is not self.policy:
            from panel_firewall.firewall import invariants
            memo = self._inv_memo = (self.policy, invariants.digest(self.policy))
        return memo[1]

    def _receipt(self, action: Action, key: str, verdict: Verdict, outcome: str, result_id, approved_by=None, extra=(), before_state=None, after_state=None,
                 unenforced: str | None = None) -> dict | None:
        try:
            ts = self.clock()
            pref = self._policy_ref()
            return self.ledger.append_receipt(key, action.conversation_id, action.tool, lambda prev: make_receipt(
                self.signer, action, key, self.policy.sha256, self.policy.version, verdict, outcome, result_id, ts, approved_by, prev, extra, before_state, after_state, self.transactions.current.get(), pref, unenforced, self._invariants_sha()))
        except Exception as e:  # the action already happened or was refused; a missing receipt must be visible
            log.error("could not write receipt for %s: %s", key, type(e).__name__)
            return None

    def _internal_error(self) -> None:
        if self.on_internal_error:
            try:
                self.on_internal_error()
            except Exception:
                log.exception("on_internal_error failed")

    def _fail_open(self, action: Action, why: str) -> Outcome | None:
        """Panel could not decide (an internal error). For a tool whose rule says `fail_posture: open` AND that is a read, the call runs anyway and a signed
        receipt says in so many words that nothing was enforced. Everything else returns None and the caller blocks (fail closed). The receipt is written
        BEFORE the read runs: if the evidence cannot be recorded, the call is not made. Never reached for writes: policy parsing refuses `open` on them and this
        re-checks the connector's own declared risk."""
        try:
            if self.mode == "shadow" or self.policy.fail_posture(action.tool) != "open":
                return None
            conn = self.connector_for(action.tool)
            declared = next((a.risk for a in conn.describe_actions() if a.name == action.tool), "write") if conn is not None else "write"
            if conn is None or declared != "read" or self._risk(action.tool, conn) != "read":     # BOTH the connector and the rule must say read
                return None
            key, sha = action.key(), action.sha()
            note = f"UNENFORCED: Panel could not decide ({why}); this read-only call was allowed to run by its fail_posture: open"
            v = Verdict(ALLOW, [note])
            rec = self._receipt(action, key, v, "unenforced", None, extra=("enforcement=unenforced",), unenforced=why)
            if rec is None:
                return None
            try:
                res = conn.execute(action, self.mode)
            except Exception as e:
                res = Result(False, error=f"{type(e).__name__}: {e}"[:500])
            log.error("[fail-open] %s: %s", action.tool, why)
            return Outcome("executed" if res.ok else "failed", v, res, receipt=rec, idempotency_key=key)
        except Exception:
            return None

    def _blocked(self, action: Action, key: str, reasons: list[str], event="blocked", trip: bool = True, cxs: list[dict] | None = None) -> Outcome:
        """`trip=False` for blocks that are not evidence of a misbehaving agent (a human's denial, a freeze already in force)."""
        v = Verdict(BLOCK, reasons, list(cxs or []))
        try:
            self.ledger.append(key, action.conversation_id, action.tool, event, {"reasons": reasons, "action_sha": _safe_sha(action), "trip": 1 if trip else 0,
                                                                                    **({"counterexamples": v.counterexamples} if v.counterexamples else {})})
        except Exception:
            log.error("ledger unavailable while recording a block")
        rec = self._receipt(action, key, v, "blocked", None) if _signable(action) else None
        if trip:
            if self.mode != "shadow":     # a human's denial or a freeze already in force is not new evidence of an exploit
                telemetry.record_verdict(self.policy, self.ledger, action, reasons, "block", self.clock())
            try:
                self._maybe_trip(self.clock())
            except Exception:
                log.exception("circuit breaker check failed")
        return Outcome("blocked", v, receipt=rec, idempotency_key=key)

    # -------------------------------------------------------------- main entry
    def handle(self, action: Action) -> Outcome:
        t0 = time.perf_counter_ns()
        out = self._handle_inner(action)
        try:
            fc = out.status == "blocked" and any(r.startswith(("internal error", "validation failed")) for r in out.verdict.reasons)
            self.ledger.record_metric(action.tool if isinstance(action.tool, str) else "?", (time.perf_counter_ns() - t0) // 1000, out.status, fc,
                                      bool(out.result and getattr(out.result, "unknown", False)))
        except Exception:
            pass
        return out

    def _handle_inner(self, action: Action) -> Outcome:
        try:
            txid = self.transactions.select(action) if isinstance(action.args, dict) and isinstance(action.tool, str) else None
            token = self.transactions.current.set(txid)
            holder: dict = {}
            rtoken = self._resv.set(holder)
            try:
                out = self._handle(action)
                if txid:
                    self.transactions.record(txid, action, out, (holder["key"], holder["owner"]) if holder else None, self._taint_labels(action, out))
                return out
            finally:
                if holder:      # every path that did not execute (blocked, held, failed, crashed) gives the reservation back; no-op if already released
                    try:
                        self.ledger.release(holder["key"], holder["owner"])
                    except Exception:
                        log.exception("could not release reservation")
                self._resv.reset(rtoken)
                self.transactions.current.reset(token)
        except Exception as e:  # fail closed (or, for a read-only tool that says `fail_posture: open`, run it and say so in a signed receipt)
            log.exception("engine exception")
            self._internal_error()
            fo = self._fail_open(action, f"internal error: {type(e).__name__}") if isinstance(action.tool, str) and isinstance(action.args, dict) else None
            if fo is not None:
                return fo
            try:
                key = action.key()
            except Exception:
                key = "invalid"
            return Outcome("blocked", Verdict(BLOCK, [f"internal error ({type(e).__name__}); blocked for safety"], [cx("internal_error", error=type(e).__name__)]), idempotency_key=key)

    def _handle(self, action: Action) -> Outcome:
        if not isinstance(action.tool, str) or not action.tool or not isinstance(action.args, dict):
            return Outcome("blocked", Verdict(BLOCK, ["malformed call: tool must be a string and arguments an object"],
                                              [cx("malformed_call", why="tool must be a string and arguments an object")]))
        try:
            key, sha = action.key(), action.sha()
        except (TypeError, ValueError) as e:
            return Outcome("blocked", Verdict(BLOCK, [f"arguments are not valid JSON data ({type(e).__name__})"],
                                              [cx("malformed_call", why=f"arguments are not valid JSON data ({type(e).__name__})")]))
        led, now = self.ledger, self.clock()
        known = led.action_sha_for_key(key)
        if action.idempotency_key and known and known != sha:
            return self._blocked(action, key, ["idempotency key was already used for a different action"], cxs=[cx("idempotency_conflict", key=key)])
        conn_early = self.connector_for(action.tool)
        is_read = conn_early is not None and self._risk(action.tool, conn_early) == "read"
        # A tool with `sql_arg` is one tool (one declared risk) covering every statement it's handed. Its *declared*
        # risk ("write", typically, since the policy can't know in advance what the agent will send) is right for
        # consent/approval decisions, which must stay conservative. But it is NOT right for caching: a SELECT's
        # answer changes over time and must never be served stale, and a DDL statement that somehow gets past the
        # SQL guard (it shouldn't) must never be reported as "already executed" when the real state may differ from
        # whatever the cache remembers. So, independent of declared risk, never cache or replay SELECT or any
        # non-DML statement kind (DROP/ALTER/TRUNCATE/CREATE/PRAGMA/ATTACH/DETACH/an unparsed Command) under this key.
        # INSERT/UPDATE/DELETE keep the normal run-once guarantee below.
        cache_exempt = False
        if conn_early is not None and not is_read and (self.policy.rule_for(action.tool) or {}).get("sql_arg"):
            try:
                sql_kind = conn_early.facts(action, self.policy).get("sql_kind")
            except Exception:
                sql_kind = None
            cache_exempt = sql_kind is not None and sql_kind not in ("insert", "update", "delete")
        skip_cache = is_read or cache_exempt
        prior = None if skip_cache else led.prior_execution(key)   # reads, and any non-DML statement, are never replayed
        if prior is not None and self.mode != "shadow" and conn_early is not None and led.executed_under_shadow(key):
            # This key ran in shadow mode, when nothing was enforced. Enforcing now must not hand back that run as if it had passed the
            # policy: re-check it. It is never run again (it really happened, and a second run would repeat the side effect).
            try:
                sv = conn_early.validate(action, self.policy, self._state(action.tool, now, action), now)
                ask = sv.decision != ALLOW or (self.mode == "approval" and self._risk(action.tool, conn_early) != "read")
            except Exception:
                ask = True
            if ask:
                return self._blocked(action, key, ["this exact action already ran in shadow mode, before enforcement was on, and enforcement would not "
                                                   "have allowed it; it is not replayed as a success and it is not run again"], trip=False, cxs=[cx("shadow_replay", key=key)])
        if prior is not None:  # a repeat of something already done: replay, never run again
            res = Result(True, prior.get("result_id"), prior.get("output"))
            return Outcome("replayed", Verdict(ALLOW, ["already executed; returning the recorded result"]), res,
                           idempotency_key=key)
        conn = self.connector_for(action.tool)
        if conn is None:
            return self._blocked(action, key, [f"unknown action '{action.tool}': no connector handles it (default deny)"], cxs=[cx("no_connector", tool=action.tool)])
        try:
            if self._breaker() and self._risk(action.tool, conn) != "read" and led.freeze_state() is not None:
                return self._blocked(action, key, ["circuit breaker: writes are frozen after repeated blocked actions until a human unfreezes (usepanel unfreeze)"], trip=False, cxs=[cx("circuit_breaker")])
            # Check and reservation are ONE write (BEGIN IMMEDIATE): other threads and processes wait here, so each check sees every
            # earlier admitted call's delta. A call that would breach fails HERE, not later at record time.
            reserving = (self.mode in ENFORCE and self._risk(action.tool, conn) != "read" and not skip_cache
                         and self._needs_reservation(action.tool, self.policy.rule_for(action.tool)))
            tcfg = taint.settings(self.policy)
            reserving = reserving or (tcfg is not None and self.mode in ENFORCE and not skip_cache and self._risk(action.tool, conn) != "read"
                                      and taint.is_send(tcfg, action.tool, action.args))
            with (led.exclusive() if reserving else nullcontext()):
                pre = self._outflow_reasons(action, now) + self._taint_reasons(action)    # before the per-tool rules; folded into the verdict so shadow mode records it too
                out_reasons = [r for r, _ in pre]
                v = conn.validate(action, self.policy, self._state(action.tool, now, action), now)
                if out_reasons:
                    v = Verdict(BLOCK, out_reasons + (v.reasons if v.decision == BLOCK else []),
                                [c for _, c in pre] + (v.counterexamples if v.decision == BLOCK else []))
                if reserving and v.decision != BLOCK:
                    holder, owner = self._resv.get(), uuid.uuid4().hex
                    if led.reserve(key, owner, action.conversation_id, action.tool, self._amount(action), self.transactions.current.get(),
                                   self._reservation_fields(action), action.args) and holder is not None:
                        holder.update(key=key, owner=owner)
        except Exception as e:
            self._internal_error()
            fo = self._fail_open(action, f"validation failed: {type(e).__name__}")
            if fo is not None:
                return fo
            return self._blocked(action, key, [f"validation failed ({type(e).__name__}: {e}); blocked for safety"], cxs=[cx("internal_error", error=type(e).__name__)])
        anoms, asev = anomaly.check(self.policy, led, action, key, now)
        hold_at = (anomaly.settings(self.policy) or {}).get("hold_severity")
        if anoms and hold_at is not None and asev >= hold_at and self.mode != "shadow" and self._risk(action.tool, conn) != "read" and v.decision != BLOCK:
            # a statistical flag can only HOLD (needs a human), never block, and only when the human set hold_severity
            v = Verdict(NEEDS_CONSENT, (v.reasons if v.decision == NEEDS_CONSENT else []) + [anomaly.hold_reason(anoms, asev, hold_at)])
        led.append(key, action.conversation_id, action.tool, "requested",
                   {"action_sha": sha, "args": action.args, "verdict": v.to_dict(), "mode": self.mode})
        if self.mode == "shadow":
            return self._shadow(action, key, sha, conn, v, skip_cache)
        if v.decision == BLOCK:
            return self._blocked(action, key, v.reasons, cxs=v.counterexamples)
        if self.mode == "dry_run":
            r = conn.execute(action, "dry_run")
            led.append(key, action.conversation_id, action.tool, "dry_run",
                       {"action_sha": sha, "verdict": v.to_dict(), "output": r.output})
            return Outcome("dry_run", v, r, idempotency_key=key)
        if v.decision == ALLOW and self.mode == "approval" and self._risk(action.tool, conn) != "read":
            v = Verdict(NEEDS_CONSENT, ["approval mode: every non-read action needs a human"])
        approver = None
        if v.decision == NEEDS_CONSENT:
            if led.consent_state(key) == "denied":
                return self._blocked(action, key, ["a human denied this action"], trip=False, cxs=[cx("human_denied", key=key)])
            ap = led.approved_for(key, sha)
            if ap is None:
                aid = approval_id(key)
                if led.consent_state(key) != "pending" or led.hold_expired(key):     # an expired hold is replaced by a fresh one, never silently revived
                    led.append(key, action.conversation_id, action.tool, "pending",
                               {"approval_id": aid, "action_sha": sha, "args": action.args, "reasons": v.reasons, "actor": clean_actor(action.actor)})
                    telemetry.record_verdict(self.policy, self.ledger, action, v.reasons, "needs_consent", self.clock())
                ap = self._wait_for_approval(key, sha)
                if ap is None:
                    if led.consent_state(key) == "denied":
                        return self._blocked(action, key, ["a human denied this action"], trip=False, cxs=[cx("human_denied", key=key)])
                    before = self._capture_before(conn, action)
                    rec = self._receipt(action, key, v, "needs_consent", None, before_state=before) if self.capture_state else None
                    return Outcome("needs_consent", v, approval_id=aid, idempotency_key=key, receipt=rec)
            approver = ap.get("who")
        if self._risk(action.tool, conn) == "read" or skip_cache:
            # `_execute_read` never calls `led.claim()`: it runs every time and is never locked into the
            # run-once idempotency index. Right for a true read; also right here for `skip_cache` (a SELECT
            # under a risk:write SQL tool, or a non-DML statement that reached this point) so it is never
            # permanently remembered as "executed" and replayed with stale output later.
            return self._execute_read(action, key, sha, conn, v)
        return self._execute(action, key, sha, conn, v, approver)

    def _shadow(self, action: Action, key: str, sha: str, conn: Connector, v: Verdict, skip_cache: bool = False) -> Outcome:
        """Shadow mode: record what enforcement WOULD have done, then let the action run. Receipts say mode=shadow and carry the
        would-be verdict. Nothing here ever changes the mode: enforcing is a human editing the policy / dropping `--shadow`."""
        risk = self._risk(action.tool, conn)
        would, reasons = None, v.reasons
        if v.decision == BLOCK:
            would = "block"
        elif v.decision == NEEDS_CONSENT:
            would = "ask"
        elif risk != "read" and self.policy.enforce_mode == "approval":
            would, reasons = "ask", ["approval mode: every non-read action needs a human"]
        rv = Verdict({"block": BLOCK, "ask": NEEDS_CONSENT}.get(would, ALLOW), reasons if would else v.reasons)
        extra = ("mode=shadow",) + ((f"shadow_would={would}",) if would else ())
        shadow = None
        if would:
            shadow = {"would": would, "reasons": reasons}
            self.ledger.append(key, action.conversation_id, action.tool, "shadow",
                               {"would": would, "reasons": reasons, "action_sha": sha, "risk": risk, "amount": self._amount(action),
                                "mode": "shadow"})
            log.warning("[shadow] would have %s %s: %s", "blocked" if would == "block" else "asked about", action.tool, "; ".join(reasons))
        agent_v = Verdict(ALLOW, ["shadow mode: not enforced"])
        if risk == "read" or skip_cache:
            o = self._execute_read(action, key, sha, conn, agent_v, rv, extra)
        else:
            o = self._execute(action, key, sha, conn, agent_v, None, rv, extra)
        o.shadow = shadow
        return o

    def _capture_before(self, conn, action):
        from panel_firewall.firewall.state_capture import capture_state
        return {**capture_state(conn, action.tool, action.args), "captured_at": self.clock()} if self.capture_state else {}

    def _capture_after(self, conn, action, result):
        from panel_firewall.firewall.state_capture import capture_result
        return {**capture_result(conn, action.tool, result), "captured_at": self.clock()} if self.capture_state else {}

    def _execute_read(self, action: Action, key: str, sha: str, conn: Connector, v: Verdict, rv: Verdict | None = None,
                      extra=()) -> Outcome:
        before = self._capture_before(conn, action)
        try:
            res = conn.execute(action, self.mode)
        except Exception as e:
            res = Result(False, error=f"{type(e).__name__}: {e}"[:500])
        after = self._capture_after(conn, action, res)
        if not res.ok:
            self.ledger.append(key, action.conversation_id, action.tool, "failed", {"action_sha": sha, "error": res.error})
            return Outcome("failed", v, res, idempotency_key=key,
                           receipt=self._receipt(action, key, rv or v, "failed", res.result_id, before_state=before, after_state=after) if self.capture_state else None)
        self.ledger.append(key, action.conversation_id, action.tool, "read",
                           {"action_sha": sha, "result_id": res.result_id, "amount": None})
        anomaly.observe(self.policy, self.ledger, action, key, self.clock())
        return Outcome("executed", v, res, receipt=self._receipt(action, key, rv or v, "executed", res.result_id, extra=extra, before_state=before, after_state=after), idempotency_key=key)

    def _wait_for_approval(self, key: str, sha: str):
        deadline = time.monotonic() + self.consent_wait
        while True:
            ap = self.ledger.approved_for(key, sha)
            if ap or self.ledger.consent_state(key) == "denied" or time.monotonic() >= deadline:
                return ap
            self.sleep(0.2)

    def _execute(self, action: Action, key: str, sha: str, conn: Connector, v: Verdict, approver, rv: Verdict | None = None,
                 extra=()) -> Outcome:
        led = self.ledger
        status, prior = led.claim(key, action.conversation_id, action.tool)
        if status == "executed":
            return Outcome("replayed", Verdict(ALLOW, ["already executed"]),
                           Result(True, prior.get("result_id"), prior.get("output")), idempotency_key=key)
        if status == "in_flight":
            return Outcome("in_flight", Verdict(BLOCK, ["this action is already running (or a previous run's outcome is unknown); not run again"], [cx("in_flight", key=key)]),
                           idempotency_key=key)
        before = self._capture_before(conn, action)
        try:
            res = conn.execute(action, self.mode)
        except Exception as e:
            res = Result(False, error=f"{type(e).__name__}: {e}"[:500])
        after = self._capture_after(conn, action, res)
        if not res.ok and res.unknown:   # may or may not have happened: leave the key 'claimed' (no automatic retry)
            led.append(key, action.conversation_id, action.tool, "unknown_outcome", {"action_sha": sha, "error": res.error})
            h = self._resv.get()
            if h:
                led.mark_reservation_unknown(h["key"], h["owner"])      # it may have happened: keep counting it
            return Outcome("failed", v, res, idempotency_key=key,
                           receipt=self._receipt(action, key, rv or v, "failed", res.result_id, before_state=before, after_state=after) if self.capture_state else None)
        if not res.ok:
            led.append(key, action.conversation_id, action.tool, "failed", {"action_sha": sha, "error": res.error})
            return Outcome("failed", v, res, idempotency_key=key,
                           receipt=self._receipt(action, key, rv or v, "failed", res.result_id, before_state=before, after_state=after) if self.capture_state else None)  # no 'executed' event: the key can be retried
        led.append(key, action.conversation_id, action.tool, "executed",
                   {"action_sha": sha, "result_id": res.result_id, "output": res.output, "amount": self._amount(action),
                    "approved_by": approver})
        anomaly.observe(self.policy, led, action, key, self.clock())
        rec = self._receipt(action, key, rv or v, "executed", res.result_id, approver, extra, before_state=before, after_state=after)
        return Outcome("executed", v, res, receipt=rec, idempotency_key=key)


def _safe_sha(action: Action) -> str | None:
    try:
        return action.sha()
    except Exception:
        return None


def _signable(action: Action) -> bool:
    return _safe_sha(action) is not None
