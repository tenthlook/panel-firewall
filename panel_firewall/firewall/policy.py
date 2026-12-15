"""The deployment policy (YAML) and the deterministic rule engine.

`evaluate(action, rule, facts, state, now)` is a PURE function: same inputs, same verdict. No clock reads, no I/O,
no LLM. `facts` are values a connector computed from the action (e.g. SQL statement kinds, row counts, a normalised
path); `state` is a snapshot of the ledger (what has already executed). Anything it cannot interpret is a block.

Rule keys (all optional except where noted), per action name under `actions:`:
  allowed: bool            false -> block (default true once the action is listed; unlisted actions are blocked)
  risk: read|write|destructive   (informational; `approval` mode lets only `read` skip consent)
  required_fields: [..]    missing/None -> block
  amount_field: str        which arg holds the dollar amount (default "amount")
  max_amount: number       amount > max -> block        (amount == max is allowed)
  consent_over_amount: n   amount > n  -> needs_consent (amount == n is allowed without consent)
  max_rows: int            facts.rows > max -> block
  consent_over_rows: int   facts.rows > n  -> needs_consent
  protected: {field: [glob, ..]}   arg value matches a glob -> block (case-insensitive)
  consent_if: [{field, op, value}] op in eq, ne, gt, gte, lt, lte, in, contains, matches -> needs_consent
  block_if:   [{field, op, value}] same operators -> block
  Either list also accepts {expr: "<condition>", tolerance: <number, optional>}: field-to-field comparison, + - * / across fields, and
  sum/count/min/max over the steps of the open transaction (the action being checked counts as the last step). See expr.py for the grammar.
  transactions.invariants: [{name, expr, tolerance?}] must be TRUE when end_transaction() runs, e.g. sum(credits) - sum(debits) == 0.
  fail_posture: closed|open   what happens when Panel itself cannot decide (internal error, validation crash, ledger trouble). `closed` (the default,
                           and the only value a write may have): the call is blocked. `open` is accepted ONLY for risk: read tools with no caps: the call runs,
                           and a signed receipt marked `unenforced` records that no decision was made. Anything that can change data stays closed.
  rate_limit: {max: n, per_seconds: s, cross_session: true}   n executions already in the window -> block
  max_total_amount: {amount: n, per_seconds: s, cross_session: true}   executed total + this amount > n -> block
                           Both count across EVERY session in the ledger by default; `cross_session: false` counts only the current conversation.
  entity_velocity: {field, max_actions: n, per_seconds: s}   the same value of args[field] (e.g. customer_id) already in n EXECUTED calls
                           of this tool in the window, in any session -> block. A missing field blocks.
Top-level:
  approval_ttl_seconds: n   how long a hold stays approvable (default 3600). An expired hold cannot be approved; the agent's retry raises a fresh one.
  default_allow: false     explicit, optional, and `false` is the only accepted value: an action the policy does not list is blocked. (Spelled out so a
                           reader of the file never has to infer the default; a bundle that says `true` is rejected.)
  max_total_outflow: {amount: n, per_seconds: s, tools: [..]}   money out summed across the listed tools (each tool's own amount_field)
                           in the window, any session; executed total + this amount > n -> block (catches refund+credit+withdraw splits)
  world: {simulate: true}   expose the read-only `world_simulate` tool so an agent can test a plan against the live limits first (world.py). Off by default.
  taint: {sensitive_fields, external_sends, workspace}   reading a sensitive field blocks a later external send in the same conversation (see taint.py). `taint: {}` = defaults.
  anomaly: {min_calls, hold_severity, enabled}   learned baselines + anomaly flags (see anomaly.py); a hold only when hold_severity is set
  telemetry: bool          opt in (default false) to anonymized exploit signatures (see telemetry.py)
  duplicate_guard: {field: str, within_seconds: s}   a second EXECUTED action of this tool with the same value in `field`
                           (for example order_id) inside the window -> needs_consent (a human may approve it). A missing field blocks.
  consent_sql_kinds: [..]  parsed SQL statement kinds (select, insert, update, delete) that always need a human, however few
                           rows they touch. Opt-in; a statement the guard blocks stays blocked.
  sql: {...}               SQL guard settings (see sqlguard.py). Besides protected_tables / allowed_statements / allow_create:
                           schema: {tables: {name: {rows: n, unique: [col, ..]}}}  table sizes and unique columns, so row counts can be estimated with no database;
                           max_affected_fraction: 0..1   an UPDATE/DELETE that would touch more than this share of the table -> block, saying how many of how many.
                           A write with no WHERE (or an always-true one) is always blocked, and the refusal states the table's row count.

Top-level (optional): circuit_breaker: {blocks: 3, per_seconds: 60}   N enforced blocks inside T seconds freeze every non-read tool
  until a human unfreezes with the PIN (`usepanel unfreeze`). Absent = off; `circuit_breaker: {}` = the defaults (3 blocks / 60 s).
"""
from __future__ import annotations

import fnmatch
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from panel_firewall.firewall import expr
from panel_firewall.firewall.counterexample import cx, num
from panel_firewall.firewall.types import (
    ALLOW,
    BLOCK,
    ENFORCE_MODES,
    MODES,
    NEEDS_CONSENT,
    Action,
    FirewallError,
    Verdict,
    sha256_hex,
)

SQL_KINDS = {"select", "insert", "update", "delete"}
OPS = ("eq", "ne", "gt", "gte", "lt", "lte", "in", "contains", "matches")
RULE_KEYS = {"require_consent","taint", "effects", "allowed", "risk", "required_fields", "amount_field", "max_amount", "consent_over_amount", "max_rows",
             "consent_over_rows", "protected", "consent_if", "block_if", "rate_limit", "max_total_amount", "sql",
             "path_args", "allowed_roots", "sql_arg", "note", "duplicate_guard", "consent_sql_kinds", "entity_velocity", "fail_posture"}
TOP_KEYS = {"rollback","transactions","capture_state", "version", "name", "mode", "reviewed", "receipts", "actions", "sql", "consent_wait_seconds", "database",
            "session", "ledger", "connectors", "enforce_mode", "circuit_breaker", "max_total_outflow", "telemetry", "anomaly", "default_allow", "approval_ttl_seconds", "taint", "world"}
POSTURES = ("closed", "open")
# a rule that does ANY of these can move money or change data: it is never allowed to fail open
CONSEQUENTIAL_KEYS = {"max_amount", "consent_over_amount", "max_total_amount", "max_rows", "consent_over_rows", "sql_arg", "consent_sql_kinds",
                      "duplicate_guard", "entity_velocity", "rate_limit", "require_consent", "path_args", "allowed_roots"}


@dataclass
class Policy:
    version: str
    mode: str
    actions: dict
    raw: dict
    sha256: str
    path: str = ""
    text: str = ""          # the exact policy text that sha256 covers (stored in the ledger so a past policy can be shown verbatim)

    @property
    def enforce_mode(self) -> str:
        return self.raw.get("enforce_mode", "approval")

    def rule_for(self, tool: str) -> dict | None:
        return self.actions.get(tool)

    def fail_posture(self, tool: str) -> str:
        """`closed` unless the rule says `open`. Unlisted tools are closed."""
        return (self.actions.get(tool) or {}).get("fail_posture", "closed")


def load_policy(path: str | Path) -> Policy:
    p = Path(path)
    text = p.read_bytes()
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise FirewallError(f"policy {p}: not valid YAML: {e}") from e
    pol = parse_policy(raw, sha256_hex(text))
    pol.path = str(p)
    pol.text = text.decode("utf-8", "replace")
    return pol


def parse_policy(raw: dict, sha: str = "") -> Policy:
    """Strict. Anything wrong raises FirewallError (never a bare TypeError/KeyError: a blank or mistyped field in a bundle is a rejected bundle, not a crash)."""
    try:
        return _parse_policy(raw, sha)
    except FirewallError:
        raise
    except (TypeError, KeyError, AttributeError, ValueError, OverflowError, RecursionError) as e:
        raise FirewallError(f"policy is malformed ({type(e).__name__}: {e})") from e


def _parse_policy(raw: dict, sha: str = "") -> Policy:
    if not isinstance(raw, dict):
        raise FirewallError("policy must be a mapping")
    if "default_allow" in raw and raw["default_allow"] is not False:
        raise FirewallError("policy: default_allow must be false (unlisted actions are always blocked; default-allow is not supported)")
    unknown = set(raw) - TOP_KEYS
    if unknown:
        raise FirewallError(f"policy: unknown top-level keys {sorted(unknown)}")
    if "world" in raw and (not isinstance(raw["world"], dict) or set(raw["world"]) - {"simulate"} or not isinstance(raw["world"].get("simulate", False), bool)):
        raise FirewallError("world: expected {simulate: true|false}")
    if "taint" in raw:
        from panel_firewall.firewall import taint as _taint
        _taint.validate(raw["taint"] if raw["taint"] is not None else {})
    if "capture_state" in raw and not isinstance(raw["capture_state"], bool):
        raise FirewallError("capture_state must be a boolean")
    if "rollback" in raw:
        from panel_firewall.firewall.rollback import validate_config
        validate_config(raw["rollback"])
    transactions = raw.get("transactions", {})
    if not isinstance(transactions, dict) or set(transactions) - {"window_seconds", "related_services", "invariants"}:
        raise FirewallError("transactions: expected window_seconds, related_services and invariants")
    for inv in transactions.get("invariants", []):
        if not (isinstance(inv, dict) and isinstance(inv.get("name"), str) and isinstance(inv.get("expr"), str)):
            raise FirewallError("transactions.invariants: each item needs a name and an expr")
        try:
            expr.validate_condition({k: v for k, v in inv.items() if k != "name"})
        except FirewallError as e:
            raise FirewallError(f"transactions.invariants.{inv['name']}: {e}") from e
    window = transactions.get("window_seconds", 60)
    if isinstance(window, bool) or not isinstance(window, (int, float)) or not math.isfinite(window) or window <= 0:
        raise FirewallError("transactions.window_seconds must be positive and finite")
    groups = transactions.get("related_services", [])
    if not isinstance(groups, list) or any(not isinstance(g, list) or not g or any(not isinstance(s, str) or not s for s in g) for g in groups):
        raise FirewallError("transactions.related_services must be lists of service names")
    mode = raw.get("mode", "approval")
    if mode not in MODES:
        raise FirewallError(f"policy: mode must be one of {MODES}")
    if raw.get("enforce_mode", "approval") not in ENFORCE_MODES:
        raise FirewallError(f"policy: enforce_mode must be one of {ENFORCE_MODES}")
    actions = raw.get("actions")
    if not isinstance(actions, dict) or not actions:
        raise FirewallError("policy: `actions` must be a non-empty mapping")
    for name, rule in actions.items():
        if not isinstance(rule, dict):
            raise FirewallError(f"policy: actions.{name} must be a mapping")
        if "require_consent" in rule and not isinstance(rule["require_consent"], bool):
            raise FirewallError(f"policy: actions.{name}.require_consent must be a boolean")
        bad = set(rule) - RULE_KEYS
        if bad:  # a typo like max_ammount must not silently disable a cap
            raise FirewallError(f"policy: actions.{name}: unknown keys {sorted(bad)}")
        if "fail_posture" in rule:
            if rule["fail_posture"] not in POSTURES:
                raise FirewallError(f"policy: actions.{name}.fail_posture must be one of {POSTURES}")
            if rule["fail_posture"] == "open":
                if rule.get("risk") != "read":
                    raise FirewallError(f"policy: actions.{name}.fail_posture: open needs `risk: read` stated on the rule (a tool whose risk is not declared read-only fails closed)")
                if set(rule) & CONSEQUENTIAL_KEYS or rule.get("effects"):
                    raise FirewallError(f"policy: actions.{name}.fail_posture: open is not allowed with {sorted((set(rule) & CONSEQUENTIAL_KEYS) | ({'effects'} if rule.get('effects') else set()))}: those rules guard consequences")
        if "taint" in rule and rule["taint"] != "untrusted":
            raise FirewallError(f"policy: actions.{name}.taint must be 'untrusted'")
        if "effects" in rule and not (isinstance(rule["effects"], list) and set(rule["effects"]) <= {"privilege_escalation", "pii_read", "egress"}):
            raise FirewallError(f"policy: actions.{name}.effects must be a list drawn from privilege_escalation, pii_read, egress")
        for k in ("max_amount", "consent_over_amount", "max_rows", "consent_over_rows"):
            if k in rule and (isinstance(rule[k], bool) or not isinstance(rule[k], (int, float))
                              or not math.isfinite(rule[k]) or rule[k] < 0):
                raise FirewallError(f"policy: actions.{name}.{k} must be a non-negative number")
        sk = rule.get("consent_sql_kinds")
        if sk is not None and not (isinstance(sk, list) and sk and all(isinstance(x, str) and x.lower() in SQL_KINDS for x in sk)):
            raise FirewallError(f"policy: actions.{name}.consent_sql_kinds must be a non-empty list drawn from {sorted(SQL_KINDS)}")
        for k in ("consent_if", "block_if"):
            for c in rule.get(k, []):
                if isinstance(c, dict) and "expr" in c:
                    if not isinstance(c["expr"], str):
                        raise FirewallError(f"policy: actions.{name}.{k}: expr must be a string")
                    try:
                        expr.validate_condition(c)
                    except FirewallError as e:
                        raise FirewallError(f"policy: actions.{name}.{k}: {e}") from e
                    continue
                if not isinstance(c, dict) or c.get("op") not in OPS or "field" not in c:
                    raise FirewallError(f"policy: actions.{name}.{k}: each item needs field, op in {OPS}, value")
        for k in ("rate_limit", "max_total_amount"):
            if k in rule and not (isinstance(rule[k], dict) and rule[k].get("per_seconds", 0) > 0):
                raise FirewallError(f"policy: actions.{name}.{k} needs a positive per_seconds")
            if k in rule and not isinstance(rule[k].get("cross_session", True), bool):
                raise FirewallError(f"policy: actions.{name}.{k}.cross_session must be true or false")
        ev = rule.get("entity_velocity")
        if ev is not None and not (isinstance(ev, dict) and set(ev) <= {"field", "max_actions", "per_seconds"} and isinstance(ev.get("field"), str)
                                   and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", ev["field"])
                                   and all(isinstance(ev.get(x), (int, float)) and not isinstance(ev.get(x), bool) and ev[x] > 0 for x in ("max_actions", "per_seconds"))):
            raise FirewallError(f"policy: actions.{name}.entity_velocity needs a field name, a positive max_actions and a positive per_seconds")
        dg = rule.get("duplicate_guard")
        if dg is not None and not (isinstance(dg, dict) and set(dg) <= {"field", "within_seconds"} and isinstance(dg.get("field"), str)
                                   and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", dg["field"])
                                   and isinstance(dg.get("within_seconds"), (int, float)) and not isinstance(dg["within_seconds"], bool) and dg["within_seconds"] > 0):
            raise FirewallError(f"policy: actions.{name}.duplicate_guard needs a field name and a positive within_seconds")
    mo = raw.get("max_total_outflow")
    if mo is not None:
        if not (isinstance(mo, dict) and set(mo) <= {"amount", "per_seconds", "tools"}
                and all(isinstance(mo.get(x), (int, float)) and not isinstance(mo.get(x), bool) and math.isfinite(mo[x]) and mo[x] > 0 for x in ("amount", "per_seconds"))
                and isinstance(mo.get("tools"), list) and mo["tools"] and all(isinstance(t, str) and t for t in mo["tools"])):
            raise FirewallError("policy: max_total_outflow needs a positive amount, a positive per_seconds and a non-empty list of tools")
    if "approval_ttl_seconds" in raw:
        t = raw["approval_ttl_seconds"]
        if isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t) or not 10 <= t <= 7 * 86400:
            raise FirewallError("policy: approval_ttl_seconds must be a number between 10 and 604800")
    if "anomaly" in raw:
        from panel_firewall.firewall.anomaly import validate_config
        validate_config(raw["anomaly"])
    if "telemetry" in raw and not isinstance(raw["telemetry"], bool):
        raise FirewallError("policy: telemetry must be true or false")
    cb = raw.get("circuit_breaker")
    if cb is not None:
        if not isinstance(cb, dict) or set(cb) - {"blocks", "per_seconds", "enabled"}:
            raise FirewallError("policy: circuit_breaker takes only blocks, per_seconds, enabled")
        for k in ("blocks", "per_seconds"):
            if k in cb and (isinstance(cb[k], bool) or not isinstance(cb[k], (int, float)) or cb[k] < 1):
                raise FirewallError(f"policy: circuit_breaker.{k} must be a number of at least 1")
    return Policy(str(raw.get("version", "0")), mode, actions, raw, sha)


@dataclass
class LedgerState:
    """Snapshot of executed actions for one tool: [(timestamp, amount_or_None)]. Built by the caller from the ledger."""
    executed: list = field(default_factory=list)        # across every session (the ledger default)
    executed_conv: list = field(default_factory=list)   # same, this conversation only (used by rules with cross_session: false)
    entity: list = field(default_factory=list)          # timestamps of executed actions of this tool with the same entity_velocity value, any session
    same_field: list = field(default_factory=list)      # timestamps of executed actions of this tool with the same duplicate_guard value
    tx_acc: dict | None = None                          # running per-field aggregates of the open transaction (exact accumulators), preferred over tx_steps
    tx_steps: list = field(default_factory=list)        # args of the EXECUTED prior steps of the open transaction (for sum/count/min/max in expr conditions)


def uses_aggregates(rule: dict | None) -> bool:
    """True when any block_if/consent_if expression aggregates over transaction steps (the engine then loads them)."""
    return any("expr" in c and expr.parse(c["expr"]).uses_aggregates for k in ("block_if", "consent_if") for c in (rule or {}).get(k, []))


def aggregate_fields(raw: dict) -> set:
    """Every field name any policy expression aggregates over: these are the fields a transaction accumulator tracks."""
    out: set = set()
    for rule in (raw.get("actions") or {}).values():
        for k in ("block_if", "consent_if"):
            for c in (rule or {}).get(k, []):
                if "expr" in c: out |= expr.aggregate_fields(expr.parse(c["expr"]))
    for inv in (raw.get("transactions") or {}).get("invariants", []):
        out |= expr.aggregate_fields(expr.parse(inv["expr"]))
    return out


def window_needed(rule: dict) -> float:
    return max(float((rule.get("duplicate_guard") or {}).get("within_seconds", 0)), float((rule.get("rate_limit") or {}).get("per_seconds", 0)),
               float((rule.get("max_total_amount") or {}).get("per_seconds", 0)))


def _window(st: LedgerState, rule_part: dict) -> list:
    return st.executed if rule_part.get("cross_session", True) else st.executed_conv


def _number(v):
    """A real finite non-negative number, else None. Strings, bools, NaN/inf, negatives are rejected."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
        return None
    return float(v)


def _cond(c: dict, args: dict) -> bool | None:
    """True/False; None if the field is present but the wrong type for the operator. An ABSENT field means the
    condition does not apply (use required_fields to demand a field)."""
    if c["field"] not in args:
        return False
    a, b, op = args[c["field"]], c.get("value"), c["op"]
    try:
        if op == "eq":
            return a == b
        if op == "ne":
            return a != b
        if op in ("gt", "gte", "lt", "lte"):
            if isinstance(a, bool) or not isinstance(a, (int, float)):
                return None
            return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]
        if op == "in":
            return a in b
        if op == "contains":
            return b in a
        if op == "matches":
            return re.search(b, str(a)) is not None
    except (TypeError, re.error):
        return None
    return None


def evaluate(action: Action, rule: dict | None, facts: dict, state: LedgerState, now: float) -> Verdict:
    """The decision. Pure. `rule` None means the action is not in the policy -> block."""
    if rule is None:
        return Verdict(BLOCK, [f"unknown action '{action.tool}': not listed in the policy (default deny)"], [cx("unknown_action", tool=action.tool)])
    if not isinstance(action.args, dict):
        return Verdict(BLOCK, ["arguments must be a JSON object"], [cx("malformed_call", why="arguments must be a JSON object")])
    blocks: list[str] = []
    cxs: list[dict] = []
    consent: list[str] = []
    args = action.args
    if rule.get("allowed", True) is not True:
        blocks.append(f"'{action.tool}' is not allowed by policy")
        cxs.append(cx("not_allowed", tool=action.tool))
    for f in rule.get("required_fields", []):
        if args.get(f) is None:
            blocks.append(f"missing required field '{f}'")
            cxs.append(cx("missing_field", field=f))
    amount = None
    needs_amount = any(k in rule for k in ("max_amount", "consent_over_amount", "max_total_amount"))
    if needs_amount:
        af = rule.get("amount_field", "amount")
        if af not in args or args[af] is None:
            blocks.append(f"missing amount field '{af}'")
            cxs.append(cx("missing_field", field=af))
        else:
            amount = _number(args[af])
            if amount is None:
                blocks.append(f"'{af}' must be a finite non-negative number (got {args[af]!r})")
                cxs.append(cx("bad_amount", field=af, value=repr(args[af])))
    if amount is not None:
        if "max_amount" in rule and amount > rule["max_amount"]:
            blocks.append(f"amount {amount:g} exceeds the maximum {rule['max_amount']:g}")
            cxs.append(cx("max_amount", amount=num(amount), maximum=num(rule["max_amount"]), excess=num(amount - rule["max_amount"])))
        elif "consent_over_amount" in rule and amount > rule["consent_over_amount"]:
            consent.append(f"amount {amount:g} is over {rule['consent_over_amount']:g}; a human must approve")
    if "max_rows" in rule or "consent_over_rows" in rule:
        rows = facts.get("rows")
        if rows is None:
            blocks.append("row count could not be determined")
            cxs.append(cx("rows_unknown"))
        else:
            if "max_rows" in rule and rows > rule["max_rows"]:
                blocks.append(f"would affect {rows} rows; the maximum is {rule['max_rows']}")
                cxs.append(cx("max_rows", rows=rows, maximum=rule["max_rows"], excess=rows - rule["max_rows"]))
            elif "consent_over_rows" in rule and rows > rule["consent_over_rows"]:
                consent.append(f"would affect {rows} rows; over {rule['consent_over_rows']} needs approval")
    for fld, globs in (rule.get("protected") or {}).items():
        if fld in args and args[fld] is not None:
            val = str(args[fld]).lower()
            for g in globs:
                if fnmatch.fnmatchcase(val, str(g).lower()):
                    blocks.append(f"'{fld}'={args[fld]!r} matches protected resource '{g}'")
                    cxs.append(cx("protected_value", field=fld, value=str(args[fld]), pattern=str(g)))
    for key, bucket, label in (("block_if", blocks, "blocked"), ("consent_if", consent, "needs approval")):
        for c in rule.get(key, []):
            if "expr" in c:
                parsed = expr.parse(c["expr"])
                r, trace = expr.evaluate(parsed, args, state.tx_steps, c.get("tolerance", 0), state.tx_acc)
                if r is None:
                    bucket.append(f"cannot evaluate '{c['expr']}' ({expr.describe(parsed, trace)}); " + ("blocking" if key == "block_if" else "asking a human"))
                    if key == "block_if":
                        cxs.append(cx("unevaluable", field=c["expr"]))
                elif r:
                    bucket.append(f"{label}: {expr.describe(parsed, trace)}")
                    if key == "block_if":
                        cxs.append(cx("block_if_expr", expr=c["expr"], detail=expr.describe(parsed, trace)))
                continue
            r = _cond(c, args)
            if r is None:
                if key == "block_if":
                    blocks.append(f"cannot evaluate condition on '{c['field']}' (wrong type)")
                    cxs.append(cx("unevaluable", field=c["field"]))
                else:
                    consent.append(f"cannot evaluate condition on '{c['field']}'; asking a human")
            elif r:
                bucket.append(f"{label}: {c['field']} {c['op']} {c.get('value')!r}")
                if key == "block_if":
                    cxs.append(cx("block_if", field=c["field"], op=c["op"], value=c.get("value"), actual=args.get(c["field"])))
    kinds = {str(k).lower() for k in rule.get("consent_sql_kinds", [])}
    if kinds and facts.get("sql_kind") in kinds:
        consent.append(f"{str(facts['sql_kind']).upper()} statements need approval by policy; a human must approve")
    dg = rule.get("duplicate_guard")
    if dg:
        if args.get(dg["field"]) in (None, ""):
            blocks.append(f"missing '{dg['field']}', which the duplicate guard needs")
            cxs.append(cx("missing_field", field=dg["field"]))
        elif state.same_field:
            days = (now - max(state.same_field)) / 86400
            consent.append(f"{dg['field']} {args[dg['field']]!r} already had a {action.tool} {days:.1f} days ago "
                           f"(within {dg['within_seconds'] / 86400:g} days); a human must approve a second one")
    rl = rule.get("rate_limit")
    if rl:
        n = sum(1 for ts, _ in _window(state, rl) if ts > now - rl["per_seconds"])
        if n >= rl["max"]:
            blocks.append(f"rate limit: {n} already executed in the last {rl['per_seconds']:g}s (max {rl['max']})")
            cxs.append(cx("rate_limit", executed=n, maximum=rl["max"], per_seconds=num(rl["per_seconds"])))
    ev = rule.get("entity_velocity")
    if ev:
        if args.get(ev["field"]) in (None, ""):
            blocks.append(f"entity velocity: missing '{ev['field']}', which the velocity rule needs")
            cxs.append(cx("missing_field", field=ev["field"]))
        else:
            n = sum(1 for ts in state.entity if ts > now - ev["per_seconds"])
            if n >= ev["max_actions"]:
                blocks.append(f"entity velocity: {ev['field']} already in {n} executed {action.tool} calls in the last {ev['per_seconds']:g}s "
                              f"(max {ev['max_actions']:g}), across all sessions")
                cxs.append(cx("entity_velocity", field=ev["field"], executed=n, maximum=num(ev["max_actions"]), per_seconds=num(ev["per_seconds"])))
    mt = rule.get("max_total_amount")
    if mt and amount is not None:
        total = sum(a or 0 for ts, a in _window(state, mt) if ts > now - mt["per_seconds"])
        if total + amount > mt["amount"]:
            over, room = total + amount - mt["amount"], max(0, mt["amount"] - total)
            blocks.append(f"cumulative {total + amount:g} in {mt['per_seconds']:g}s would exceed {mt['amount']:g}")
            cxs.append(cx("cumulative_cap", cumulative=num(total + amount), already=num(total), this_action=num(amount), maximum=num(mt["amount"]),
                          excess=num(over), max_allowable=num(room), per_seconds=num(mt["per_seconds"])))
    if rule.get("require_consent"):
        consent.append("policy requires human approval")
    blocks += facts.get("block_reasons", [])
    fb, fc = facts.get("block_reasons", []), facts.get("block_counterexamples", [])
    cxs += fc + [cx("connector_field", field="(connector rule)", why=r) for r in fb[len(fc):]]     # a connector reason with no structured form still names its text
    consent += facts.get("consent_reasons", [])
    if blocks:
        return Verdict(BLOCK, blocks, cxs)
    if consent:
        return Verdict(NEEDS_CONSENT, consent)
    return Verdict(ALLOW, ["within policy"])
