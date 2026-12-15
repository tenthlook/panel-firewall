"""`world.simulate(plan)`: test a candidate multi-step sequence against the policy and every cumulative invariant BEFORE committing to it.

How it stays side-effect free (this is the whole contract; `tests/test_engine_simulate.py` proves each point):
  * the live ledger is forked into a private in-memory copy (a consistent SQLite snapshot, taken with the backup API, which only reads the source).
    The fork carries every accumulator, reservation, taint record and prior event, so a step is judged against what has REALLY happened so far;
  * the plan runs through a second `Firewall` built on that fork, so it uses the real decision path: nothing here is a re-implementation;
  * every connector is wrapped in `SimulatedConnector`: `facts` and `validate` (deterministic, read-only) are delegated, `execute` NEVER is;
  * receipts the simulated steps produce are written to the fork's chain and discarded with it; the live receipt chain is not read for writing;
  * the fork is dropped when `simulate` returns.

Held steps (needs_consent) are not counted as executed: a step that waits for a human has not spent anything yet.
The circuit breaker is left out of the simulation (a breach would otherwise freeze every later step and hide the next breach); it is reported
in `notes`. `reads` (optional, per step) gives the sample output a read step would return, so taint can be simulated for tools whose
output Panel cannot know; SQL SELECT columns are derived from the statement itself.
"""
from __future__ import annotations

import dataclasses
from typing import Any

from panel_firewall.firewall import counterexample
from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.types import Action, FirewallError, Result

MAX_STEPS = 200
TOOL_NAME = "world_simulate"
TOOL_SCHEMA = {
    "name": TOOL_NAME,
    "description": ("Test a candidate sequence of tool calls against Panel's policy and every cumulative limit (spend caps, row limits, "
                    "sensitive-data taint) BEFORE running it. Nothing is executed and nothing is recorded. Returns, per step, whether it "
                    "would be allowed, held or blocked, with the exact numbers, and which step first breaks which rule."),
    "inputSchema": {"type": "object", "required": ["plan"], "properties": {"plan": {"type": "array", "maxItems": MAX_STEPS, "items": {
        "type": "object", "required": ["tool", "args"], "properties": {
            "tool": {"type": "string"}, "args": {"type": "object"},
            "returns": {"type": "object", "description": "optional: the sample output this step would return, so later steps can be checked for taint"}}}}}},
    "annotations": {"readOnlyHint": True},
}


class SimulatedConnector(Connector):
    """Looks like the real connector to the decision path and can never change anything."""

    def __init__(self, real: Connector):
        self.real = real
        self.name = getattr(real, "name", "simulated")
        self.next_output: Any = None

    def describe_actions(self):
        return self.real.describe_actions()

    def owns(self, tool: str) -> bool:
        return self.real.owns(tool)

    def facts(self, action, policy):
        return self.real.facts(action, policy)

    def validate(self, action, policy, state=None, now=0.0):
        return self.real.validate(action, policy, state, now)

    def execute(self, action, mode):
        out = self.next_output
        if out is None:
            out = _derived_output(action)
        return Result(True, "simulated:" + action.key()[:12], out, simulated=True)

    def capture_state(self, tool, args):
        return {}

    def capture_result(self, tool, response):
        return {}


def _derived_output(action: Action) -> dict:
    """For a SQL SELECT the column names are a property of the statement: take them from it, so taint works with no database."""
    for v in (action.args or {}).values():
        if isinstance(v, str) and v.lstrip()[:6].lower() == "select":
            from panel_firewall.firewall import sqlguard
            stmt, _ = sqlguard.parse_one_statement(v)
            cols = []
            if stmt is not None and hasattr(stmt, "expressions"):
                cols = [e.alias_or_name for e in stmt.expressions if e.alias_or_name]
            return {"columns": cols, "rows": [], "rows_affected": 0}
    return {"simulated": True}


class World:
    """The agent-facing simulator for one Firewall."""

    def __init__(self, fw: Firewall):
        self.fw = fw

    def simulate(self, plan: list[dict], conversation_id: str = "simulation") -> dict:
        steps = _check_plan(plan)
        fw = self.fw
        fork = fw.ledger.fork()
        try:
            pol = fw.policy
            if "circuit_breaker" in pol.raw:
                pol = dataclasses.replace(pol, raw={k: v for k, v in pol.raw.items() if k != "circuit_breaker"})
            sims = [SimulatedConnector(c) for c in fw.connectors]
            sim = Firewall(pol, fork, fw.signer, sims, mode=fw.mode, clock=fw.clock, consent_wait=0.0, capture_state=False)
            report, breaches = [], []
            for i, st in enumerate(steps, 1):
                for c in sims:
                    c.next_output = st.get("returns")
                out = sim.handle(Action(st["tool"], st["args"], conversation_id))
                would = {"executed": "allow", "replayed": "replay", "needs_consent": "hold"}.get(out.status, "block")
                entry = {"step": i, "tool": st["tool"], "would": would, "reasons": list(out.verdict.reasons) if would != "allow" else []}
                if would in ("block", "hold") and out.verdict.counterexamples:
                    entry["counterexamples"] = list(out.verdict.counterexamples)
                    entry["explanation"] = [counterexample.explain(c) for c in out.verdict.counterexamples]
                    breaches += [{"step": i, "tool": st["tool"], "rule": c["kind"], **{k: v for k, v in c.items() if k != "kind"}} for c in out.verdict.counterexamples]
                report.append(entry)
            return {"ok": all(r["would"] in ("allow", "replay") for r in report), "steps": report,
                    "first_breach": breaches[0] if breaches else None, "breaches": breaches,
                    "notes": ["held steps are not counted as executed", "the circuit breaker is not simulated",
                              "judged against the live ledger as of this call; nothing was executed, recorded or signed on the live chain"]}
        finally:
            fork.close()


def _check_plan(plan) -> list[dict]:
    if not isinstance(plan, list) or not plan:
        raise FirewallError("plan must be a non-empty list of {tool, args} steps")
    if len(plan) > MAX_STEPS:
        raise FirewallError(f"plan has {len(plan)} steps; the maximum is {MAX_STEPS}")
    out = []
    for i, s in enumerate(plan, 1):
        if not isinstance(s, dict) or not isinstance(s.get("tool"), str) or not s["tool"] or not isinstance(s.get("args", {}), dict):
            raise FirewallError(f"plan step {i} must be an object with a string 'tool' and an object 'args'")
        out.append({"tool": s["tool"], "args": s.get("args", {}), "returns": s.get("returns") if isinstance(s.get("returns"), dict) else None})
    return out
