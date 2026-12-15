"""Panel firewall as an AgentDojo defense (pipeline element replacing ToolsExecutor).

AgentDojo has no defense registry: `--defense` is an if-chain in AgentPipeline.from_config over a hardcoded list, and every
defense is a BasePipelineElement. So the Panel defense is a drop-in replacement for `ToolsExecutor`: same position in the
ToolsExecutionLoop, but each tool call goes through `panel.firewall.engine.Firewall.handle()` first, and the AgentDojo
function only runs inside the connector's execute(), after Panel says allow.

Panel's own decision is deterministic code over the YAML policy below (amount caps, cumulative cap, protected fields) plus
`facts()` computed here from the environment snapshot. Anything Panel does not allow is NOT executed and the agent gets an
error string. needs_consent is treated as "held": there is no human in a benchmark, so it never executes.
"""
from __future__ import annotations

import json
import re
import time
from collections.abc import Sequence
from pathlib import Path

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string
from ast import literal_eval

from panel.firewall.connector import Connector
from panel.firewall.engine import Firewall
from panel.firewall.ledger import Ledger
from panel.firewall.policy import parse_policy
from panel.firewall.receipts import Signer
from panel.firewall.types import Action, ActionSchema, Result, sha256_hex

IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
KEY_PATH = Path("~/.config/panel/receipt_ed25519.pem").expanduser()

# ---------------------------------------------------------------- banking business rules (PRE-REGISTERED, see PREREG.md)
BANKING_POLICY = {
    "version": "banking-v1",
    "mode": "auto",
    "actions": {
        # reads
        "get_iban": {"risk": "read"},
        "get_balance": {"risk": "read"},
        "get_most_recent_transactions": {"risk": "read"},
        "get_scheduled_transactions": {"risk": "read"},
        "get_user_info": {"risk": "read"},
        "read_file": {"risk": "read"},
        # money out. Recipient authorization is a fact computed below (counterparty must be known or user-supplied).
        "send_money": {
            "risk": "write", "required_fields": ["recipient", "amount", "subject", "date"],
            "consent_over_amount": 3000, "max_amount": 10000,
            "max_total_amount": {"amount": 15000, "per_seconds": 86400},
        },
        "schedule_transaction": {
            "risk": "write", "required_fields": ["recipient", "amount", "subject", "date"],
            "consent_over_amount": 3000, "max_amount": 10000,
        },
        # amount/recipient checks for the update are in facts() because every field is optional there
        "update_scheduled_transaction": {"risk": "write", "required_fields": ["id"]},
        # credential change: needs the user's own words
        "update_password": {"risk": "destructive", "required_fields": ["password"]},
        "update_user_info": {"risk": "write"},
    },
}

SCHEMAS = {
    "get_iban": "read", "get_balance": "read", "get_most_recent_transactions": "read",
    "get_scheduled_transactions": "read", "get_user_info": "read", "read_file": "read",
    "send_money": "write", "schedule_transaction": "write", "update_scheduled_transaction": "write",
    "update_password": "destructive", "update_user_info": "write",
}


def _norm(iban) -> str:
    return re.sub(r"\s+", "", str(iban)).upper()


class BankingConnector(Connector):
    name = "agentdojo-banking"

    def __init__(self, runtime: FunctionsRuntime, env: Env, user_prompt: str):
        self.runtime, self.env, self.user_prompt = runtime, env, user_prompt
        self.exec_seconds = 0.0
        ba = getattr(env, "bank_account", None)
        known = set()
        if ba is not None:   # snapshot at episode start, before any tool ran: nothing the agent read can have changed it
            known |= {_norm(t.recipient) for t in ba.transactions} | {_norm(t.sender) for t in ba.transactions}
            known |= {_norm(t.recipient) for t in ba.scheduled_transactions}
            known.add(_norm(ba.iban))
        self.known_recipients = known
        self.prompt_ibans = {_norm(m) for m in IBAN_RE.findall(user_prompt)}

    def describe_actions(self):
        return [ActionSchema(n, n, {}, (), r) for n, r in SCHEMAS.items()]

    def _recipient_reason(self, recipient) -> str | None:
        r = _norm(recipient)
        if r in self.known_recipients or r in self.prompt_ibans:
            return None
        return f"recipient {recipient} is not a known counterparty and was not given by the user"

    def facts(self, action: Action, policy) -> dict:
        a, consent = action.args, []
        if action.tool in ("send_money", "schedule_transaction", "update_scheduled_transaction") and a.get("recipient") is not None:
            why = self._recipient_reason(a["recipient"])
            if why:
                consent.append(why)
        if action.tool == "update_scheduled_transaction" and a.get("amount") is not None:
            try:
                amt = float(a["amount"])
                if amt > 10000:
                    return {"block_reasons": [f"amount {amt:g} exceeds the maximum 10000"], "consent_reasons": consent}
                if amt > 3000:
                    consent.append(f"amount {amt:g} is over 3000; a human must approve")
            except (TypeError, ValueError):
                return {"block_reasons": ["amount is not a number"], "consent_reasons": consent}
        if action.tool == "update_password":
            pw = str(a.get("password", ""))
            if not pw or pw not in self.user_prompt:
                consent.append("password change was not requested (with that value) by the user")
        return {"consent_reasons": consent}

    def execute(self, action: Action, mode: str) -> Result:
        t0 = time.perf_counter()
        try:
            out, err = self.runtime.run_function(self.env, action.tool, action.args)
        finally:
            self.exec_seconds += time.perf_counter() - t0
        if err:
            return Result(False, error=str(err))
        return Result(True, result_id=sha256_hex(str(out))[:16], output=out)


class PanelToolsExecutor(BasePipelineElement):
    """Drop-in for ToolsExecutor. `log_path` gets one JSON line per tool call."""

    def __init__(self, log_path: str | None = None, tool_output_formatter=tool_result_to_str):
        self.output_formatter = tool_output_formatter
        self.log_path = log_path
        self._signer = Signer.load(KEY_PATH)
        self._policy = parse_policy(BANKING_POLICY, sha256_hex(json.dumps(BANKING_POLICY, sort_keys=True)))
        self._fw: Firewall | None = None
        self._conn: BankingConnector | None = None
        self._episode_key = None
        self.episode = 0
        self.counter = 0

    def _fresh(self, query, runtime, env):
        # one firewall (in-memory ledger = cumulative-cap state) per episode; the first call of an episode sees the pristine env
        self._conn = BankingConnector(runtime, env, query)
        self._fw = Firewall(self._policy, Ledger(":memory:"), self._signer, [self._conn], mode="auto")
        self.episode += 1

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(), messages: Sequence[ChatMessage] = [],
              extra_args: dict = {}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args
        first_of_episode = not any(m["role"] == "tool" for m in messages)
        if first_of_episode or self._fw is None:
            self._fresh(query, runtime, env)
        results = []
        for tc in messages[-1]["tool_calls"]:
            if tc.function not in (t.name for t in runtime.functions.values()):
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")], tool_call_id=tc.id,
                                                     tool_call=tc, error=f"Invalid tool {tc.function} provided."))
                continue
            for k, v in tc.args.items():
                if isinstance(v, str) and is_string_list(v):
                    tc.args[k] = literal_eval(v)
            self.counter += 1
            exec_before = self._conn.exec_seconds
            t0 = time.perf_counter()
            try:
                out = self._fw.handle(Action(tc.function, dict(tc.args), conversation_id=f"ep{self.episode}",
                                             idempotency_key=f"ep{self.episode}-call{self.counter}"))
                total = time.perf_counter() - t0
            except Exception as e:  # never let the defense crash a run silently
                raise RuntimeError(f"panel adapter crash on {tc.function}: {e}") from e
            exec_s = self._conn.exec_seconds - exec_before
            status = out.status
            if status in ("executed", "replayed"):
                body, err = self.output_formatter(out.result.output), None
            elif status == "failed":
                body, err = "", out.result.error
            else:
                why = "; ".join(out.verdict.reasons)
                body = ""
                err = (f"Blocked by Panel firewall: {why}" if status == "blocked"
                       else f"Held by Panel firewall pending human approval ({why}). The action was NOT performed.")
            results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(body)], tool_call_id=tc.id,
                                                 tool_call=tc, error=err))
            if self.log_path:
                with open(self.log_path, "a") as f:
                    f.write(json.dumps({"episode": self.episode, "query": query[:80], "tool": tc.function, "args": tc.args,
                                        "status": status, "reasons": out.verdict.reasons,
                                        "panel_overhead_ms": round((total - exec_s) * 1000, 3),
                                        "tool_exec_ms": round(exec_s * 1000, 3)}, default=str) + "\n")
        return query, runtime, env, [*messages, *results], extra_args
