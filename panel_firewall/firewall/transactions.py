"""Persistent transaction boundaries and deterministic cross-step verification.

Transaction metadata uses the existing append-only ledger. Step evidence is the
receipt plus its trace-bound detail, never an unsigned copy of request metadata.
"""
from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from uuid import uuid4

from panel_firewall.firewall.types import FirewallError, canonical


@dataclass
class Receipt:
    receipt: dict
    detail: dict


@dataclass
class Transaction:
    transaction_id: str
    steps: list[Receipt] = dataclass_field(default_factory=list)
    status: str = 'pending'
    started_at: float = 0
    completed_at: float | None = None
    inconsistencies: list[str] = dataclass_field(default_factory=list)
    expected_steps: list[str] = dataclass_field(default_factory=list)
    session: str = 'default'
    parent_transaction_id: str | None = None


def response_data(detail):
    response = detail.get('after_state', {}).get('response', {}).get('output', {})
    if isinstance(response, dict):
        # Native connectors return dictionaries; MCP may expose structuredContent.
        if isinstance(response.get('structuredContent'), dict):
            return response['structuredContent']
        for content in response.get('content', []):
            if isinstance(content, dict) and content.get('type') == 'text':
                import json
                try:
                    data = json.loads(content.get('text', ''))
                except (ValueError, TypeError):
                    continue
                if isinstance(data, dict):
                    return data
        return response
    return {}


class TransactionManager:
    def __init__(self, firewall):
        self.fw = firewall
        self.current = ContextVar('panel_transaction', default=None)
        self.boundary = ContextVar('panel_boundary', default=None)
        self.settings = firewall.policy.raw.get('transactions', {})
        self.window = self.settings.get('window_seconds', 60)
        self._agg_memo = (None, set())

    @property
    def agg_fields(self) -> set:
        """Fields the accumulators track: every field any policy expression aggregates. Recomputed when the active policy changes (not a cache of data)."""
        pol = self.fw.policy
        if self._agg_memo[0] is not pol:
            from panel_firewall.firewall.policy import aggregate_fields
            self._agg_memo = (pol, aggregate_fields(pol.raw))
        return self._agg_memo[1]

    def _events(self, txid):
        return self.fw.ledger.events(idem_key='tx:' + txid, limit=10**6)

    def _event(self, txid, event, data):
        self.fw.ledger.append('tx:' + txid, data.get('session', ''), 'panel.transaction', event, data)

    def begin(self, txid, expected_steps=None, session='default', parent_transaction_id=None):
        if not isinstance(txid, str) or not txid:
            raise FirewallError('transaction_id must be a non-empty string')
        if self._events(txid):
            raise FirewallError('transaction already exists: ' + txid)
        if self.boundary.get():
            raise FirewallError('nested transaction boundaries are not supported')
        data = dict(session=session, expected_steps=list(expected_steps or []), parent_transaction_id=parent_transaction_id)
        self._event(txid, 'transaction_started', data)
        self.boundary.set(txid)
        return self.get(txid, open_status='pending')

    def select(self, action):
        explicit = self.boundary.get()
        if explicit:
            return explicit
        # Related services are declared, or inferred from a shared service prefix
        # or a shared business identifier. Calls in unrelated sessions never join.
        identifiers = {k: v for k, v in action.args.items() if k.endswith('_id')}
        service = action.tool.split('.', 1)[0].split('__', 1)[0]
        groups = self.settings.get('related_services', [])
        for e in reversed(self.fw.ledger.events(conversation_id=action.conversation_id, limit=10**6)):
            if e['event'] != 'transaction_attempt':
                continue
            if self.fw.clock() - e['ts'] > self.window:
                break
            d = e['data']
            related = service == d['service'] or any(service in g and d['service'] in g for g in groups)
            related = related or any(d.get('identifiers', {}).get(k) == v for k, v in identifiers.items())
            if related and not any(x['event'] == 'transaction_ended' for x in self._events(d['transaction_id'])):
                return d['transaction_id']
        txid = 'auto-' + uuid4().hex
        self._event(txid, 'transaction_started', {'session': action.conversation_id, 'expected_steps': [], 'automatic': True})
        return txid

    def record(self, txid, action, outcome, release=None):
        self.fw.ledger.append_step('tx:' + txid, action.conversation_id, action.tool, 'transaction_attempt', {
            'transaction_id': txid, 'tool': action.tool, 'args': action.args, 'action_key': action.key(),
            'status': outcome.status, 'service': action.tool.split('.', 1)[0].split('__', 1)[0],
            'identifiers': {k: v for k, v in action.args.items() if k.endswith('_id')}},
            txid, self.agg_fields, outcome.status == 'executed', release)

    def get(self, txid, open_status='partial'):
        events = self._events(txid)
        started = next((e for e in events if e['event'] == 'transaction_started'), None)
        if started is None:
            raise FirewallError('unknown transaction: ' + txid)
        d = started['data']
        tx = Transaction(txid, started_at=started['ts'], expected_steps=d.get('expected_steps', []),
                         session=d.get('session', 'default'), parent_transaction_id=d.get('parent_transaction_id'))
        for e in self.fw.ledger.events(limit=10**6):
            if e['event'] == 'receipt' and e['data'].get('detail', {}).get('transaction_id') == txid:
                tx.steps.append(Receipt(e['data']['receipt'], e['data']['detail']))
        ended = next((e for e in reversed(events) if e['event'] == 'transaction_ended'), None)
        if ended:
            tx.status = ended['data']['status']
            tx.inconsistencies = ended['data']['inconsistencies']
            tx.completed_at = ended['ts']
        else:
            tx.status = open_status
            if open_status == 'partial':
                tx.inconsistencies = ['transaction has no end boundary']
        return tx

    def end(self, txid):
        tx = self.get(txid)
        if tx.completed_at is not None:
            raise FirewallError('transaction already ended: ' + txid)
        attempts = [e['data'] for e in self._events(txid) if e['event'] == 'transaction_attempt']
        warnings = [e['data']['warning'] for e in self._events(txid) if e['event'] == 'transaction_warning']
        errors, partial = list(warnings), bool(warnings)
        resolved = {a.get('action_key', canonical({'tool': a['tool'], 'args': a['args']})): a for a in attempts}
        for a in resolved.values():
            if a['status'] not in ('executed', 'replayed'):
                errors.append(f"{a['tool']}: {a['status']}")
                partial = partial or a['status'] in ('needs_consent', 'in_flight')
        executed = [s.detail for s in tx.steps if s.detail['outcome'] == 'executed']
        seen = set()
        facts, preconditions, final_states = {}, {}, {}
        for step in executed:
            action = step['action']
            signature = canonical(action)
            if signature in seen:
                errors.append('duplicate step: ' + action['tool'])
            seen.add(signature)
            args = action['args']
            ids = [k for k in ('order_id', 'payment_id', 'record_id', 'id') if k in args]
            ids = ids or sorted(k for k in args if k.endswith('_id'))
            entity = (ids[0], canonical(args[ids[0]])) if ids else ()
            # Compare only evidence for the same entity. No entity means we cannot
            # safely infer a relationship between monetary values.
            prior = facts.setdefault(entity, {}) if entity else {}
            for field in ('amount', 'currency'):
                if field in args and field in prior and args[field] != prior[field]:
                    errors.append(f"cross-step {field} inconsistency in {action['tool']}: {args[field]} != {prior[field]}")
            output = response_data(step)
            for field in ('amount', 'currency'):
                if field in output and field not in prior:
                    prior[field] = output[field]
            # Explicit preconditions are connector-provided facts, not inferred
            # from args (args alone cannot prove the previous state).
            initial = step.get('before_state', {}).get('context', {}).get('preconditions', {})
            final = step.get('after_state', {}).get('context', {}).get('state', output)
            if initial:
                preconditions.setdefault(entity, {}).update({k: v for k, v in initial.items() if k not in preconditions.get(entity, {})})
            if entity or initial:
                final_states.setdefault(entity, {}).update(final)
        for entity, required in preconditions.items():
            final = final_states.get(entity, {})
            for key, value in required.items():
                if key not in final or final[key] != value:
                    errors.append(f'final state violates precondition {key}')
        if len(executed) > 1 and any(not step.get('before_state') or not step.get('after_state') for step in executed):
            partial = True
            errors.append('state capture unavailable for cross-step verification')
        from panel_firewall.firewall import expr
        step_args = [st['action']['args'] for st in executed if isinstance(st['action'].get('args'), dict)]
        for inv in self.settings.get('invariants', []):
            parsed = expr.parse(inv['expr'])
            ok, trace = expr.evaluate(parsed, {}, step_args, inv.get('tolerance', 0))
            if ok is not True:     # an invariant must be TRUE at the end; False or unevaluable is a violation
                errors.append(f"invariant '{inv['name']}' " + ('violated' if ok is False else 'could not be evaluated') + ': ' + expr.describe(parsed, trace))
        names = [s['action']['tool'] for s in executed]
        missing = [name for name in tx.expected_steps if names.count(name) < tx.expected_steps.count(name)]
        if missing or not executed:
            partial = True
            errors.append('missing expected steps: ' + ', '.join(missing) if missing else 'no steps completed')
        status = 'partial' if partial else 'failed' if errors else 'complete'
        self._event(txid, 'transaction_ended', {'status': status, 'inconsistencies': errors})
        if self.boundary.get() == txid:
            self.boundary.set(None)
        from panel_firewall.firewall.types import ALLOW, BLOCK, Action, Verdict
        token = self.current.set(txid)
        try:
            receipt = self.fw._receipt(Action('panel.transaction', {'transaction_id': txid, 'status': status, 'inconsistencies': errors}, tx.session),
                             'tx-summary:' + txid, Verdict(ALLOW if status == 'complete' else BLOCK, errors or ['transaction verified']),
                             'transaction_' + status, None)
            if receipt is None:
                raise FirewallError('could not sign transaction summary')
        finally:
            self.current.reset(token)
        return self.get(txid)
