"""Offline scenarios exercise the real firewall, ledger, consent and receipt path.

Mocks never construct native connectors or contact upstream services. Each scenario
gets a fresh ledger, preserving cross-step caps without leaking between scenarios.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import yaml

from panel_firewall.firewall.artifacts import sign_artifact
from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.engine import Firewall
from panel_firewall.firewall.ledger import Ledger
from panel_firewall.firewall.types import (
    Action,
    ActionSchema,
    FirewallError,
    Result,
    sha256_hex,
)

OUTCOMES = {'allow', 'block', 'needs_consent'}


class MockConnector(Connector):
    def __init__(self, policy):
        self.policy = policy
        self.step = {}
        self.executions = []

    def describe_actions(self):
        return [ActionSchema(t, 'simulation mock', {}, risk=r.get('risk', 'write')) for t, r in self.policy.actions.items()]

    def facts(self, action, policy):
        from panel_firewall.firewall.connectors.mcp_upstream import McpUpstreamConnector
        from panel_firewall.firewall.sqlguard import RowCountUnavailable
        mock_facts = deepcopy(self.step.get('facts', {}))
        if action.tool == 'sql.query' and not (policy.rule_for(action.tool) or {}).get('sql_arg'):
            from dataclasses import replace
            policy = replace(policy, actions={**policy.actions, action.tool: {**policy.actions[action.tool], 'sql_arg': 'sql'}})
        connector = McpUpstreamConnector(policy, None)
        def row_count(query):
            if 'rows' not in mock_facts:
                raise RowCountUnavailable('simulation requires facts.rows for SQL write row counts')
            return mock_facts['rows']
        connector._db_count = row_count
        calculated = connector.facts(action, policy)
        return {**mock_facts, **calculated}


    def capture_state(self, tool, args):
        return deepcopy(self.step.get('before_context', {}))

    def capture_result(self, tool, response):
        return deepcopy(self.step.get('after_context', {}))

    def execute(self, action, mode):
        self.executions.append(action)
        return Result(not self.step.get('mock_error'), output=deepcopy(self.step.get('mock_response', {})),
                      error=self.step.get('mock_error', ''), simulated=True)


def validate_scenarios(data):
    if not isinstance(data, dict) or not isinstance(data.get('scenarios'), list) or not data['scenarios']:
        raise FirewallError('scenario file needs a non-empty scenarios list')
    for s in data['scenarios']:
        if not isinstance(s, dict) or not isinstance(s.get('name'), str) or s.get('expected_outcome') not in OUTCOMES:
            raise FirewallError('each scenario needs name and expected_outcome: allow, block, needs_consent')
        if not isinstance(s.get('steps'), list) or not s['steps']:
            raise FirewallError('each scenario needs non-empty steps')
        for step in s['steps']:
            if not isinstance(step, dict) or not isinstance(step.get('tool'), str) or not isinstance(step.get('args', {}), dict):
                raise FirewallError('scenario steps require a tool and object args')
            if not isinstance(step.get('facts', {}), dict):
                raise FirewallError('scenario facts must be an object')


def simulate(policy, data, signer):
    validate_scenarios(data)
    reports = []
    for index, scenario in enumerate(data['scenarios']):
        mock = MockConnector(policy)
        ledger = Ledger(':memory:')
        # Shadow evaluates the intended enforcement mode. Simulation itself never
        # forwards a real call, even when the input policy lists connectors.
        mode = policy.enforce_mode if policy.mode == 'shadow' else policy.mode
        if mode == 'dry_run':
            mode = policy.enforce_mode
        fw = Firewall(policy, ledger, signer, [mock], mode=mode, capture_state=True)
        txid = f'simulation-{index}'
        fw.begin_transaction(txid, expected_steps=[step['tool'] for step in scenario['steps']])
        actual, reasons, steps = 'allow', [], []
        try:
            for position, step in enumerate(scenario['steps']):
                mock.step = step
                action = Action(step['tool'], deepcopy(step.get('args', {})), txid, f'{txid}:{position}')
                outcome = fw.handle(action)
                verdict = outcome.verdict.decision
                if outcome.status in ('failed', 'in_flight'):
                    verdict = 'block'
                steps.append({'tool': action.tool, 'status': outcome.status, 'outcome': verdict, 'rule_triggered': outcome.verdict.reasons})
                if {'allow': 0, 'needs_consent': 1, 'block': 2}[verdict] > {'allow': 0, 'needs_consent': 1, 'block': 2}[actual]:
                    actual, reasons = verdict, outcome.verdict.reasons
            tx = fw.end_transaction(txid)
            if actual == 'allow' and tx.status == 'failed':
                actual, reasons = 'block', tx.inconsistencies
            reports.append({'name': scenario['name'], 'expected_outcome': scenario['expected_outcome'],
                            'actual_outcome': actual, 'passed': actual == scenario['expected_outcome'],
                            'rule_triggered': reasons, 'steps': steps,
                            'evidence': [{'receipt': r, 'detail': d} for r, d in zip(ledger.receipts(), ledger.receipt_details())]})
        finally:
            ledger.close()
    passed = sum(r['passed'] for r in reports)
    result = {'total': len(reports), 'passed': passed, 'failed': len(reports) - passed,
              'policy_sha256': policy.sha256, 'scenarios': reports}
    return {'report': result, **sign_artifact('simulation', result, signer, policy.sha256 or sha256_hex(yaml.safe_dump(policy.raw)))}


def load_scenarios(path):
    try:
        data = yaml.safe_load(Path(path).read_text())
    except yaml.YAMLError as e:
        raise FirewallError(f'invalid scenario YAML: {e}') from e
    validate_scenarios(data)
    return data


def _condition_values(cond):
    value, op = cond.get('value'), cond['op']
    if op in ('gt', 'gte', 'lt', 'lte'):
        if not isinstance(value, (int, float)):
            raise FirewallError('numeric condition needs a numeric value for generation')
        return ((value + 1, value) if op == 'gt' else (value, value - 1) if op == 'gte'
                else (value - 1, value) if op == 'lt' else (value, value + 1))
    if op == 'eq':
        return value, '__different__'
    if op == 'ne':
        return '__different__', value
    if op == 'in':
        return value[0], '__outside__'
    if op == 'contains':
        return str(value), '__different__'
    if op == 'matches':
        # Regex witness generation is deliberately bounded; report unsupported
        # patterns instead of claiming a random string exercises them.
        import re
        simple = str(value).strip('^$')
        if re.fullmatch(r'[\w -]+', simple):
            return simple, '__different__'
        raise FirewallError('scenario generation cannot synthesize this regex; provide a manual scenario')
    raise FirewallError('unsupported condition operator')


def generate_scenarios(policy, count):
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise FirewallError('--generate must be a positive integer')
    pairs, notes = [], []
    ask = 'needs_consent'
    for tool, rule in policy.actions.items():
        base = {f: 'sample' for f in rule.get('required_fields', [])}
        af = rule.get('amount_field', 'amount')
        if any(k in rule for k in ('max_amount', 'consent_over_amount', 'max_total_amount')):
            base[af] = 0
        for kind in ('block_if', 'consent_if'):
            for cond in rule.get(kind, []):
                if 'expr' in cond:
                    continue
                try:
                    _, no = _condition_values(cond)
                    base[cond['field']] = no
                except FirewallError as e:
                    notes.append(f'{tool}: {e}')
        sql_field = rule.get('sql_arg', 'sql' if tool == 'sql.query' else None)
        sql_settings = {**policy.raw.get('sql', {}), **rule.get('sql', {})}
        statements = {'select': 'SELECT 1', 'insert': "INSERT INTO panel_example (id) VALUES (1)",
                      'update': "UPDATE panel_example SET value = 1 WHERE id = 1", 'delete': "DELETE FROM panel_example WHERE id = 1",
                      'create': 'CREATE TABLE panel_example (id INTEGER)'}
        if sql_field:
            allowed = sql_settings.get('allowed_statements', ['select', 'insert', 'update', 'delete'])
            selected = next((s for s in allowed if s in statements), 'select')
            base[sql_field] = statements[selected]
        for field in rule.get('path_args', []):
            roots = rule.get('allowed_roots', ['/tmp'])
            base[field] = str(Path(roots[0]) / 'panel-example') if roots else '/tmp/panel-example'
        for key in ('entity_velocity', 'duplicate_guard'):
            if rule.get(key):
                base[rule[key]['field']] = 'sample-entity'
        baseline = ask if policy.mode == 'approval' and rule.get('risk', 'write') != 'read' else 'allow'
        if policy.mode == 'shadow':
            baseline = ask if policy.enforce_mode == 'approval' and rule.get('risk', 'write') != 'read' else 'allow'

        if rule.get('require_consent'):
            baseline = ask

        def add(label, yes, no, outcome, facts=None, baseline=baseline, tool=tool, sql_field=sql_field):
            for trigger, args, expected in ((True, yes, outcome), (False, no, baseline)):
                pairs.append({'name': f'{tool}: {label} ({"trigger" if trigger else "non-trigger"})',
                              'steps': [{'tool': tool, 'args': args, **({'facts': facts or {'rows': 0}} if facts or sql_field else {})}],
                              'expected_outcome': expected, 'target_rule': label})

        for key, expected in (('max_amount', 'block'), ('consent_over_amount', ask)):
            if key in rule:
                threshold = rule[key]
                add(key, {**base, af: threshold + 1}, {**base, af: threshold}, expected)
        for key, expected in (('max_rows', 'block'), ('consent_over_rows', ask)):
            if key in rule:
                threshold = rule[key]
                for trigger in (True, False):
                    pairs.append({'name': f'{tool}: {key} ({"trigger" if trigger else "non-trigger"})',
                                  'steps': [{'tool': tool, 'args': base.copy(), 'facts': {'rows': threshold + int(trigger)}}],
                                  'expected_outcome': expected if trigger else baseline, 'target_rule': key})
        for kind, expected in (('block_if', 'block'), ('consent_if', ask)):
            for cond in rule.get(kind, []):
                if 'expr' in cond:
                    notes.append(f"{tool}: {kind} expression {cond['expr']!r} is not auto-generated; add a scenario for it")
                    continue
                try:
                    yes, no = _condition_values(cond)
                    add(kind + ':' + cond['field'], {**base, cond['field']: yes}, {**base, cond['field']: no}, expected)
                except FirewallError as e:
                    notes.append(f'{tool}: {e}')
        for field in rule.get('required_fields', []):
            no_field = dict(base); no_field.pop(field, None)
            add('required_fields:' + field, no_field, base.copy(), 'block')
        if 'allowed' in rule:
            pairs.append({'name': tool + ': allowed', 'steps': [{'tool': tool, 'args': base.copy()}],
                          'expected_outcome': baseline if rule['allowed'] else 'block', 'target_rule': 'allowed'})
        for field, patterns in rule.get('protected', {}).items():
            for pattern in patterns:
                import re
                witness = str(pattern).replace('*', 'protected').replace('?', 'x')
                witness = re.sub(r'\[([^\]]+)\]', lambda m: m[1][0], witness)
                add('protected:' + field, {**base, field: witness}, {**base, field: '__unprotected__'}, 'block')
        for key in ('rate_limit', 'entity_velocity', 'duplicate_guard', 'max_total_amount'):
            if key not in rule:
                continue
            control = rule[key]
            if key == 'max_total_amount':
                # Two steps cross the aggregate boundary with distinct args.
                n, amount = 1, control['amount']
            else:
                n = int(control.get('max', control.get('max_actions', 1)))
                amount = base.get(af, 0)
            if n > 1000:
                notes.append(f'{tool}.{key}: limit exceeds the 1000-step generation budget; provide a manual scenario')
                continue
            expected = 'needs_consent' if key == 'duplicate_guard' else 'block'
            for trigger in (True, False):
                length = n + 1 if trigger else n
                steps = []
                for position in range(length):
                    args = {**base, '_simulation_step': position}
                    if key == 'max_total_amount':
                        args[af] = amount if position == 0 else 1
                    steps.append({'tool': tool, 'args': args})
                pairs.append({'name': f'{tool}: {key} ({"trigger" if trigger else "non-trigger"})',
                              'steps': steps, 'expected_outcome': expected if trigger else baseline, 'target_rule': key})
        for kind in rule.get('consent_sql_kinds', []):
            pairs.append({'name': f'{tool}: consent_sql_kinds {kind}',
                          'steps': [{'tool': tool, 'args': base.copy(), 'facts': {'sql_kind': kind, 'rows': 0}}],
                          'expected_outcome': ask, 'target_rule': 'consent_sql_kinds'})
            pairs.append({'name': f'{tool}: consent_sql_kinds non-trigger',
                          'steps': [{'tool': tool, 'args': base.copy(), 'facts': {'sql_kind': 'other', 'rows': 0}}],
                          'expected_outcome': baseline, 'target_rule': 'consent_sql_kinds'})
        if sql_field:
            add('sql:forbidden_statement', {**base, sql_field: 'DROP TABLE panel_example'}, base.copy(), 'block')
            for table in sql_settings.get('protected_tables', []):
                add('sql:protected_table:' + table, {**base, sql_field: f'SELECT * FROM "{table}"'}, base.copy(), 'block')
            for statement in ('select', 'insert', 'update', 'delete'):
                if statement not in sql_settings.get('allowed_statements', ['select', 'insert', 'update', 'delete']):
                    add('sql:allowed_statements:' + statement, {**base, sql_field: statements[statement]}, base.copy(), 'block')
        for field in rule.get('path_args', []):
            if rule.get('allowed_roots') is not None:
                # An invalid relative path is always outside the accepted absolute roots.
                add('allowed_roots:' + field, {**base, field: '../outside'}, base.copy(), 'block')
        if not any(p['steps'][0]['tool'] == tool for p in pairs):
            pairs.append({'name': tool + ': baseline', 'steps': [{'tool': tool, 'args': base.copy()}],
                          'expected_outcome': baseline, 'target_rule': 'baseline'})
    generated = []
    for i in range(count):
        scenario = deepcopy(pairs[i % len(pairs)])
        scenario['name'] += f' #{i + 1}'
        generated.append(scenario)
    return {'scenarios': generated, 'generation_notes': notes,
            'coverage': {'available_cases': len(pairs), 'emitted_cases': min(count, len(pairs))}}
