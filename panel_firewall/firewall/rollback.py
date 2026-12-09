"""Explicit, policy-checked compensation using signed transaction evidence."""
from dataclasses import asdict, dataclass
from uuid import uuid4

from panel_firewall.firewall.receipts import verify_receipt
from panel_firewall.firewall.types import Action, FirewallError, Verdict


@dataclass
class CompensatingAction:
    original_tool: str
    classification: str
    tool: str | None
    args: dict
    warning: str = ''
    step_index: int = 0


def validate_config(config):
    if not isinstance(config, dict) or set(config) - {'reversible', 'compensatable', 'irreversible'}:
        raise FirewallError('rollback: expected reversible, compensatable, irreversible')
    seen = set()
    for kind, entries in config.items():
        if not isinstance(entries, (list, dict)):
            raise FirewallError('rollback classifications must be tool lists or mappings')
        for tool in entries:
            if not isinstance(tool, str) or not tool or tool in seen:
                raise FirewallError('rollback tools must be unique non-empty names')
            seen.add(tool)
            if isinstance(entries, dict) and (not isinstance(entries[tool], dict) or set(entries[tool]) - {'tool', 'args'}):
                raise FirewallError('rollback tool mapping accepts tool and args')


def _resolve(value, before, after):
    if isinstance(value, str) and value.startswith('$'):
        parts = value[1:].split('.')
        source = {'before': before, 'after': after}
        try:
            for part in parts:
                source = source[part]
        except (KeyError, TypeError) as e:
            raise FirewallError('missing rollback template value: ' + value) from e
        return source
    if isinstance(value, dict):
        return {k: _resolve(v, before, after) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve(v, before, after) for v in value]
    return value


def rollback_plan(firewall, transaction_id):
    tx = firewall.transaction(transaction_id)
    config = firewall.policy.raw.get('rollback', {})
    plan = []
    for index, step in reversed(list(enumerate(tx.steps))):
        d = step.detail
        if d['outcome'] != 'executed':
            continue
        if verify_receipt(step.receipt, firewall.signer.pubkey, detail=d):
            raise FirewallError('rollback refused: invalid source receipt')
        tool = d['action']['tool']
        kind = next((k for k in ('reversible', 'compensatable', 'irreversible') if tool in config.get(k, [])), 'irreversible')
        item = CompensatingAction(tool, kind, None, {}, step_index=index)
        before, after = d.get('before_state', {}), d.get('after_state', {})
        if kind == 'irreversible':
            item.warning = 'irreversible or unclassified; manual remediation required'
        elif not before or not after:
            item.warning = 'state capture unavailable; cannot safely generate compensation'
        else:
            entries = config[kind]
            spec = entries.get(tool, {}) if isinstance(entries, dict) else {}
            if spec.get('tool'):
                item.tool = spec['tool']
                item.args = _resolve(spec.get('args', {}), before, after)
            elif kind == 'reversible':
                target = before.get('context', {}).get('state')
                if not isinstance(target, dict):
                    item.warning = 'connector did not supply prior state; configure an explicit reverse tool mapping'
                else:
                    item.tool = tool
                    item.args = {**before['args'], **target}
            else:
                defaults = {'send_payment': 'refund', 'create_record': 'delete_record'}
                prefix, sep, short = tool.rpartition('.')
                target = defaults.get(short or tool)
                if target:
                    item.tool = prefix + sep + target
                    item.args = dict(before.get('args', {}))
                    result_id = after.get('response', {}).get('result_id')
                    if result_id:
                        item.args['id'] = result_id
                    if (short or tool) == 'create_record' and result_id:
                        item.args = {'id': result_id}
                else:
                    item.warning = 'no compensating tool mapping configured'
        plan.append(item)
    return plan


def execute_rollback(firewall, transaction_id, *, confirmed=False, approve=None, plan=None):
    if firewall.mode in ('shadow', 'dry_run'):
        raise FirewallError('rollback requires an enforced mode (auto or approval)')
    if not confirmed:
        raise FirewallError('rollback requires explicit confirmation')
    for event in firewall.ledger.events(limit=10**6):
        if event['event'] == 'transaction_started' and event['data'].get('parent_transaction_id') == transaction_id:
            raise FirewallError('rollback already started for this transaction; inspect its receipts before manual recovery')
    plan = rollback_plan(firewall, transaction_id) if plan is None else plan
    txid = 'rollback-' + transaction_id + '-' + uuid4().hex
    actionable = [p for p in plan if p.tool and not p.warning]
    firewall.begin_transaction(txid, expected_steps=[p.tool for p in actionable], parent_transaction_id=transaction_id)
    # Rollback evidence always includes snapshots even when enforcement capture is disabled.
    previous_capture = firewall.capture_state
    firewall.capture_state = True
    try:
        for step in actionable:
            action = Action(step.tool, step.args, txid, f'{txid}:{step.step_index}')
            outcome = firewall.handle(action)
            if outcome.status == 'needs_consent' and approve:
                if approve(outcome.approval_id, action):
                    outcome = firewall.handle(action)
            if outcome.status not in ('executed', 'replayed'):
                break  # never continue undoing prerequisites after a failed compensation
        firewall.ledger.append('tx:' + txid, txid, 'panel.rollback', 'rollback_plan', {
            'parent_transaction_id': transaction_id, 'plan': [asdict(p) for p in plan]})
        # The whole plan (including irreversible warnings) is covered by a signed receipt.
        firewall._receipt(Action('panel.rollback', {'parent_transaction_id': transaction_id, 'plan': [asdict(p) for p in plan]}, txid),
                          txid + ':plan', Verdict('allow', ['confirmed rollback plan']),
                          'rollback_plan', None)
        for item in plan:
            if item.warning:
                firewall.transactions._event(txid, 'transaction_warning', {'warning': item.original_tool + ': ' + item.warning})
        return firewall.end_transaction(txid)
    finally:
        firewall.capture_state = previous_capture


def execute_configured_rollback(firewall, transaction_id, **kwargs):
    """Run configured MCP compensations using the existing gateway transport."""
    configs = [c for c in firewall.policy.raw.get('connectors', []) if c.get('type') == 'upstream']
    if not configs:
        return execute_rollback(firewall, transaction_id, **kwargs)
    import asyncio

    from panel_firewall.firewall.connectors.mcp_upstream import McpUpstreamConnector
    from panel_firewall.firewall.gateway import Gateway, McpUpstream

    async def run():
        gw = Gateway(firewall, [], list(firewall.connectors))
        gw._loop = asyncio.get_running_loop()
        async def discard(message):
            pass
        gw._out = discard
        try:
            for config in configs:
                name = config.get('name', 'upstream')
                up = McpUpstream(name, config['command'], gw, env=config.get('env'))
                gw.upstreams.append(up)
                conn = McpUpstreamConnector(firewall.policy,
                    lambda tool, args, meta, upstream=up: gw.call_upstream_blocking(upstream, tool, args, meta),
                    prefix=f'{name}__' if len(configs) > 1 else '')
                gw.up_conn[name] = conn
                firewall.connectors.append(conn)
                await up.start()
                reply = await up.request('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
                                                       'clientInfo': {'name': 'panel-rollback', 'version': '1'}})
                if 'error' in reply:
                    raise FirewallError('rollback upstream initialization failed')
                await up.send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
            gw.multi = len(configs) > 1
            await gw._all_tools()
            return await asyncio.to_thread(execute_rollback, firewall, transaction_id, **kwargs)
        finally:
            for upstream in gw.upstreams:
                await upstream.stop()
            for conn in gw.up_conn.values():
                firewall.connectors.remove(conn)
            gw._pool.shutdown(wait=False, cancel_futures=True)
    return asyncio.run(run())
