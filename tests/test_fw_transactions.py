from panel_firewall.firewall.connector import Connector
from panel_firewall.firewall.types import Action, ActionSchema, Result
from tests.fw_helpers import act, make_fw


class RefundConnector(Connector):
    def describe_actions(self):
        return [ActionSchema(t, t, {}, risk='read' if t != 'issue_refund' else 'write') for t in ('get_order', 'check_policy', 'issue_refund')]

    def execute(self, action, mode):
        return Result(True, output={'amount': 50} if action.tool == 'get_order' else {'ok': True})


def refund_fw(clock=None):
    return make_fw(actions={t: {} for t in ('get_order', 'check_policy', 'issue_refund')},
                   connectors=[RefundConnector()], capture_state=True, clock=clock)


def run_refund(fw, amount=50, duplicate=False):
    fw.begin_transaction('refund-123', expected_steps=['get_order', 'check_policy', 'issue_refund'])
    fw.handle(Action('get_order', {'order_id': '123'}, 's'))
    fw.handle(Action('check_policy', {'order_id': '123'}, 's'))
    if duplicate:
        fw.handle(Action('get_order', {'order_id': '123'}, 's'))
    fw.handle(Action('issue_refund', {'order_id': '123', 'amount': amount}, 's'))
    return fw.end_transaction('refund-123')


def test_refund_transaction_complete_and_signed():
    fw = refund_fw()
    tx = run_refund(fw)
    assert tx.status == 'complete'
    assert len([s for s in tx.steps if s.detail['outcome'] == 'executed']) == 3
    assert all(d['transaction_id'] == 'refund-123' for d in fw.ledger.receipt_details())
    from panel_firewall.firewall.receipts import verify_receipt
    assert all(not verify_receipt(s.receipt, fw.signer.pubkey, detail=s.detail) for s in tx.steps)


def test_duplicate_transaction():
    tx = run_refund(refund_fw(), duplicate=True)
    assert tx.status == 'failed'
    assert any('duplicate' in e for e in tx.inconsistencies)


def test_inconsistent_amount():
    tx = run_refund(refund_fw(), amount=500)
    assert tx.status == 'failed'
    assert any('amount inconsistency' in e for e in tx.inconsistencies)


def test_unfinished_transaction_is_partial():
    fw = refund_fw()
    fw.begin_transaction('unfinished', expected_steps=['get_order', 'issue_refund'])
    fw.handle(Action('get_order', {'order_id': '123'}, 's'))
    assert fw.transaction('unfinished').status == 'partial'
    assert fw.end_transaction('unfinished').status == 'partial'


def test_automatic_groups_session_related_entity_and_window():
    now = [100]
    fw = refund_fw(clock=lambda: now[0])
    fw.handle(Action('get_order', {'order_id': '123'}, 's'))
    fw.handle(Action('check_policy', {'order_id': '123'}, 's'))
    ids = [d['transaction_id'] for d in fw.ledger.receipt_details()]
    assert ids[0] == ids[1]
    fw.handle(Action('get_order', {'order_id': '123'}, 'other'))
    assert fw.ledger.receipt_details()[-1]['transaction_id'] != ids[0]
    now[0] += 61
    fw.handle(Action('get_order', {'order_id': '123'}, 's'))
    assert fw.ledger.receipt_details()[-1]['transaction_id'] != ids[0]


def test_approval_resolves_pending_step_before_end():
    fw = make_fw(capture_state=True)
    fw.begin_transaction('approved', expected_steps=['fake.pay'])
    from tests.fw_helpers import act
    held = fw.handle(act(amount=75))
    fw.ledger.approve(held.approval_id, 'alice')
    fw.handle(act(amount=75))
    assert fw.end_transaction('approved').status == 'complete'


def test_final_state_checks_initial_preconditions():
    class Preconditions(RefundConnector):
        def capture_state(self, tool, args):
            return {'preconditions': {'currency': 'USD'}} if tool == 'get_order' else {}

        def capture_result(self, tool, response):
            return {'state': {'currency': 'EUR' if tool == 'issue_refund' else 'USD'}}
    fw = make_fw(actions={t: {} for t in ('get_order', 'check_policy', 'issue_refund')},
                 connectors=[Preconditions()], capture_state=True)
    tx = run_refund(fw)
    assert tx.status == 'failed'
    assert any('precondition currency' in reason for reason in tx.inconsistencies)


def test_per_call_cost_does_not_grow_with_conversation_history():
    """Found at HEAD while re-measuring latency: transaction grouping parsed the WHOLE history of a conversation on every call (O(n) per call, O(n^2) per
    conversation), taking the handle() median from 0.4 ms to ~17 ms after 1,000 calls. The per-call read must be bounded."""
    from panel_firewall.firewall.ledger import Ledger
    fw = make_fw()
    parsed = []
    orig = Ledger.events
    Ledger.events = lambda self, *a, **k: (lambda r: (parsed.append(len(r)), r)[1])(orig(self, *a, **k))
    try:
        for i in range(400):
            fw.handle(act(amount=1, key=f"k{i}"))
        parsed.clear()
        fw.handle(act(amount=1, key="late"))
    finally:
        Ledger.events = orig
    assert sum(parsed) < 50, f"handle() parsed {sum(parsed)} ledger rows for one call after 400 calls in the conversation"
