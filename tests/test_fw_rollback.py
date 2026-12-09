import pytest

from panel_firewall.firewall.rollback import execute_rollback
from panel_firewall.firewall.types import Action, ActionSchema, FirewallError, Result
from tests.fw_helpers import FakeConnector, make_fw, policy


class Stateful(FakeConnector):
    def __init__(self):
        super().__init__()
        self.state = {'a': 1, 'b': 2}

    def describe_actions(self):
        return [ActionSchema(t, t, {}) for t in ('update_record', 'send_email')]

    def capture_state(self, tool, args):
        return {'state': {'value': self.state.get(args.get('id'))}}

    def execute(self, action, mode):
        self.calls.append(action)
        if action.tool == 'update_record':
            self.state[action.args['id']] = action.args['value']
        return Result(True, output=dict(self.state))


def setup():
    conn = Stateful()
    fw = make_fw(actions={'update_record': {}, 'send_email': {}}, connectors=[conn], capture_state=True)
    fw.policy = policy({'update_record': {}, 'send_email': {}}, rollback={'reversible': ['update_record'], 'irreversible': ['send_email']})
    fw.begin_transaction('original')
    fw.handle(Action('update_record', {'id': 'a', 'value': 10}))
    fw.handle(Action('send_email', {'to': 'alice'}))
    fw.handle(Action('update_record', {'id': 'b', 'value': 20}))
    fw.end_transaction('original')
    return fw, conn


def test_reverse_plan_and_receipts():
    fw, conn = setup()
    plan = fw.rollback_plan('original')
    assert [p.original_tool for p in plan] == ['update_record', 'send_email', 'update_record']
    assert plan[1].warning and plan[1].tool is None
    tx = execute_rollback(fw, 'original', confirmed=True)
    assert tx.status == 'partial'  # the irreversible email still needs remediation
    assert tx.parent_transaction_id == 'original'
    assert conn.state == {'a': 1, 'b': 2}
    assert [a.args['id'] for a in conn.calls[-2:]] == ['b', 'a']
    compensations = [s for s in tx.steps if s.detail['outcome'] == 'executed']
    assert len(compensations) == 2
    from panel_firewall.firewall.receipts import verify_receipt
    for s in compensations:
        assert s.detail['before_state'] and s.detail['after_state']
        assert not verify_receipt(s.receipt, fw.signer.pubkey, detail=s.detail)


def test_confirmation_required():
    fw, conn = setup()
    with pytest.raises(FirewallError, match='confirmation'):
        execute_rollback(fw, 'original')
    assert len(conn.calls) == 3


def test_missing_capture_does_not_invent_previous_state():
    fw, conn = setup()
    fw.capture_state = False
    fw.begin_transaction('uncaptured')
    fw.handle(Action('update_record', {'id': 'a', 'value': 3}))
    fw.end_transaction('uncaptured')
    plan = fw.rollback_plan('uncaptured')
    assert plan[0].warning and plan[0].tool is None


def test_rollback_cannot_repeat_compensations():
    fw, conn = setup()
    execute_rollback(fw, 'original', confirmed=True)
    with pytest.raises(FirewallError, match='already started'):
        execute_rollback(fw, 'original', confirmed=True)
    assert len(conn.calls) == 5
