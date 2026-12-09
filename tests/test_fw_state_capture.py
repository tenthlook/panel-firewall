from panel_firewall.firewall.receipts import verify_receipt
from tests.fw_helpers import act, make_fw


def test_capture_allow_and_signature_binding():
    fw = make_fw(capture_state=True)
    fw.handle(act(amount=10))
    detail = fw.ledger.receipt_details()[-1]
    assert detail['before_state']['args'] == {'amount': 10}
    assert detail['after_state']['response']['output'] == {'paid': 10}
    receipt = fw.ledger.receipts()[-1]
    assert not verify_receipt(receipt, fw.signer.pubkey, detail=detail)
    detail['after_state']['response']['output']['paid'] = 500
    assert verify_receipt(receipt, fw.signer.pubkey, detail=detail)


def test_capture_approval_and_block():
    fw = make_fw(capture_state=True)
    o = fw.handle(act(amount=75))
    assert fw.ledger.receipt_details()[-1]['before_state']['args']['amount'] == 75
    assert not fw.ledger.receipt_details()[-1]['after_state']
    fw.ledger.approve(o.approval_id, 'alice')
    fw.handle(act(amount=75))
    assert fw.ledger.receipt_details()[-1]['after_state']['response']['ok']
    fw.handle(act(amount=101))
    assert fw.ledger.receipt_details()[-1]['before_state'] == {}
    assert fw.ledger.receipt_details()[-1]['after_state'] == {}


def test_capture_defaults_shadow_and_detaches_args():
    fw = make_fw(mode='shadow')
    action = act(amount=10)
    fw.handle(action)
    action.args['amount'] = 99
    assert fw.ledger.receipt_details()[-1]['before_state']['args']['amount'] == 10
    fw = make_fw()
    fw.handle(act(amount=10))
    assert fw.ledger.receipt_details()[-1]['before_state'] == {}
