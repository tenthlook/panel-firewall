import json

import pytest

from panel_firewall.firewall.discovery import discover, discover_to_file
from panel_firewall.firewall.receipts import verify_receipt
from tests.fw_helpers import signer

SAMPLE = '''Refunds over $200 require manager approval.
Refunds must not exceed $1,000.
Refunds are allowed within 30 days.
Only managers may issue refunds.
Refunds require delivered orders.
'''


def test_five_rules(tmp_path):
    p = tmp_path / 'refunds.md'
    p.write_text(SAMPLE)
    rules, conflicts, unrecognized = discover([p])
    assert len(rules) == 5 and not conflicts and not unrecognized
    assert [r.line for r in rules] == [1, 2, 3, 4, 5]
    assert [r.entry for r in rules] == [
        {'consent_over_amount': 200}, {'max_amount': 1000},
        {'block_if': [{'field': 'days_since', 'op': 'gt', 'value': 30}]},
        {'block_if': [{'field': 'role', 'op': 'ne', 'value': 'manager'}]},
        {'block_if': [{'field': 'status', 'op': 'ne', 'value': 'delivered'}]}]
    out = tmp_path / 'policy.discovered.yaml'
    discover_to_file([p], out, signer())
    assert '# Source:' in out.read_text()
    from panel_firewall.firewall.policy import load_policy
    assert load_policy(out).actions['issue_refund']['max_amount'] == 1000
    signed = json.loads((tmp_path / 'policy.discovered.yaml.receipt.json').read_text())
    assert not verify_receipt(signed['receipt'], signer().pubkey, detail=signed['detail'])


def test_contradicting_rules_across_documents(tmp_path):
    a, b = tmp_path / 'a.txt', tmp_path / 'b.txt'
    a.write_text('Refunds within 30 days.')
    b.write_text('Refunds within 45 days.')
    rules, conflicts, _ = discover([a, b])
    assert len(rules) == 2 and len(conflicts) == 1
    assert conflicts[0]['first']['document'] == str(a)
    assert conflicts[0]['second']['value'] == 45


def test_csv(tmp_path):
    p = tmp_path / 'rules.csv'
    p.write_text('policy,description\nrefunds,over $200 require approval\n')
    rules, _, _ = discover([p])
    assert len(rules) == 1 and rules[0].line == 2


def test_pdf_text_extraction(tmp_path):
    pytest.importorskip('pypdf')
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
    p = tmp_path / 'refunds.pdf'
    writer = PdfWriter()
    page = writer.add_blank_page(612, 792)
    font = DictionaryObject({NameObject('/Type'): NameObject('/Font'), NameObject('/Subtype'): NameObject('/Type1'), NameObject('/BaseFont'): NameObject('/Helvetica')})
    page[NameObject('/Resources')] = DictionaryObject({NameObject('/Font'): DictionaryObject({NameObject('/F1'): font})})
    stream = DecodedStreamObject()
    stream.set_data(b'BT /F1 12 Tf 50 700 Td (Refunds over $200 require manager approval.) Tj ET')
    page[NameObject('/Contents')] = writer._add_object(stream)
    writer.write(p)
    rules, _, _ = discover([p])
    assert len(rules) == 1 and rules[0].entry == {'consent_over_amount': 200}


def test_unconditional_approval_and_missing_context_fail_closed(tmp_path):
    p = tmp_path / 'rules.txt'
    p.write_text('Refunds require manager approval.\nRefunds within 30 days.')
    from panel_firewall.firewall.discovery import compile_policy
    from panel_firewall.firewall.policy import LedgerState, evaluate, parse_policy
    from panel_firewall.firewall.types import Action
    rules, _, _ = discover([p])
    pol = parse_policy(compile_policy(rules))
    rule = pol.rule_for('issue_refund')
    assert evaluate(Action('issue_refund', {'days_since': 5}), rule, {}, LedgerState(), 0).decision == 'needs_consent'
    assert evaluate(Action('issue_refund', {}), rule, {}, LedgerState(), 0).decision == 'block'
