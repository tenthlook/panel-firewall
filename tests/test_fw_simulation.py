from panel_firewall.firewall.receipts import verify_receipt
from panel_firewall.firewall.simulation import generate_scenarios, simulate
from tests.fw_helpers import policy, signer


def test_ten_scenarios_real_engine(tmp_path):
    pol = policy({'issue_refund': {'max_amount': 100, 'consent_over_amount': 50}})
    scenarios = []
    for i, (amount, expected) in enumerate([(10, 'allow'), (20, 'allow'), (30, 'allow'), (40, 'allow'), (50, 'allow'),
                                            (101, 'block'), (200, 'block'), (500, 'block'), (60, 'needs_consent'), (75, 'needs_consent')]):
        scenarios.append({'name': str(i), 'steps': [{'tool': 'issue_refund', 'args': {'amount': amount}}], 'expected_outcome': expected})
    import yaml

    from panel_firewall.firewall.simulation import load_scenarios
    scenario_file = tmp_path / 'ten.yaml'
    scenario_file.write_text(yaml.safe_dump({'scenarios': scenarios}))
    signed = simulate(pol, load_scenarios(scenario_file), signer())
    assert signed['report']['total'] == signed['report']['passed'] == 10
    assert signed['report']['failed'] == 0
    assert not verify_receipt(signed['receipt'], signer().pubkey, detail=signed['detail'])
    for scenario in signed['report']['scenarios']:
        for evidence in scenario['evidence']:
            assert not verify_receipt(evidence['receipt'], signer().pubkey, detail=evidence['detail'])


def test_mock_responses_and_cross_step_consistency():
    pol = policy({'get_order': {'risk': 'read'}, 'issue_refund': {}})
    signed = simulate(pol, {'scenarios': [{'name': 'excess refund', 'steps': [
        {'tool': 'get_order', 'args': {'order_id': '123'}, 'mock_response': {'amount': 20}},
        {'tool': 'issue_refund', 'args': {'order_id': '123', 'amount': 500}}], 'expected_outcome': 'block'}]}, signer())
    assert signed['report']['passed'] == 1
    assert 'amount inconsistency' in signed['report']['scenarios'][0]['rule_triggered'][0]


def test_generation_boundaries_and_failure_reporting():
    pol = policy({'refund': {'max_amount': 100}})
    generated = generate_scenarios(pol, 10)
    assert len(generated['scenarios']) == 10
    assert simulate(pol, generated, signer())['report']['passed'] == 10
    generated['scenarios'][0]['expected_outcome'] = 'allow'
    report = simulate(pol, generated, signer())['report']
    assert report['failed'] == 1
    assert report['scenarios'][0]['actual_outcome'] == 'block'
    assert report['scenarios'][0]['rule_triggered']


def test_simulation_does_not_construct_policy_connectors(tmp_path):
    pol = policy({'x': {}}, connectors=[{'type': 'sqlite', 'path': str(tmp_path / 'must-not-exist.db')}])
    assert simulate(pol, {'scenarios': [{'name': 'isolated', 'steps': [{'tool': 'x', 'args': {}}], 'expected_outcome': 'allow'}]}, signer())['report']['passed'] == 1
    assert not (tmp_path / 'must-not-exist.db').exists()


def test_generation_of_stateful_controls():
    for rule in ({'rate_limit': {'max': 2, 'per_seconds': 60}},
                 {'entity_velocity': {'field': 'order_id', 'max_actions': 2, 'per_seconds': 60}},
                 {'duplicate_guard': {'field': 'order_id', 'within_seconds': 60}},
                 {'max_total_amount': {'amount': 100, 'per_seconds': 60}}):
        pol = policy({'x': rule})
        data = generate_scenarios(pol, 2)
        report = simulate(pol, data, signer())['report']
        assert report['failed'] == 0, report


def test_simulation_uses_existing_sql_and_path_guards():
    pol = policy({'sql.query': {'sql_arg': 'sql'}, 'fs.read': {'path_args': ['path'], 'allowed_roots': ['/tmp']}})
    data = {'scenarios': [
        {'name': 'unsafe sql', 'steps': [{'tool': 'sql.query', 'args': {'sql': 'DROP TABLE customers'}}], 'expected_outcome': 'block'},
        {'name': 'unsafe path', 'steps': [{'tool': 'fs.read', 'args': {'path': '/etc/passwd'}}], 'expected_outcome': 'block'}]}
    assert simulate(pol, data, signer())['report']['passed'] == 2
    generated = generate_scenarios(pol, 4)
    assert simulate(pol, generated, signer())['report']['failed'] == 0
