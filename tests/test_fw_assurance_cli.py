import json

import yaml

from panel_firewall.firewall.cli import main
from tests.fw_helpers import signer


def test_discover_cli_signed_output(tmp_path, capsys):
    source = tmp_path / 'refunds.txt'
    source.write_text('Refunds over $200 require manager approval.')
    output = tmp_path / 'p.discovered.yaml'
    assert main(['discover', str(source), '--key', signer().path, '--out', str(output)]) == 0
    assert output.exists() and (tmp_path / 'p.discovered.yaml.receipt.json').exists()
    assert '1 rules' in capsys.readouterr().out


def test_simulate_cli_generate_and_run(tmp_path, capsys):
    policy = tmp_path / 'p.yaml'
    policy.write_text(yaml.safe_dump({'version': 'test', 'mode': 'auto', 'actions': {'refund': {'max_amount': 100}}}))
    output = tmp_path / 'results.json'
    assert main(['simulate', '--policy', str(policy), '--key', signer().path, '--generate', '10', '--out', str(output)]) == 0
    assert 'Passed: 10' in capsys.readouterr().out
    assert json.loads(output.read_text())['report']['total'] == 10
    assert main(['simulate', str(tmp_path / 'p.scenarios.yaml'), '--policy', str(policy), '--key', signer().path, '--out', str(output)]) == 0
    assert (tmp_path / 'p.scenarios.yaml.receipt.json').exists()


def test_rollback_cli_confirms_and_runs(monkeypatch, capsys):
    from tests.test_fw_rollback import setup
    fw, conn = setup()
    monkeypatch.setattr('panel_firewall.firewall.config.build_firewall', lambda *a, **kw: fw)
    monkeypatch.setattr('panel_firewall.firewall.pin.PinStore.is_set', lambda self: False)
    monkeypatch.setattr('builtins.input', lambda prompt: 'yes')
    assert main(['rollback', 'original', '--policy', 'p.yaml']) == 1  # partial: email cannot be undone
    assert conn.state == {'a': 1, 'b': 2}
    assert 'irreversible' in capsys.readouterr().out


def test_rollback_cli_cancellation(monkeypatch):
    from tests.test_fw_rollback import setup
    fw, conn = setup()
    monkeypatch.setattr('panel_firewall.firewall.config.build_firewall', lambda *a, **kw: fw)
    monkeypatch.setattr('panel_firewall.firewall.pin.PinStore.is_set', lambda self: False)
    monkeypatch.setattr('builtins.input', lambda prompt: 'no')
    assert main(['rollback', 'original', '--policy', 'p.yaml']) == 1
    assert len(conn.calls) == 3


def test_verify_discovered_policy_and_detect_tampering(tmp_path):
    source = tmp_path / 'refunds.txt'
    source.write_text('Refunds over $200 require approval.')
    output = tmp_path / 'policy.yaml'
    main(['discover', str(source), '--key', signer().path, '--out', str(output)])
    command = ['verify-receipt', str(output) + '.receipt.json', '--pubkey', signer().path + '.pub', '--artifact-file', str(output)]
    assert main(command) == 0
    output.write_text(output.read_text().replace('200.0', '999.0'))
    assert main(command) == 1
