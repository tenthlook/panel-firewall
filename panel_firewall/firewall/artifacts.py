"""Signed non-execution artifacts using Panel's existing Ed25519 receipt format."""
import json
import time
from pathlib import Path

from panel_firewall.firewall.receipts import make_receipt
from panel_firewall.firewall.types import Action, Verdict, canonical, sha256_hex


def sign_artifact(kind, payload, signer, policy_sha=None):
    digest = sha256_hex(canonical(payload))
    receipt, detail = make_receipt(signer, Action('panel.' + kind, payload), kind + ':' + digest,
                                   policy_sha or digest, 'assurance-v1', Verdict('allow', [kind + ' generated']),
                                   kind, None, time.time())
    return {'receipt': receipt, 'detail': detail}


def write_signed(path, kind, payload, signer, policy_sha=None):
    artifact = sign_artifact(kind, payload, signer, policy_sha)
    Path(path).write_text(json.dumps(artifact, indent=2) + '\n')
    return artifact


def verify_artifact(artifact, public_key, artifact_file=None, policy_file=None):
    from panel_firewall.firewall.receipts import verify_receipt
    if not isinstance(artifact, dict) or 'receipt' not in artifact or 'detail' not in artifact:
        return ['malformed signed artifact']
    detail = artifact['detail']
    problems = verify_receipt(artifact['receipt'], public_key, policy_file, detail)
    if problems:
        return problems
    payload = detail['action']['args']
    if 'report' in artifact and canonical(artifact['report']) != canonical(payload):
        problems.append('report differs from signed payload')
    if artifact_file is not None:
        expected = payload.get('output_sha256')
        if not expected or sha256_hex(Path(artifact_file).read_bytes()) != expected:
            problems.append('artifact file differs from signed output_sha256')
    return problems
