"""Deterministic document-to-policy extraction with line provenance.

This intentionally recognizes a bounded grammar. Unknown sentences are reported
for review, never silently converted into an invented policy.
"""
from __future__ import annotations

import csv
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from panel_firewall.firewall.types import FirewallError, sha256_hex


@dataclass
class DiscoveredRule:
    tool: str
    entry: dict
    document: str
    line: int
    text: str
    dimension: str
    value: object


def extract_lines(path):
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix in ('.txt', '.md'):
        return list(enumerate(path.read_text().splitlines(), 1))
    if suffix == '.csv':
        with path.open(newline='') as f:
            reader = csv.reader(f)
            out = []
            for row in reader:
                out.append((reader.line_num, ' '.join(row)))
            return out
    if suffix == '.pdf':
        try:
            from pypdf import PdfReader
        except ImportError as e:
            raise FirewallError('PDF discovery requires pypdf: install panel-firewall[discovery]') from e
        lines = []
        for page in PdfReader(path).pages:
            lines.extend((page.extract_text() or '').splitlines())
        if not any(line.strip() for line in lines):
            raise FirewallError('PDF contains no extractable text (OCR is not performed)')
        return list(enumerate(lines, 1))
    raise FirewallError('discover accepts .txt, .md, .pdf, .csv')


def _tool(text):
    explicit = re.search(r'`([a-zA-Z_][\w.]*)`', text)
    if explicit:
        return explicit[1]
    if re.search(r'\brefund', text, re.IGNORECASE):
        return 'issue_refund'
    if re.search(r'\b(payment|payments|pay)\b', text, re.IGNORECASE):
        return 'send_payment'
    if re.search(r'\btransfer', text, re.IGNORECASE):
        return 'transfer_funds'
    return None


def discover(paths):
    rules, unrecognized = [], []
    for path in paths:
        for line, text in extract_lines(path):
            for sentence in re.split(r'(?<=[.!?])\s+|;\s*', text):
                sentence = sentence.strip()
                tool = _tool(sentence)
                if not sentence or not tool:
                    continue
                low = sentence.lower()
                found = []
                amount = re.search(r'\$\s*([\d,]+(?:\.\d+)?)', low)
                approval = re.search(r'\b(approval|consent|authorization)\b', low)
                if amount:
                    value = float(amount[1].replace(',', ''))
                    if approval and re.search(r'\b(over|above|exceed|greater than|more than)', low):
                        found.append(({'consent_over_amount': value}, 'approval_amount', value))
                    elif re.search(r'\b(up to|maximum|at most|cannot exceed|must not exceed|no more than)\b', low) or (re.search(r'\b(over|above|exceed)', low) and re.search(r'\b(prohibited|blocked|not allowed|forbidden)\b', low)):
                        found.append(({'max_amount': value}, 'max_amount', value))
                duration = re.search(r'\b(?:within|older than|after|up to)\s+(\d+)\s+(days?|hours?)\b', low)
                if duration:
                    field = 'days_since' if duration[2].startswith('day') else 'hours_since'
                    value = int(duration[1])
                    found.append(({'block_if': [{'field': field, 'op': 'gt', 'value': value}]}, field, value))
                role = re.search(r'\bonly\s+(?:users?\s+with\s+(?:the\s+)?role\s+)?(managers?|admins?|supervisors?)\b', low)
                if role:
                    value = role[1].rstrip('s')
                    found.append(({'block_if': [{'field': 'role', 'op': 'ne', 'value': value}]}, 'role', value))
                status = re.search(r'\b(?:must be|only for|requires?)\s+(delivered|completed|paid|shipped)\b', low)
                if status:
                    value = status[1]
                    found.append(({'block_if': [{'field': 'status', 'op': 'ne', 'value': value}]}, 'status', value))
                if approval and not amount and not role:
                    found.append(({'require_consent': True}, 'approval', True))
                for entry, dimension, value in found:
                    rules.append(DiscoveredRule(tool, entry, str(path), line, sentence, dimension, value))
                if not found:
                    unrecognized.append({'document': str(path), 'line': line, 'text': sentence})
    contradictions = []
    seen = {}
    for rule in rules:
        key = rule.tool, rule.dimension
        if key in seen and seen[key].value != rule.value:
            prior = seen[key]
            contradictions.append({'tool': rule.tool, 'dimension': rule.dimension,
                                   'first': asdict(prior), 'second': asdict(rule)})
        seen[key] = rule
    return rules, contradictions, unrecognized


def compile_policy(rules):
    actions = {}
    for rule in rules:
        target = actions.setdefault(rule.tool, {})
        for key, value in rule.entry.items():
            if key in ('block_if', 'consent_if'):
                target.setdefault(key, []).extend(value)
                required = target.setdefault('required_fields', [])
                for condition in value:
                    if condition['field'] not in required:
                        required.append(condition['field'])
            elif key in target:
                target[key] = min(target[key], value)
            else:
                target[key] = value
    if not actions:
        raise FirewallError('no supported policy rules found')
    return {'version': 'discovered-v1', 'mode': 'approval', 'reviewed': False, 'actions': actions}


def discover_to_file(paths, output, signer):
    paths = [Path(p) for p in paths]
    rules, contradictions, unrecognized = discover(paths)
    policy = compile_policy(rules)
    # Validate against the real policy parser before emitting an executable policy.
    from panel_firewall.firewall.policy import parse_policy
    parse_policy(policy)
    comments = ['# Deterministic policy discovery. Review before enforcement.']
    for rule in rules:
        safe_name = str(rule.document).replace('\n', ' ').replace('\r', ' ')
        comments.append(f'# Source: {safe_name}, line {rule.line}: {rule.text}')
        comments.append('# Rule: ' + json.dumps(rule.entry, sort_keys=True))
    for c in contradictions:
        comments.append(f"# CONTRADICTION: {c['tool']} {c['dimension']}: {c['first']['value']} vs {c['second']['value']}")
    text = '\n'.join(comments) + '\n' + yaml.safe_dump(policy, sort_keys=False)
    # Sign the exact YAML bytes, provenance, contradictions, and unhandled statements.
    payload = {'output_sha256': sha256_hex(text), 'documents': {str(p): sha256_hex(p.read_bytes()) for p in paths},
               'rules': [asdict(r) for r in rules], 'contradictions': contradictions, 'unrecognized': unrecognized}
    from panel_firewall.firewall.artifacts import sign_artifact
    signed = sign_artifact('discovery', payload, signer, sha256_hex(text))
    Path(output).write_text(text)
    Path(str(output) + '.receipt.json').write_text(json.dumps(signed, indent=2) + '\n')
    return payload
