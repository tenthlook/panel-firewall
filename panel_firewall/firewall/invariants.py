"""The effective invariant set: every limit and default the engine applies, with the defaults the policy FILE does not state filled in.

A receipt already carries the SHA-256 of the policy file. That hash cannot see what the engine decided on its own: the default taint fields and
send tools, the SQL guard's built-in statement allow-list, the default circuit-breaker and transaction window. Those live in code, and a new release
can change them without the policy file changing. `invariants_sha256` in the receipt is the SHA-256 of the RFC 8785 canonical JSON of
`effective(policy)`, so "which rules actually decided this" is answerable from the receipt, and a changed default shows up as a changed hash.

Reproduce it:  python -m panel_firewall.firewall.invariants path/to/policy.yaml
"""
from __future__ import annotations

import json
import sys

INVARIANTS_VERSION = 1          # bump when the SHAPE of `effective()` changes (a new key, a renamed key)


def effective(policy) -> dict:
    from panel_firewall.firewall import sqlguard, taint
    raw = policy.raw
    tx = raw.get("transactions") or {}
    cb = raw.get("circuit_breaker")
    return {
        "invariants_version": INVARIANTS_VERSION,
        "default_allow": False,
        "fail_posture_default": "closed",
        "approval_ttl_seconds": raw.get("approval_ttl_seconds", 3600),
        "sql_guard": {**sqlguard.DEFAULTS, **(raw.get("sql") or {})},
        "taint": taint.settings(policy),
        "max_total_outflow": raw.get("max_total_outflow"),
        "transactions": {"window_seconds": tx.get("window_seconds", 60), "invariants": tx.get("invariants", [])},
        "circuit_breaker": None if cb is None else {"blocks": 3, "per_seconds": 60, **cb},
    }


def digest(policy) -> str:
    from panel_firewall.firewall import jcs
    from panel_firewall.firewall.types import sha256_hex
    return sha256_hex(jcs.jcs_bytes(effective(policy)))


def main(argv=None) -> int:
    from panel_firewall.firewall.policy import load_policy
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python -m panel_firewall.firewall.invariants policy.yaml", file=sys.stderr)
        return 2
    pol = load_policy(argv[0])
    print(json.dumps(effective(pol), indent=2, sort_keys=True))
    print("invariants_sha256", digest(pol))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
