#!/bin/sh
# Verifies the three sample logs with the standalone verifier (Python 3.9+, standard library only, no Panel needed).
# Expected: sample = VALID (exit 0); sample-tampered = BROKEN at receipt index 3 (exit 1); sample-truncated = BROKEN, newest receipts removed (exit 1).
cd "$(dirname "$0")" || exit 2
v=../panel_verify.py
for d in sample sample-tampered sample-truncated; do
  echo "== $d"
  python3 -I "$v" "$d/log.json" --pubkey "$(cat "$d/pubkey.txt")" --checkpoint "$d/checkpoint.json" --details "$d/details.json"
  echo "(exit $?)"
done
echo "== what did the policy say at 14:02 on Tuesday 2026-12-08?"
python3 -I policy_at.py sample/policy_history.json --at 2026-12-08T14:02:00Z
