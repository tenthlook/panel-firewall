#!/usr/bin/env python3
"""Bi-temporal policy lookup with the standard library only: what did the policy say at a given moment, as the log knew it at another?

  python3 policy_at.py policy_history.json --at 2026-12-08T14:02:00Z [--known-at 2026-12-09T00:00:00Z]
  python3 policy_at.py policy_history.json --sha <policy_sha256 from a receipt>

policy_history.json is what `usepanel export-receipts --policy-history` writes (a JSON array of {sha256, version, valid_from, recorded_at, text}).
valid_from = when that policy came into force in the world; recorded_at = when the ledger learned of it. The answer is the record with the greatest
valid_from <= --at among those with recorded_at <= --known-at (default: everything the log knows now); ties go to the latest recorded_at. The
policy text is re-hashed and must match its sha256, so a doctored history is reported, not trusted. Exit 0 found, 1 none found / hash mismatch, 2 unreadable.
"""
import datetime as dt
import hashlib
import json
import sys


def when(s):
    """Unix seconds, or ISO-8601 (Z or an offset; no zone means UTC)."""
    try:
        return float(s)
    except ValueError:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).timestamp()


def lookup(history, at=None, known_at=None, sha=None):
    if sha:
        hit = [r for r in history if r["sha256"] == sha]
        return hit[-1] if hit else None
    ok = [(r["valid_from"], r["recorded_at"], i, r) for i, r in enumerate(history)
          if r["valid_from"] <= at and (known_at is None or r["recorded_at"] <= known_at)]
    return max(ok, key=lambda t: t[:3])[3] if ok else None


def main(argv):
    a = argv[1:]
    if not a or a[0] in ("-h", "--help"):
        print(__doc__); return 2
    opt, i = {"--at": None, "--known-at": None, "--sha": None}, 1
    while i < len(a):
        if a[i] in opt and i + 1 < len(a): opt[a[i]] = a[i + 1]; i += 2
        else: print("unknown argument", a[i], file=sys.stderr); return 2
    try:
        history = json.load(open(a[0], encoding="utf-8"))
        rec = lookup(history, when(opt["--at"]) if opt["--at"] else None, when(opt["--known-at"]) if opt["--known-at"] else None, opt["--sha"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"cannot read input: {e}", file=sys.stderr); return 2
    if rec is None:
        print("no policy record covers that time"); return 1
    if hashlib.sha256(rec["text"].encode("utf-8")).hexdigest() != rec["sha256"]:
        print("MISMATCH: the stored policy text does not hash to its recorded sha256; the history was altered"); return 1
    fmt = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    print(f"# policy sha256 {rec['sha256']}\n# version {rec['version']}  in force from {fmt(rec['valid_from'])}  recorded {fmt(rec['recorded_at'])}")
    print(rec["text"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
