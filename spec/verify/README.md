# Verify it yourself

You do not need Panel, an account, or network access to check a Panel receipt log. You need Python 3.9 or later and nothing else (no `pip install`).

## One line
```sh
python3 ../panel_verify.py sample/log.json --pubkey "$(cat sample/pubkey.txt)" --checkpoint sample/checkpoint.json --details sample/details.json
```
Exit code `0` and the word `VALID` mean: every receipt is signed by that key, none was edited, deleted, inserted or reordered, nothing newer than the checkpoint
was removed, and every detail record (the action and its arguments) matches the hash the receipt signed. Anything else prints the **index of the first receipt that
fails** and why, and exits non-zero (`1` broken, `2` unreadable input, `3` intact but written in a newer record-schema major version than the verifier reads).

Or run all three samples and the policy lookup: `./verify.sh` (its expected output is in `EXPECTED_OUTPUT.txt`).

## What is here
| Directory | What it is | Verifier says |
|---|---|---|
| `sample/` | 9 real receipts from a refund agent, across a policy change at 13:30 | `VALID`, exit 0 |
| `sample-tampered/` | the same log with receipt #4 changed from `BLOCKED` to `ALLOWED` | `BROKEN at receipt index 3`, exit 1 |
| `sample-truncated/` | the same log with the three newest receipts deleted | `BROKEN ... truncated: the checkpoint recorded 9 receipts, the log has 6`, exit 1 |

Each directory holds `log.json` (the receipts), `details.json` (what each receipt's hash commits to), `checkpoint.json` (a signed `{count, head}`), `pubkey.txt`
(the signing key you pin) and `policy_history.json` (every policy version with when it came into force and when it was recorded).

## "What did the policy say at 14:02 last Tuesday?"
```sh
python3 policy_at.py sample/policy_history.json --at 2026-12-08T14:02:00Z
```
prints the policy in force at that instant (here `refunds-v2`, tightened at 13:30, which is why the $80 refund at 14:02 was held for a human: under `refunds-v1` it would
have run). Add `--known-at <time>` to ask what the log *believed* at a later time, and `--sha` to look up the exact policy a receipt names. The policy text is re-hashed
against its recorded `sha256`, so an edited history is reported, not trusted.

## Honest limits
* The sample key is **public** (the seed is in `make_sample.py`). These receipts prove nothing about anyone; they exist so you can watch the verifier work. For a real log, pin the public key
  you obtained out of band, not the one inside the log.
* A receipt proves *who signed what and that it was not altered*. It does not prove the action was safe or that the policy was a good one.
* Removal of the **newest** receipts is only detectable against a checkpoint stored where the log's host cannot edit it.
* The verifier implements Ed25519 in pure Python (about 10 ms per receipt) so it has no dependencies: it is for audits, not for high-volume streaming. Format and rules: [`../SPEC.md`](../SPEC.md), record schema: [`../SCHEMA.md`](../SCHEMA.md).

Regenerate the samples byte for byte with `python3 make_sample.py` (needs `panel-firewall` installed).
