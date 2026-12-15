# Interface 1: policy bundle, version 1.0

Policy enters an enforcement point as a **bundle**: one JSON object, signed with an Ed25519 key the enforcement point was told to trust.

```json
{ "type": "panel.policy-bundle", "format": 1, "bundle_version": 7, "created": "2026-12-14T00:00:00Z", "lease_seconds": 0,
  "policy_yaml": "version: ...", "policy_sha256": "<sha256 of policy_yaml>",
  "rollout": {"percent": 100, "soak_seconds": 0}, "pubkey": "<base64 ed25519>", "signature": "<base64>" }
```
The signature is over the canonical JSON (spec/SPEC.md section 3) of every field except `signature`. Exactly these fields; anything missing, extra or mistyped rejects the bundle.

**Acceptance (all must hold, else the bundle is rejected with a reason and the last good bundle keeps serving):** at most 1 MiB; valid JSON (a truncated file is not); exact field set and
types; signer equals the trusted key; signature verifies; `policy_sha256` matches the text; `bundle_version` is not older than the one in force; the policy is valid YAML, a mapping, contains
**no null value anywhere** (a blank field is an error, not a default), and passes the engine's strict parser (unknown keys, wrong types, `default_allow: true`, `fail_posture: open` on anything that can change data: all rejected).

**Rollout.** Each enforcement point hashes `(its id, policy_sha256)` to a number 0..99 and activates the bundle only if that number is below `rollout.percent`. Raising the percentage only ever adds points.
A bundle that makes policy evaluation crash is demoted to the last good one automatically after three crashes.

**Lease.** `lease_seconds > 0` is a freshness window. When it lapses the point reports `stale` and **keeps enforcing the last good bundle**.

Tools: `usepanel bundle-sign`, `usepanel bundle-verify`. Reference implementation: `panel_firewall/firewall/bundle.py` (`BundleStore`).
