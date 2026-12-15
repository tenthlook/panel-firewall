# The open-core boundary

Panel is one product with a paid control plane, built the way Cerbos builds Cerbos Hub, not the way Infisical builds `ee/`: the core is a **standalone product**, and the
control plane is a *client* of it. It reaches the core through four published, versioned interfaces and nothing else, exactly as a third party would. There is no `ee/`
directory and no privileged call. `tests/test_open_core_boundary.py` fails the build if that changes.

| Interface | Direction | Version | Document | Code |
|---|---|---|---|---|
| Policy bundle | control plane -> enforcement point | 1.0 | [policy-bundle.md](policy-bundle.md) | `panel_firewall.interfaces.policy_bundle`, `panel_firewall.firewall.bundle` |
| Receipt and checkpoint stream | enforcement point -> out (read-only) | 1.0 | [receipt-stream.md](receipt-stream.md) | `panel_firewall.interfaces.receipt_stream` |
| Approval-hold API | human decision -> enforcement point | 1.0 | [approval-hold.md](approval-hold.md) | `panel_firewall.interfaces.approval_hold` |
| Rollback-plan API | request -> plan -> confirmed execution | 1.0 | [rollback-plan.md](rollback-plan.md) | `panel_firewall.interfaces.rollback_plan` |

## The hard rule: the control plane is never in the decision path

```
                 control plane (optional, paid)                 enforcement point (open core, in YOUR infrastructure)
                 ------------------------------                 -----------------------------------------------------
  author policy ──▶ sign bundle ──────── bundle ───────────────▶ validate ▶ last-good store ──▶ decide LOCALLY (Firewall.handle)
  hosted inbox  ◀───────────────── hold records ◀──────────────  receipts, holds, checkpoints written LOCALLY first
  human decides ──▶ signed decision ───── decision ────────────▶ bound to the action hash, checked, then consent is recorded
```

* **Decisions are made locally**, against a signed bundle the enforcement point already holds. `Firewall.handle` never calls the network and never imports the control-plane client.
* **The last good bundle keeps being enforced** when the control plane is unreachable, slow, wrong or gone. A bundle may carry a *lease*; a lapsed lease is reported as `stale`
  and changes nothing about any decision. Nothing about the control plane being away loosens, tightens or stops enforcement.
* **Evidence is written locally first.** The stream is read-only and resumable; losing the control plane loses a dashboard, never a record.
* **A bad bundle is rejected, never crashes the point, and never replaces the last good one** (signed, strictly validated, progressively rolled out, auto-demoted if it crashes evaluation).
* **A decision from a human reaches the engine only as a recorded approval bound to the hash of the exact action**, so it cannot be replayed against a different action.

## Compatibility
Each interface is versioned `MAJOR.MINOR`. A minor version may add optional fields and new record kinds; consumers MUST ignore what they do not know. Anything that removes,
renames or re-types a field, or changes what a decision means, is a major version and is served alongside the previous one for at least one release. The receipt and record
formats these interfaces carry have their own frozen versions: [`../SPEC.md`](../SPEC.md), [`../SCHEMA.md`](../SCHEMA.md).
