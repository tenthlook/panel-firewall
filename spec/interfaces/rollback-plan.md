# Interface 4: rollback-plan API, version 1.0

* `plan(transaction_id) -> {"type": "panel.rollback-plan", "version": 1, "transaction_id", "steps": [...], "undoable": n, "no_inverse": n}`: read-only. Each step is
  `{index, original_tool, classification: "reversible"|"compensatable"|"irreversible", compensating: {tool, args}|null, warning}`.
  **`compensating: null` with a warning means no true inverse exists** (an email that was sent, a webhook that fired). Such a step is listed for manual remediation and is never executed. Steps come out newest first.
* `execute(transaction_id, confirmed, approve?)`: runs only the undoable steps, each through the normal enforcement path (policy, holds, signed receipts), and refuses without `confirmed=True`, in shadow or dry-run mode,
  or if a rollback of that transaction already started. The whole plan, including the no-inverse steps, is covered by one signed receipt.
Panel never infers an inverse it was not told: classification and the compensating mapping come from the policy's `rollback:` block, and a missing state capture is reported, not guessed.
