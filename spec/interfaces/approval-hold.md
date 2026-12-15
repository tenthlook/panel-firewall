# Interface 3: approval-hold API, version 1.0

How a human's decision reaches a held action.

* `list() -> [{approval_id, tool, args, reasons, action_sha, ts, conversation_id}]`: what is waiting.
* `decide(approval_id, decision: "approve"|"deny", decided_by, action_sha, reason?, proof?) -> (ok, message)`: **`action_sha` is required and must equal the held action's hash**, or the call is refused ("bound to a different action").
  The decision is recorded once (a second decision on the same hold is refused). `proof` is the transport's evidence, stored in the ledger; for a signed remote decision it includes a single-use nonce that can never be reused.
* `frozen() -> dict|None`, `unfreeze(decided_by, proof?) -> (ok, message)`: the circuit breaker, bound to the exact freeze.

What it guarantees: consent can only be granted through this interface or the local CLI/UI; the agent's own arguments never grant it; and because the enforcement point re-checks the exact call when the agent retries
(`approved_for(key, action_sha)`), an approval for one action cannot be replayed against another. Approve and deny are the same call with the same shape; denying is never harder than approving.
