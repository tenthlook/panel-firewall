# Agent Operations Assurance

Panel's assurance layer reuses the existing policy engine, append-only ledger,
consent gate, idempotency checks, circuit breaker, and Ed25519 receipt chain.

## Capture state

Set `capture_state: true` in policy YAML, or pass `--capture-state` to `proxy` or
`serve`. Shadow mode enables capture by default; enforcement defaults to disabled
unless configured. `--no-capture-state` explicitly disables it.

The signed receipt's trace-bound detail contains `before_state` and `after_state`.
The former stores a detached copy of the full arguments and connector context;
the latter stores the full `Result` and connector context. Blocked calls have
empty snapshots. Calls waiting for approval have a signed before snapshot;
approved execution captures fresh state immediately before execution. Failed
executions also receive captured, signed evidence when capture is enabled.

Connectors may implement `capture_state(tool_name, args)` and
`capture_result(tool_name, response)`, returning JSON dictionaries. A reversible
connector supplies `{"state": {"field": "previous value"}}` before execution.
Arguments alone do not establish previous system state. Optional `preconditions`
in before context are checked against final `state` context at transaction end.
State capture is recorded evidence, not independent verification of a connector.

## Transactions

```python
panel.begin_transaction(
    "refund-order-123",
    expected_steps=["get_order", "check_policy", "issue_refund"],
)
# panel.handle(Action(...)) for each step
transaction = panel.end_transaction("refund-order-123")
```

Here `panel` is a `Firewall` instance. Explicit boundaries use a context variable,
so independent worker contexts do not share a boundary. IDs are durable and may
not be reused. Receipts include the transaction ID in the signed detail.
Without explicit boundaries, calls in the same session group by shared business
identifiers, shared service prefix, or configured related services:

```yaml
capture_state: true
transactions:
  window_seconds: 60
  related_services:
    - [orders, payments, support]
```

`panel.transaction(id)` reconstructs state from the ledger, including after a
restart. An unclosed transaction is reported as partial. End verification checks
expected steps, duplicate executed tool/argument pairs, observed amounts and
currencies for the same business entity, and connector-declared preconditions.
MCP structured responses and JSON text responses are supported. Verification is
bounded to observed fields; it cannot infer arbitrary business invariants or
missing workflow requirements. Pass `expected_steps` for completeness checks.
Multi-step transactions without snapshots are partial rather than certified.
Transaction summaries are signed receipts. Approval retries resolve the held
attempt rather than permanently leaving an approved transaction partial.

## Rollback

```yaml
rollback:
  reversible: [update_record, change_setting]
  compensatable:
    send_payment:
      tool: refund
      args:
        payment_id: $after.response.result_id
        amount: $before.args.amount
    create_record:
      tool: delete_record
      args:
        id: $after.response.result_id
  irreversible: [send_email, send_sms]
```

Lists are supported for all classifications. Compensatable list defaults map
`send_payment` to `refund` and `create_record` to `delete_record`, preserving a
service prefix. Explicit mappings are preferable when tool schemas differ.
Templates resolve `$before` and `$after` paths through the captured snapshots.
Unclassified tools, unavailable state, and missing reverse mappings produce
warnings and are skipped. Reversible list entries require connector prior state.

```sh
usepanel rollback refund-order-123 --policy panel-policy.yaml --key /outside/repo/key
```

The command displays its plan, then requires a PIN if configured or an explicit
`yes`. It supports native and policy-configured upstream MCP connectors.
Compensations pass through the existing enforced policy and approval gate;
blocked compensation halts the plan. Every execution captures state and receives
a signed receipt. A signed plan and summary link the new transaction to the
original. Irreversible/skipped steps leave it partial. Repeat rollback is refused
once one has started; inspect partial receipts before manual recovery.

## Discover policies

```sh
usepanel discover refunds.md extra-rules.csv --policy panel-policy.yaml --key /outside/repo/key
# panel-policy.discovered.yaml + .receipt.json
```

Supported input: UTF-8 `.txt`, `.md`, `.csv`, and text-bearing `.pdf` (install
`panel-firewall[discovery]` for `pypdf`; OCR is not performed). PDF line numbers
refer to extracted text lines across pages. Rules recognize monetary approval
thresholds and caps, day/hour limits, manager/admin/supervisor restrictions,
required delivered/completed/paid/shipped status, and unconditional approval.
An explicit backticked tool name overrides the refund/payment/transfer mapping.

Extraction uses regex and heuristics, never an LLM. Unrecognized statements are
included in the signed report for review. Source filenames and lines are YAML
comments. Conflicting rules include both provenances; contradictions produce
exit status 1. The generated policy is a separate, unreviewed draft. Conditions
require their input fields, so missing context fails closed. Exact YAML bytes,
source hashes, extraction results, and conflicts are signed.

```sh
usepanel verify-receipt panel-policy.discovered.yaml.receipt.json \
  --pubkey /outside/repo/key.pub --artifact-file panel-policy.discovered.yaml
```

## Simulate

```sh
usepanel simulate scenarios.yaml --policy panel-policy.yaml --key /outside/repo/key
usepanel simulate --generate 20 --policy panel-policy.yaml --key /outside/repo/key
```

Each scenario has `name`, `steps` (`tool`, `args`, optional `mock_response`), and
`expected_outcome` (`allow`, `block`, `needs_consent`). Optional `facts` supplies
mock row counts or connector facts; `mock_error` models execution failure.
Simulation constructs no live/native connector and contacts no upstream server.
It runs the real enforcement engine, ledger, and transaction verification with
isolated ledgers. Existing SQL/path guards also run, using mock SQL row counts.
Shadow policies use their intended enforcement mode. Every step is evaluated;
the most restrictive decision determines the scenario's outcome.

Generation emits deterministic boundary cases for monetary/row thresholds,
conditions, required fields, protected resources, rate and cumulative limits,
entity and duplicate guards, SQL restrictions, and path roots. Count limits can
truncate coverage; the file reports coverage and generation notes. Interacting
rules may invalidate a single-control expectation, surfacing a failed scenario
for review. Complex regex witnesses and unusually large stateful limits require
manual scenarios. Generated scenarios and results are signed.

Results report total/passed/failed, expected versus actual outcomes, triggering
reasons, and signed step evidence. Exit status is 1 for a mismatch. These are
measured scenario results, not AgentDojo benchmark claims.
