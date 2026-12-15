# Engine plan: what already exists, and what each stage adds

Written before any stage was built (Stage 0). It is a map of the code as it stood at commit `7acc7fd`, so each stage extends what is there and does not replace it. File references are to `panel_firewall/firewall/`.

## Stage 0 inventory

### 1. Cumulative spend ledger (shipped; its concurrency semantics are not touched by any stage)
- **What it is.** `tx_accumulators` (`ledger.py`): exact running aggregates (`n`, `sum`, `min`, `max`, `bad`, stored as Decimal text) per `(txid, field)`, folded in **in the same SQLite write** as the step (`Ledger.append_step`). `reservations` (`ledger.py`): a step's delta is taken in the **same `BEGIN IMMEDIATE` write as the check** (`Firewall._handle`, `led.exclusive()` + `led.reserve`), so concurrent callers each see every earlier admitted call. `max_total_amount`, `rate_limit`, `entity_velocity`, `max_total_outflow` and the `sum()/count()/min()/max()` expressions (`expr.py`) read it.
- **Evidence it works.** `usepanel demo --split` admits exactly 5 of 8 $40 refunds against a $200 hourly cap; the 24-thread and 6-process race tests pass.
- **Keyed by.** transaction id (`auto-...` ids are inferred from a shared service prefix or shared `*_id` values inside a 60 s window, so two unrelated services in one conversation get **different** transactions).
- **What it makes redundant in the plan.** The "cumulative ledger" item, entirely. Stage 2 (taint) is built on this table, not beside it. Because accumulators are keyed by transaction, taint is keyed by **conversation** (the trajectory), using the same table and the same write.

### 2. Ed25519 receipts, hash chain, signed checkpoints (shipped)
- `receipts.py`: every decision gets a signed receipt (Ed25519, via `tenthlook-core`), linked to the previous one (`prev`), with a trace hash over the RFC 8785 canonical detail. Checkpoints and `spec/panel_verify.py` verify offline.
- Schema is frozen and versioned: `schema.py` `SCHEMA_VERSION = "1.1.0"`, `spec/SCHEMA.md`, `spec/schema.history.json`, `tests/test_schema_freeze.py`.
- **Already carried per receipt:** `policy_sha256` (signed, in the core receipt) and `detail.policy = {sha256, version, valid_from, recorded_at}` (a pointer into the bi-temporal `policy_versions` table). So "which policy was active" is **already in every receipt**.
- **What it makes redundant.** Most of Stage 5. See "Stage 5" below: only what the policy hash does *not* cover is added.

### 3. Rollback plans, compensating transactions, before/after state capture (shipped Dec 1)
- `rollback.py` (planner: compensatable vs irreversible steps), `state_capture.py` plus connector `capture_state` / `capture_result`, `transactions.py` (cross-step verification, `invariants`, signed `panel.transaction` summary receipts). Rollback plan interface is public (`spec/interfaces/rollback-plan.md`).
- **What it makes redundant.** The "rollback" and "state capture" items. Stage 7 (the Stripe twin) **extends** state capture; it does not replace it.

### 4. Found while reading (not in the three items you named, but they change the plan)
| Plan item | What already exists | Consequence |
|---|---|---|
| Stage 1, SQL dry-runner | `sqlguard.py`: sqlglot AST analysis, blocks DELETE/UPDATE with no WHERE or an always-true WHERE, multi-statement, DDL, protected tables; counts affected rows with a read-only `SELECT COUNT(*)` of the same WHERE; `max_rows` / `consent_over_rows` rules; executor re-enforces the cap inside a transaction and installs a SQLite authorizer. `sqlglot==30.33.0` is already pinned. | **Stage 1 is mostly built.** The gaps are: (a) the refusal for a missing WHERE carries **no row estimate**; (b) there is **no fraction-of-table threshold**; (c) estimation needs a live database, with no schema-metadata path. Stage 1 adds only those three. |
| Stage 2, taint | `taint: untrusted` is an accepted rule key in `policy.py` but is **not used anywhere** (a stub). | Stage 2 is new. The stub is left alone; the new rule uses its own names. |
| Stage 3, counterexamples | Reasons are strings; some carry numbers (`cumulative 240 in 3600s would exceed 200`, `would affect 5 rows; the maximum is 3`), several do not (`DELETE without a WHERE clause is not allowed`, `rate limit...`). No structured field. | Stage 3 adds a structured `counterexample` next to the string, built from the numbers each check already computes. |
| Stage 4, simulate | `simulation.py`: offline scenarios against the real firewall with **a fresh ledger per scenario**, run by a human from the CLI. Not callable by an agent; not a copy of live state. | Stage 4 adds a copy-on-write fork of live accumulator state, callable as a tool. The scenario runner is kept. |
| Stage 5, model version | see above | one small addition, or none |
| "Proprietary boundary in LICENSE.md" | There is **no** root `LICENSE.md`. The root `LICENSE` is MIT for everything. `spec/LICENSE.md` says only per-connector inverse semantics are proprietary and that the engine is not covered by the spec licence. | No stage here is placed behind a boundary. Everything stays in the open repo under MIT, which is also what keeps the homepage claim true (anyone can run it). If you want some synthesis work private later, the boundary has to be written first. |

## Stage-by-stage scope (as built)
1. **SQL dry-runner.** `sql.schema` metadata (`{table: {rows, unique: [..]}}`) and `max_affected_fraction`. Estimate = live count when a database is configured, else the metadata bound. Refusal states the estimate and the table size.
2. **Taint.** Reads of sensitive fields are recorded in `tx_accumulators` under a conversation-scoped key, in the same write as the step; external sends are checked against it in the same `BEGIN IMMEDIATE` as every other cumulative check.
3. **Counterexamples.** Structured `counterexample` on every refusal path, string unchanged.
4. **`world.simulate(plan)`.** Fork the accumulator state in memory, replay, report, discard.
5. **Receipt version.** Only what the policy hash cannot see (built-in defaults).
6. **Schema ingestion.** Premise test first; may stop.
7. **Stripe twin.** In-memory, deterministic.

## Latency
Published: 1.15 ms p50 / 3.1 ms p95 (`handle`, 1,000 allowed calls, file-backed ledger, Apple M4, Python 3.11). Re-measured after every stage below.

## Stage 1 result (SQL dry-runner)
Built: `sql.schema` metadata, `max_affected_fraction`, estimates in every unbounded-write refusal (`sqlguard.py`); `tests/test_engine_sql_dryrun.py` (13 tests, including the gate). Suite: 1,112 passed, 7 skipped.
Latency (same machine, back to back; this machine's run-to-run noise is larger than the change): `handle` p50 1.64 ms (baseline) vs 1.19 ms; p95 3.94 vs 6.14 ms. SQLite `validate` p50 0.235 ms vs 0.238 ms, p95 0.93 vs 0.80 ms. The `handle` benchmark does not run an UPDATE/DELETE, so the only path that changed is the one in the `validate` row, and it did not move. The published 1.15 ms / 3.1 ms is unchanged.

## Stage 2 result (cross-step taint)
Built: `taint.py`; `taint:` policy key (opt in; absent = off); reads recorded in `tx_accumulators` under `taint:<conversation>` in the same write as the step (`Ledger.append_step(taint=...)`); the send check runs inside the same `BEGIN IMMEDIATE` as the other cumulative checks (external sends now take a reservation). `tests/test_engine_taint.py` (19 tests, incl. 12 concurrent sends after a read, all refused). Suite: 1,131 passed, 7 skipped.
Decisions: opt-in, because on-by-default would change the behaviour of every existing deployment and the published latency; trajectory = `conversation_id`; matching is on field **names**, not values.
Latency, measured as an A/B in one process (`eval/engine_overhead.py`: 3 rounds x 1,000 allowed calls, feature off vs on, alternating): taint on adds **+0.12 ms p50, +0.07 ms p95**. With the default policy (taint off) the path is unchanged, so the published 1.15 ms / 3.1 ms stands. Back-to-back runs of `eval/latency.py` on this machine drifted between 1.14 and 1.64 ms p50 with no code change, so run-to-run comparison of that script is not usable; use the A/B script.

## Stage 3 result (counterexample refusals)
Built: `counterexample.py` (a registry of 33 kinds, `cx()` that refuses an unregistered kind or a missing field, `explain()` that renders one sentence from an entry's own fields); `Verdict.counterexamples`; every refusal path in `policy.evaluate`, `sqlguard`, the engine (outflow, taint, breaker, idempotency, shadow replay, denial, in-flight, internal error, malformed call, no connector) and the Stripe, Shopify and MCP-upstream connectors emits one. The agent-facing message (`gateway.explain`) adds a "The numbers:" section and the structured list in `_meta`. `tests/test_engine_counterexamples.py` (35 tests) asserts on specific numbers or field names for each kind, including the plan's example: 165 already counted against a 200 cap, an 80 request, "Exceeds the cumulative cap by 45; maximum allowable for this action is 35", and a 35 request then succeeds. The last test fails if any registered kind has no test producing it.
**One deliberate constraint:** the signed `reasons` strings are unchanged. They are inside signed receipts, in the committed sample logs that `spec/verify` reproduces byte for byte, and in the homepage demo output ("cumulative 240 in 3600s would exceed 200"). Rewording them would break reproduction of published artifacts. The arithmetic is therefore in the structured entry and in the agent-facing sentence, not in the signed reason text. (Putting counterexamples inside the receipt is a schema change and goes with Stage 5's version bump if wanted.)
**Residual:** a refusal raised by the Shopify store-policy checker (its own violation strings) is wrapped as `connector_field` with field `(connector rule)` and the original text, because that checker returns prose, not numbers.
Suite: 1,166 passed, 7 skipped. Latency, Stage 2 vs Stage 3 commits interleaved, feature-off path, p50: 1.17 / 1.21 / 1.18 ms vs 1.16 / 1.18 / 1.17 ms (no change).

## Stage 4 result (`world.simulate`)
Built: `world.py` (`World.simulate`, `SimulatedConnector`), `Ledger.fork()` (a consistent in-memory snapshot via the SQLite backup API, which only reads the source), `Firewall.world`, and an agent-callable MCP tool `world_simulate` answered by the gateway itself (policy `world: {simulate: true}`; off by default because adding a tool changes every deployment's tool list, which an existing test pins). The plan runs through a second `Firewall` on the fork, i.e. the real decision path, not a re-implementation; connectors are wrapped so `execute` can never run; the circuit breaker is left out so one breach does not hide the next. `tests/test_engine_simulate.py` (25 tests).
Gate, as run: an eight-refund plan against a $200 cap reports step 6 (`cumulative_cap`, 240 against 200, excess 40, max allowable 0); the SHA-256 of the full ledger dump is identical before and after, and for a file-backed ledger the database file's bytes are identical too; no connector `execute` ran (a tripwire connector raises if it does); no receipt row was added to the live chain; and the real run afterwards still admits exactly 5 of 8. Taint is simulated too (a SELECT's columns are derived from the statement; other read steps may declare `returns`).
Cost, stated plainly: forking copies the whole ledger into memory, so `simulate` is O(ledger size). That is fine for a local ledger of the size this runs on today; a very large ledger would want a windowed fork, which is not built.
Suite: 1,190 passed, 7 skipped. The decision path is unchanged; interleaved A/B against the Stage 3 commit, feature-off p50: 1.14 / 1.13 / 1.16 ms (Stage 3) vs 1.15 / 1.17 / 1.17 ms (Stage 4).

## Stage 5 result (invariant-set hash in the receipt)
**What was already there, so what was added is small:** every receipt already carried the policy file's hash (`policy_sha256`, and `detail.policy.sha256` pointing into the bi-temporal store). What it could not show is what the engine applied that the policy file does not state: the default taint fields and send tools, the SQL guard's built-in statement allow-list, the default circuit-breaker, the transaction window. A release can change those with the policy file unchanged. So the one added field is `invariants_sha256`: the SHA-256 of the RFC 8785 canonical JSON of the **effective invariant set** (`invariants.effective(policy)`).
Through the schema process: `SCHEMA_VERSION` 1.2.0, `spec/SCHEMA.md` (record list, field description, version history), `spec/schema.history.json` (new entry), `spec/detail.schema.json`, verifier `SUPPORTED_RECORD_MINOR = 2`, `tests/test_schema_freeze.py` passing against the new inventory. MINOR bump, backward compatible: 1.0 and 1.1 records stay valid and the new field is absent from them.
The committed sample logs under `spec/verify/` were regenerated (their receipts now carry the field); only the head hash line of `EXPECTED_OUTPUT.txt` changed, and the tampered and truncated outputs are identical. **The verify kit published on usepanel.dev is a separate copy and was not touched**, so the live "3 of 3" still reflects the released kit; replace it with this one only when this version is released.
`tests/test_engine_invariants_hash.py` (16 tests): every receipt kind carries it; deterministic; any change to an effective invariant changes it; a changed built-in default changes it while `policy.sha256` does not (the reason for the field); the CLI `python -m panel_firewall.firewall.invariants policy.yaml` reproduces the receipt's value; editing it after signing breaks verification; pre-1.2 records still verify. Suite: 1,206 passed, 7 skipped.
Latency, 5 interleaved pairs vs the Stage 4 commit, feature-off p50: 1.13 / 1.24 / 1.15 / 1.15 / 1.24 ms (Stage 4, median 1.15) vs 1.18 / 1.19 / 1.19 / 1.24 / 1.43 ms (Stage 5, median 1.19). About +0.04 ms p50, within this machine's noise; the hash is computed once per policy object, not per call.
