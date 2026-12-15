# Panel Action Record Schema, version 1.2.0

Status: **frozen** for major version 1 (1.1.0 added `enforcement`; 1.2.0 added `invariants_sha256`; see Version history). Licence: CC BY 4.0. Companion to [SPEC.md](SPEC.md) (the receipt, chain and checkpoint bytes).

The **action record** is the JSON object stored beside every receipt (SPEC.md calls it the *detail record*). The receipt's `trace_sha256` commits to it.
The same record is four things at once: the contract between the open core and anything that consumes it, the evidence an auditor archives, the input
a rollback plan is computed from, and (if it is ever used) a dataset. That is why it is frozen and versioned here: once a customer has archived
records, changing what a field means or how it is hashed silently invalidates evidence they already hold.

Machine-readable form: [`detail.schema.json`](detail.schema.json) (record), [`receipt.schema.json`](receipt.schema.json), [`checkpoint.schema.json`](checkpoint.schema.json).
The frozen field inventory and its history: [`schema.history.json`](schema.history.json), enforced by `tests/test_schema_freeze.py`.

## 1. Version field

Every record carries `schema_version`, a `MAJOR.MINOR.PATCH` string (this document: `"1.2.0"`). It is inside the hashed record, so it cannot be changed
without breaking `trace_sha256`. A record with no `schema_version` was written before this document existed and MUST be read as `1.0.0` with
`action_canon = "panel-json-1"` (the two are the same thing).

Three version numbers exist and move independently:

| What | Where | Today | Governs |
|---|---|---|---|
| Receipt format | `version` in the receipt | `1` | the 13 signed fields, signature, chain, checkpoint (SPEC.md) |
| Action-record schema | `schema_version` in the record | `1.2.0` | this document |
| Spec document | header of SPEC.md | `1.0.0` | wording |

## 2. Action canonicalization

`receipt.artifact_sha256` identifies **what the agent asked for**, independent of who asked or when:

```
artifact_sha256 = SHA-256( UTF-8( panel-json-1( {"tool": <tool>, "args": <args>} ) ) )   lowercase hex
```

`panel-json-1` (recorded in the record as `action_canon`) is exactly: JSON text with object keys sorted by Unicode **code point**, no whitespace
(`,` and `:` only), strings as JSON with non-ASCII characters written as UTF-8 (not `\u`-escaped), `NaN`/`Infinity` forbidden. Numbers are written by
the producing language's shortest round-trip form; in the reference implementation (Python) that means `40` stays `40`, `40.0` is `40.0` and `1e16` is
`1e+16`. `tool` is the tool name as the policy knows it (after any gateway renaming); `args` is the argument object as received.

**Known limit, stated so nobody finds it later:** `panel-json-1` differs from RFC 8785 (JCS) in two places: non-integer-valued or very large numbers
(`40.0`, `1e16`) and keys that mix astral-plane characters with U+E000..U+FFFF. For arguments made of strings, booleans, null and integers (which is what money
amounts in minor units, ids and enums are), the two agree byte for byte. An independent implementation that must reproduce `artifact_sha256` for floats or
exotic keys needs the reference vectors in [`vectors/action_canon.json`](vectors/action_canon.json), which pin the exact bytes. `trace_sha256`, by contrast, uses full
RFC 8785 (SPEC.md section 7). Moving `artifact_sha256` to JCS would change existing hashes, so it is a MAJOR change and would be announced by a new
`action_canon` value (`jcs-1`), never by silently changing `panel-json-1`.

Idempotency keys are separate: `idempotency_key` is the caller's explicit key (`k:` prefix) or `a:` + the first 40 hex of SHA-256 over canonical
`{c: conversation, tool, args}`. It is a deduplication handle, not an identity.

## 3. Actor and delegation identity

Which agent acted, for which human, under what authority. All optional; when present they are an object `actor`:

| Field | Meaning |
|---|---|
| `agent_id` | the acting agent or service (a stable name, not a model name) |
| `on_behalf_of` | the human (or team) the agent is acting for: the delegating principal |
| `authority` | what grants the delegation: a role, ticket, grant id or policy name |
| `session_id` | the agent run or conversation |
| `attested` | boolean. `true` only if something other than the caller vouched for the above (a signed token, an IdP assertion). **Panel 1.0 always writes `false`.** |

The producer copies only these keys, as strings of at most 256 characters, into the record. Over MCP the caller supplies them in `_meta["panel/actor"]`.
Until `attested` is `true` the actor is evidence of what the caller *said*, never authority: Panel never reads it to allow, hold or deny anything, and
a receipt MUST NOT be described as proving who acted when `attested` is `false`. `approved_by` (already in the record) is the human who approved a held
action, recorded by the out-of-band approval channel.

## 4. Before/after state references

`before_state` and `after_state` are JSON objects captured around the call, inline in the record (`{}` when not captured). When present `captured_at`
(Unix seconds) is the **valid time** of the capture. Their content is connector-defined; the schema fixes only that they are objects and that they are hashed with the rest of the record.

Large states may later live elsewhere. The names `before_state_ref` and `after_state_ref` are **reserved** for that: an object `{sha256, uri}` where
`sha256` is the JCS hash of the stored state. Version 1.0 never writes them; a verifier that sees one treats the referenced state as unavailable, not as empty.

## 5. Policy-version pointer

`policy_version` is the policy author's label (not trusted for reconstruction). `policy` is the exact pointer into the bi-temporal store:

```
policy: { sha256, version, valid_from, recorded_at }
```

`sha256` equals the receipt's signed `policy_sha256`. `valid_from` is **valid time** (Unix seconds: when that policy came into force in the world) and
`recorded_at` is **transaction time** (when the ledger learned of it). "What did the policy say at 14:02 last Tuesday, as we knew it then" is the record
with the greatest `valid_from <= T` among those with `recorded_at <= K`. A correction is a new row with the same `valid_from` and a later `recorded_at`; rows are never edited.

## 6. Chain and checkpoint format

Defined once, in SPEC.md sections 4 to 6, and frozen by this document as part of schema 1.0.0: `receipt_hash` is SHA-256 of the integer-only canonical JSON of the whole
receipt including its signature; the first receipt points at 64 zeros; a checkpoint is `{type: "panel.chain-checkpoint", version: 1, count, head, created, pubkey, signature}`.

## 7. The record

Written by 1.0.0, in order of appearance in `detail.schema.json`:

`schema_version`, `action_canon` (required) - `tool`, `action{tool,args}`, `conversation_id`, `idempotency_key`, `policy_version`, `policy{...}`, `outcome`, `result_id`,
`approved_by`, `timestamp` (Unix seconds, valid time of the decision), `transaction_id`, `before_state`, `after_state`, `actor`, `enforcement`, `invariants_sha256`.

`enforcement` (1.1.0) is `{status: "unenforced", reason}` and is written **only** when Panel could not decide (an internal error) and the tool's rule says `fail_posture: open`, which is accepted only for read-only tools: the call ran, no decision was made, and this field is how an auditor finds every such call. Its absence means the call was decided under the policy.

`invariants_sha256` (1.2.0) is the SHA-256 of the RFC 8785 canonical JSON of the **effective invariant set**: every limit and default the engine applied to this decision,
including defaults the policy file does not state (default taint fields and send tools, the SQL guard's built-in statement allow-list, the default circuit-breaker and
transaction window). `policy.sha256` already names the policy file; this names what the engine added to it, so a release that changes a built-in default is visible in
the receipts. It is a 64-character lowercase hex string; its absence means the record was written before 1.2.0. Reproduce it with
`python -m panel_firewall.firewall.invariants policy.yaml`. The verifier does not need to understand it: it is inside the hashed record, so it cannot be changed after signing.

Reserved, not written yet: `before_state_ref`, `after_state_ref`, `extensions`.

### Reserved space
* `extensions`: an object for additions that are not Panel's. Keys MUST be namespaced (reverse-DNS such as `org.example.ticket`, or `x-` prefixed). Panel never reads it.
* `*_ref` suffix: reserved for pointers to data stored outside the record.
* Names beginning `_`: reserved for the writer's own use; never meaningful to a verifier.
* Any other new top-level name belongs to Panel and is introduced only by a MINOR version.

## 8. Compatibility policy

**MINOR (1.x), backward compatible.** Allowed: adding an optional field (including filling a reserved name); adding a new value to an open string
field (`outcome`, a new `extensions` key); making a previously unconstrained field stricter only where no existing record violated it. A reader of 1.0 MUST
keep working on 1.x records: it ignores keys it does not know, and the hash still verifies because the hash covers every key.

**MAJOR (2.0), required for any of:** removing or renaming a field; changing a field's type, unit or meaning; making an optional field required; changing how
`artifact_sha256`, `trace_sha256`, `receipt_hash` or a signature is computed (including a new `action_canon`); changing the chain or checkpoint rules.

**PATCH (1.0.x):** wording and examples in this document only. A patch never changes the field inventory.

**How a verifier treats a record from a newer version.**
1. Same MAJOR, newer MINOR: verify fully (signature, chain, `trace_sha256`); unknown fields are ignored but hashed; report a note naming the version. Result is **valid**.
2. Newer MAJOR: verify the signature, chain and checkpoint (those are governed by the receipt `version`, not this one), but do **not** interpret the record and do **not**
   report the log as valid. Report **unsupported-version** and exit with a code distinct from both "valid" and "broken" (`panel_verify.py`: exit 3).
3. A missing `schema_version` is `1.0.0`. An unparseable one is treated as an unsupported major.
4. A record is never "upgraded" in place: archived records are immutable. Migration produces a new export in the newer shape; the original stays verifiable forever.

**Obligation on this project.** The verifier for major N keeps verifying every record written under major N, and every older major for as long as the project has existed (no
end-of-life for evidence). A major bump ships with the previous verifier's test vectors still passing.

## Version history
* **1.2.0** - added optional `invariants_sha256` (hash of the effective invariant set). No existing field changed; every 1.1.0 and 1.0.0 record is a valid 1.2.0 record.
* **1.1.0** - added optional `enforcement` (unenforced fail-open reads). No existing field changed; every 1.0.0 record is a valid 1.1.0 record.
* **1.0.0** - first frozen release.

## 9. Enforcement in the repository

`spec/schema.history.json` lists, per released schema version, the exact field set of the record, the receipt and the checkpoint. `tests/test_schema_freeze.py`:
* builds real records (every optional part present) and fails if the fields it emits are not exactly the current entry's fields;
* fails if a new entry removes or renames a field without a MAJOR bump, or changes fields without any bump;
* fails if `SCHEMA_VERSION`, the first line of this document and the last history entry disagree;
* fails if the `action_canon` vectors no longer reproduce.
Adding a field therefore takes a visible, reviewed change to the history file, the version constant and this document, in the same commit.
