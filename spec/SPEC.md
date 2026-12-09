# Panel Receipt Log Format, version 1.0.0

Status: stable for `receipt.version = 1`. Licence: CC BY 4.0. Reference verifier: `panel_verify.py` (standard library only).

A Panel **receipt** is one signed statement that a named checker, holding a policy with a given hash, reached a verdict on an artifact with a
given hash. A **log** is an ordered list of receipts in which each one commits to the one before it. This document defines the bytes, so any tool can
produce or verify them without Panel. What a receipt proves: who signed what, that it was not altered, and (with the chain and a checkpoint)
that nothing was removed. It does **not** prove the action was safe or that the policy was a good one.

## 1. Versioning
`version` is an integer inside each receipt (currently `1`). A verifier MUST reject versions it does not know. Backwards-compatible additions
(new optional detail keys, new `verdict` values) bump this document's minor number; anything that changes the signed bytes bumps `version`.

## 2. Receipt
A JSON object with exactly the 13 fields in `receipt.schema.json`; unknown or missing fields make it invalid. Hashes are 64 lowercase hex characters.
`timestamp_utc` is ISO-8601 UTC ending in `Z`.

## 3. Canonical JSON
Every hash and signature is over this encoding: UTF-8; object keys sorted by their UTF-16 code units; no whitespace; strings as JSON (no ASCII
escaping of non-ASCII); `null`, `true`, `false`; integers in decimal with magnitude <= 2^53-1; **floats are forbidden** (use integers or strings).

## 4. Signature scheme
Ed25519 (RFC 8032). `pubkey` and `signature` are standard Base64 of the raw 32-byte key and 64-byte signature.
The signed message is the canonical JSON of the receipt with the `signature` member removed. A receipt with no pinned key only proves it was not
altered since *some* key signed it; verifiers SHOULD pin the expected `pubkey` (distributed out of band).

## 5. Chaining
`receipt_hash(r)` = lowercase hex SHA-256 of the canonical JSON of the whole receipt, **signature included**.
* The first receipt of a log has `prev_receipt_sha256 = GENESIS`, 64 zeros.
* Every later receipt has `prev_receipt_sha256 = receipt_hash(previous receipt)`.
A log is valid iff every receipt is well-formed, its signature verifies, and every link matches. Deleting, editing, inserting or reordering any receipt that
is followed by another one breaks a link. The verifier reports the **0-based index of the first receipt that fails** and why.

Writers MUST serialise appends per log (Panel: one SQLite `BEGIN IMMEDIATE` that reads the head and inserts the next receipt), so concurrent writers
cannot fork the chain. A fork is detectable: two receipts with the same `prev_receipt_sha256`.

## 6. Checkpoints (completeness)
Deleting the newest receipts leaves a valid shorter chain. A **checkpoint** (`checkpoint.schema.json`) is `{type:"panel.chain-checkpoint", version:1,
count, head, created, pubkey}` plus an Ed25519 `signature` over the canonical JSON of the other fields. `head` = `receipt_hash` of the `count`-th
receipt (GENESIS when `count` is 0). A log is complete relative to a checkpoint iff it has at least `count` receipts and its `count`-th receipt hashes to
`head`. Store checkpoints where the log's host cannot edit them.

## 7. Detail records and `trace_sha256`
`trace_sha256` is the SHA-256 (lowercase hex) of a **detail record** (`detail.schema.json`) kept beside the receipt: the action and arguments, outcome,
approver, optional before/after state captures. The hash input is the detail record encoded with **RFC 8785 JSON Canonicalization Scheme (JCS)**, UTF-8.
JCS is language-independent: keys sorted by UTF-16 code units, no whitespace, ECMAScript string escaping, and numbers as ECMAScript Number-to-String
(shortest round-trip digits; `5.0` is `5`; exponent form outside 1e-6 <= |x| < 1e21). Integers must be exactly representable (|n| <= 2^53). NaN and
Infinity are forbidden. Ready-made JCS libraries exist for Go, Rust, Java and others; `vectors/jcs_node.mjs` is an independent Node implementation and
`vectors/jcs_values.json` + `vectors/jcs_expected.txt` pin the expected output for the hard cases. The reference tests recompute the `trace_sha256`
values of a real log in Node and require them to match. (Logs written by Panel releases before 1.0.0 hashed Python's `json.dumps` output instead;
the Panel verifier accepts either, the standalone verifier and this spec only JCS.)

Receipt signatures and chains (sections 3-6) use the simpler integer-only canonical JSON of section 3 and involve no floats at all.

## 8. Policy version reference
The receipt's signed `policy_sha256` is the SHA-256 of the exact policy text in force at decision time, never "the current policy". The detail record's
`policy` object adds `{sha256, version, valid_from, recorded_at}`, where `valid_from` is **valid time** (when that policy was in force in the real world)
and `recorded_at` is **transaction time** (when the log's ledger recorded it), both Unix seconds. An auditor reconstructs the policy a decision was made
under by looking up `policy_sha256`, and the policy in force at any past instant by `valid_from` / `recorded_at`. Policy texts are distributed with the
ledger; their storage format is outside this specification.

## 9. Exchange format
A log is a JSON array of receipts, oldest first. Details, when exported, are a parallel JSON array. `usepanel export-receipts --out log.json
--details-out details.json` writes both.

## 10. Verification procedure (normative summary)
For each receipt `i` from 0: (1) shape valid; (2) if a key is pinned, `pubkey` equals it; (3) Ed25519 signature verifies over the section-4 message;
(4) `prev_receipt_sha256` equals GENESIS (i = 0) or the hash of receipt i-1; (5) optionally, `sha256(detail[i]) == trace_sha256`. Then, if a checkpoint is
given, section 6. Report the first failure's index.

## 11. Scope
This format is open so other tools can read it. It says nothing about how a Panel engine decides. Two things are deliberately separate:
* **The rollback planner is open.** Panel's planner, which turns captured state into a compensating-transaction plan, is published source, so a plan can be
  inspected and its reasoning audited. This specification does not define it; it only defines the receipts a plan's steps produce.
* **Connector inverse semantics are proprietary.** Knowing what actually reverses a given operation in a given system (a Stripe refund, a cascading delete,
  a ledger journal entry) and which operations have no true inverse is per-integration knowledge that is not part of this specification or its licence.
