# Interface 2: receipt and checkpoint stream, version 1.0

Read-only evidence, oldest first, resumable. `ReceiptStream.read(after_seq, limit)` returns `{"records": [...], "next_seq": n}`; pass `next_seq` back to continue.

```json
{"type": "panel.receipt-stream", "version": 1, "seq": 412, "kind": "receipt", "receipt": { ...13 signed fields... }, "detail": { ...action record, spec/SCHEMA.md... }}
{"type": "panel.receipt-stream", "version": 1, "seq": 413, "kind": "hold", "event": "held", "ts": 1.7e9, "tool": "payments.refund", "action_sha": "<sha256>", "approval_id": "ab12cd34ef", "reasons": ["..."]}
```
`kind: hold` records carry the consent lifecycle (`held`, `approved`, `denied`) and never the arguments or the identity of who decided. `checkpoint()` returns the signed `{count, head}` of spec/SCHEMA.md section 6.
A consumer verifies receipts with the published standalone verifier (`spec/panel_verify.py`) and does not need to trust the transport. Consumers MUST ignore unknown `kind` values and unknown fields.
