#!/usr/bin/env python3
"""Standalone verifier for Panel receipt logs (spec v1.0.0). Python 3.9+, standard library only: no Panel, no third-party crypto.

  python3 panel_verify.py LOG.json [--pubkey BASE64] [--checkpoint CP.json] [--details DETAILS.json] [--json]

LOG.json is a JSON array of receipts, oldest first. Exit 0 = valid, 1 = broken (the first break and why are printed), 2 = unreadable input, 3 = intact but written under a record-schema MAJOR version this verifier does not read.
Ed25519 verification is implemented below from RFC 8032 (slow, ~10 ms per signature, and not constant-time: it handles only public data).
MIT licensed, same as the rest of the reference implementation. The format itself is specified in SPEC.md (CC BY 4.0).
"""
import base64
import hashlib
import json
import re
import sys

GENESIS = "0" * 64
FIELDS = ("version", "receipt_id", "timestamp_utc", "subject_type", "artifact_sha256", "policy_sha256", "checker", "verdict", "reasons",
          "trace_sha256", "prev_receipt_sha256", "pubkey", "signature")
SUBJECT_TYPES = ("mcp_tool_call", "git_diff", "sql_query")
VERDICTS = ("ALLOWED", "BLOCKED", "NEEDS_CONSENT", "Z3_VERIFIED", "Z3_COUNTEREXAMPLE", "NOT_CHECKABLE")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TS = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$")
MAX_SAFE_INT = 2 ** 53 - 1
SUPPORTED_RECORD_MAJOR, SUPPORTED_RECORD_MINOR = 1, 2     # the action-record schema (SCHEMA.md) this verifier understands


# ---- canonical JSON (SPEC.md section 3): sorted keys (UTF-16 code units), no whitespace, no floats, UTF-8 ----------------------------------
def _utf16(s):
    return s.encode("utf-16-be")


def canonical(v):
    if v is None: return "null"
    if v is True: return "true"
    if v is False: return "false"
    if isinstance(v, int):
        if abs(v) > MAX_SAFE_INT: raise ValueError("integer outside the safe range")
        return str(v)
    if isinstance(v, float): raise TypeError("floats are not allowed in canonical JSON")
    if isinstance(v, str): return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (list, tuple)): return "[" + ",".join(canonical(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical(v[k]) for k in sorted(v, key=_utf16)) + "}"
    raise TypeError("cannot canonicalize " + type(v).__name__)


def cbytes(v): return canonical(v).encode("utf-8")


# ---- RFC 8785 JCS for detail records (SPEC.md section 7): the only place non-integer numbers appear ------------------------------------------
def _jnum(v):
    import math
    from decimal import Decimal
    if isinstance(v, bool): raise TypeError("bool")
    if isinstance(v, int):
        if abs(v) > 2 ** 53: raise ValueError("integer outside the exactly representable range")
        v = float(v)
    if not math.isfinite(v): raise ValueError("NaN/Infinity")
    if v == 0: return "0"
    t = Decimal(repr(abs(v))).normalize().as_tuple()
    d = "".join(map(str, t.digits)); k = len(d); n = t.exponent + k
    if k <= n <= 21: s = d + "0" * (n - k)
    elif 0 < n <= 21: s = d[:n] + "." + d[n:]
    elif -6 < n <= 0: s = "0." + "0" * (-n) + d
    else:
        e = n - 1
        s = d[0] + ("." + d[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return ("-" if v < 0 else "") + s


def _jstr(s):
    esc = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    return '"' + "".join(esc[c] if c in esc else "\\u%04x" % ord(c) if ord(c) < 0x20 else c for c in s) + '"'


def jcs(v):
    if v is None: return "null"
    if v is True: return "true"
    if v is False: return "false"
    if isinstance(v, (int, float)): return _jnum(v)
    if isinstance(v, str): return _jstr(v)
    if isinstance(v, (list, tuple)): return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict): return "{" + ",".join(_jstr(k) + ":" + jcs(v[k]) for k in sorted(v, key=_utf16)) + "}"
    raise TypeError("cannot canonicalize " + type(v).__name__)
def sha256(b): return hashlib.sha256(b).hexdigest()
def receipt_hash(r): return sha256(cbytes(r))                      # whole receipt, signature included


# ---- Ed25519 verify (RFC 8032 5.1.7) ---------------------------------------------------------------------------------------------------
_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y, sign):
    if y >= _P: return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0: return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0: x = x * _I % _P
    if (x * x - x2) % _P != 0: return None
    return _P - x if (x & 1) != sign else x


_BY = 4 * pow(5, _P - 2, _P) % _P
_B = (_recover_x(_BY, 0), _BY, 1, 0)
_B = (_B[0], _B[1], 1, _B[0] * _B[1] % _P)


def _add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % _P; B = (a[1] + a[0]) * (b[1] + b[0]) % _P
    C = 2 * a[3] * b[3] * _D % _P; D = 2 * a[2] * b[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s:
        if s & 1: q = _add(q, pt)
        pt = _add(pt, pt); s >>= 1
    return q


def _eq(a, b): return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _decode(s):
    if len(s) != 32: return None
    y = int.from_bytes(s, "little"); sign = y >> 255; y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def ed25519_verify(pub, sig, msg):
    if len(pub) != 32 or len(sig) != 64: return False
    A, R = _decode(pub), _decode(sig[:32])
    if A is None or R is None: return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _Q: return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _Q
    return _eq(_mul(s, _B), _add(R, _mul(h, A)))


def verify_b64(pub_b64, sig_b64, msg):
    try: return ed25519_verify(base64.b64decode(pub_b64, validate=True), base64.b64decode(sig_b64, validate=True), msg)
    except ValueError: return False


# ---- receipt shape and signature (SPEC.md section 4) -----------------------------------------------------------------------------------
def shape_problems(r):
    if not isinstance(r, dict): return ["receipt is not an object"]
    e = [f"unknown field {k!r}" for k in sorted(set(r) - set(FIELDS))] + [f"missing field {k!r}" for k in FIELDS if k not in r]
    if e: return e
    if r["version"] != 1: e.append(f"unsupported version {r['version']!r}")
    if not isinstance(r["receipt_id"], str) or not r["receipt_id"]: e.append("receipt_id must be a non-empty string")
    if not isinstance(r["timestamp_utc"], str) or not TS.match(r["timestamp_utc"]): e.append("timestamp_utc must be ISO-8601 UTC ending in Z")
    if r["subject_type"] not in SUBJECT_TYPES: e.append("subject_type not recognised")
    for k in ("artifact_sha256", "policy_sha256", "prev_receipt_sha256"):
        if not (isinstance(r[k], str) and HEX64.match(r[k])): e.append(f"{k} must be 64 lowercase hex characters")
    if r["trace_sha256"] is not None and not (isinstance(r["trace_sha256"], str) and HEX64.match(r["trace_sha256"])):
        e.append("trace_sha256 must be null or 64 lowercase hex characters")
    c = r["checker"]
    if not (isinstance(c, dict) and set(c) == {"name", "version"} and all(isinstance(v, str) and v for v in c.values())): e.append("checker must be {name, version}")
    if r["verdict"] not in VERDICTS: e.append("verdict not recognised")
    if not (isinstance(r["reasons"], list) and all(isinstance(x, str) for x in r["reasons"])): e.append("reasons must be a list of strings")
    for k in ("pubkey", "signature"):
        if not isinstance(r[k], str): e.append(f"{k} must be a string")
    return e


def verify_log(receipts, pub=None, checkpoint=None, details=None):
    """-> dict(valid, count, head, break_index, reason, errors, notes). break_index is the 0-based position of the first failing receipt."""
    errors, notes, prev = [], [], GENESIS
    first = None
    unsupported, newer_minor = [], set()

    def fail(i, msg):
        nonlocal first
        errors.append(f"receipt #{i + 1}: {msg}")
        if first is None: first = (i, msg)

    for i, r in enumerate(receipts):
        bad = shape_problems(r)
        if bad:
            for m in bad: fail(i, m)
            prev = ""
            continue
        if pub is not None and r["pubkey"] != pub: fail(i, "signed by a different key than the pinned one")
        elif not verify_b64(r["pubkey"], r["signature"], cbytes({k: v for k, v in r.items() if k != "signature"})):
            fail(i, "signature does not match the receipt (altered, or wrong key)")
        if r["prev_receipt_sha256"] != prev:
            fail(i, "previous-receipt hash does not match the receipt before it: a receipt was edited, deleted, inserted or reordered"
                 if i else "the first receipt must point at the genesis hash")
        if details is not None:
            if i >= len(details): fail(i, "no detail record supplied")
            elif r["trace_sha256"] != sha256(jcs(details[i]).encode("utf-8")):
                fail(i, "detail record does not match trace_sha256")
            else:       # SCHEMA.md section 7: a newer MAJOR is never certified; a newer MINOR is verified (hash covers every key) and noted
                try: maj, mnr = [int(x) for x in str(details[i].get("schema_version", "1.0.0")).split(".")[:2]]
                except (ValueError, AttributeError): maj, mnr = -1, 0
                if maj != SUPPORTED_RECORD_MAJOR: unsupported.append(i)
                elif mnr > SUPPORTED_RECORD_MINOR: newer_minor.add(f"{maj}.{mnr}")
        prev = receipt_hash(r)
    head = prev if receipts and prev else GENESIS
    if checkpoint is not None:
        try:
            body = {k: v for k, v in checkpoint.items() if k != "signature"}
            if body.get("type") != "panel.chain-checkpoint" or not isinstance(body.get("count"), int): raise ValueError("not a checkpoint")
            if pub is not None and body.get("pubkey") != pub: errors.append("checkpoint: signed by a different key than the pinned one")
            elif not verify_b64(body["pubkey"], checkpoint.get("signature", ""), cbytes(body)): errors.append("checkpoint: signature does not verify")
            else:
                n = body["count"]
                if len(receipts) < n: errors.append(f"truncated: the checkpoint recorded {n} receipts, the log has {len(receipts)}")
                elif (receipt_hash(receipts[n - 1]) if n else GENESIS) != body["head"]: errors.append("checkpoint head is not the receipt at that position: the log was rewritten")
        except (ValueError, KeyError, TypeError) as e:
            errors.append(f"checkpoint: unreadable ({e})")
        if first is None and errors: first = (len(receipts), errors[0])
    else:
        notes.append("no checkpoint given: removal of the newest receipts cannot be detected")
    if pub is None: notes.append("no pinned public key: this shows internal consistency, not who signed")
    if newer_minor: notes.append(f"records written under a newer minor schema ({', '.join(sorted(newer_minor))}): signatures, chain and hashes verified; fields this verifier does not know were not interpreted")
    if unsupported:
        errors.append(f"record schema major version not supported by this verifier (it reads {SUPPORTED_RECORD_MAJOR}.x) at receipt index(es) {unsupported[:5]}: signatures and chain "
                      "were checked, but the record contents were NOT interpreted and the log is not certified")
    status = "broken" if first is not None else ("unsupported-version" if unsupported else ("valid" if not errors else "broken"))
    return {"status": status, "valid": not errors, "count": len(receipts), "head": head, "break_index": None if first is None else first[0],
            "reason": None if first is None else first[1], "errors": errors, "notes": notes}


def main(argv):
    a = argv[1:]
    if not a or a[0] in ("-h", "--help"): print(__doc__); return 2
    opt = {"--pubkey": None, "--checkpoint": None, "--details": None}
    rest, as_json, i = [], False, 0
    while i < len(a):
        if a[i] in opt and i + 1 < len(a): opt[a[i]] = a[i + 1]; i += 2
        elif a[i] == "--json": as_json = True; i += 1
        else: rest.append(a[i]); i += 1
    try:
        load = lambda p: json.load(open(p, encoding="utf-8"))
        receipts = load(rest[0])
        if not isinstance(receipts, list): raise ValueError("the log must be a JSON array of receipts")
        res = verify_log(receipts, opt["--pubkey"], load(opt["--checkpoint"]) if opt["--checkpoint"] else None, load(opt["--details"]) if opt["--details"] else None)
    except (OSError, ValueError, IndexError) as e:
        print(f"cannot read input: {e}", file=sys.stderr); return 2
    if as_json: print(json.dumps(res, indent=2))
    elif res["valid"]: print(f"VALID: {res['count']} receipts, chain intact from genesis, head {res['head']}")
    elif res["status"] == "unsupported-version":
        print(f"NOT CERTIFIED: {res['count']} receipts, signatures and chain intact, but the record schema is newer than this verifier reads")
        for m in res["errors"]: print("  -", m)
    else:
        print(f"BROKEN at receipt index {res['break_index']} (of {res['count']}): {res['reason']}")
        for m in res["errors"]: print("  -", m)
    if not as_json:
        for m in res["notes"]: print("note:", m)
    return 0 if res["valid"] else (3 if res["status"] == "unsupported-version" else 1)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
