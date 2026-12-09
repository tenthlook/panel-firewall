"""RFC 8785 JSON Canonicalization Scheme (JCS): the language-independent encoding that `trace_sha256` hashes.

Keys sorted by UTF-16 code units, no whitespace, strings escaped as ECMAScript JSON.stringify does, numbers as ECMAScript Number-to-String
(shortest round-trip digits, no trailing ".0", exponent form outside 1e-7 < |x| < 1e21). Any language with a JSON library that follows
ECMAScript (Go's encoding/json does not; use a JCS library) reproduces these bytes. Integers beyond 2**53 are refused, as RFC 8785 requires exact doubles.
"""
from __future__ import annotations

import math
from decimal import Decimal

MAX_SAFE = 2 ** 53


def number(v) -> str:
    if isinstance(v, bool): raise TypeError("bool is not a number")
    if isinstance(v, int):
        if abs(v) > MAX_SAFE: raise ValueError("integer outside the exactly representable range")
        v = float(v)
    if not math.isfinite(v): raise ValueError("NaN and Infinity cannot be canonicalized")
    if v == 0: return "0"
    sign = "-" if v < 0 else ""
    t = Decimal(repr(abs(v))).normalize().as_tuple()          # shortest round-trip digits (what ECMAScript also uses)
    digits = "".join(map(str, t.digits)); k = len(digits); n = t.exponent + k
    if k <= n <= 21: s = digits + "0" * (n - k)
    elif 0 < n <= 21: s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0: s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        s = (digits[0] + ("." + digits[1:] if k > 1 else "")) + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + s


_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def string(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch in _ESC: out.append(_ESC[ch])
        elif ord(ch) < 0x20: out.append("\\u%04x" % ord(ch))
        elif 0xD800 <= ord(ch) <= 0xDFFF: raise ValueError("lone surrogate")
        else: out.append(ch)
    out.append('"')
    return "".join(out)


def canonicalize(v) -> str:
    if v is None: return "null"
    if v is True: return "true"
    if v is False: return "false"
    if isinstance(v, (int, float)): return number(v)
    if isinstance(v, str): return string(v)
    if isinstance(v, (list, tuple)): return "[" + ",".join(canonicalize(x) for x in v) + "]"
    if isinstance(v, dict):
        for k in v:
            if not isinstance(k, str): raise TypeError("object keys must be strings")
        return "{" + ",".join(string(k) + ":" + canonicalize(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise TypeError("cannot canonicalize " + type(v).__name__)


def jcs_bytes(v) -> bytes:
    return canonicalize(v).encode("utf-8")
