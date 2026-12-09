"""Closed expression grammar for cross-field policy invariants. Parsed to an AST and walked; nothing is ever eval'd.

    expr    := or
    or      := and ('or' and)*
    and     := not ('and' not)*
    not     := 'not' not | cmp
    cmp     := sum (('==' | '!=' | '<' | '<=' | '>' | '>=') sum)?
    sum     := prod (('+' | '-') prod)*
    prod    := unary (('*' | '/') unary)*
    unary   := '-' unary | atom
    atom    := NUMBER | STRING | FIELD | AGG '(' FIELD ')' | '(' expr ')'
    FIELD   := name | name '.' name          (at most one level of property access)
    AGG     := sum | count | min | max       (over the steps of the open transaction, plus the action being checked)

No loops, no user-defined functions, no calls other than the four aggregates, no attribute access beyond one level.
Arithmetic is decimal.Decimal, never float: floats arrive as their shortest repr (0.1 -> Decimal('0.1')), so 0.1 + 0.2 == 0.3 holds.
Same expression + same args + same transaction steps -> same result. No clock, no I/O, no randomness.

evaluate() returns (result, trace). result is True/False, or None when the condition cannot be evaluated (wrong type, divide by
zero, absent aggregate input); a field that is simply absent makes the condition NOT APPLY (False), exactly like field/op/value conditions.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from decimal import Decimal, DivisionByZero, InvalidOperation, localcontext
from functools import lru_cache

from panel_firewall.firewall.types import FirewallError

MAX_LEN, MAX_DEPTH, MAX_NUM_LEN = 500, 20, 40
AGGS = ("sum", "count", "min", "max")
KEYWORDS = ("and", "or", "not")
CMP = ("==", "!=", "<=", ">=", "<", ">")

_TOKEN = re.compile(r"""\s*(?:
    (?P<num>\d+(?:\.\d+)?|\.\d+)
  | (?P<str>"[^"\\]*"|'[^'\\]*')
  | (?P<name>[A-Za-z_][A-Za-z0-9_]{0,63}(?:\.[A-Za-z_][A-Za-z0-9_]{0,63})?)
  | (?P<op>==|!=|<=|>=|<|>|\+|-|\*|/|\(|\))
)""", re.VERBOSE)
_NUMSTR = re.compile(r"-?(?:\d+(?:\.\d+)?|\.\d+)")


# ---- AST (plain tuples; no classes with behavior) -----------------------------------------------------
# ("num", Decimal) ("str", s) ("field", name) ("agg", fn, name) ("neg", x) ("bin", op, l, r) ("cmp", op, l, r)
# ("and", l, r) ("or", l, r) ("not", x)
@dataclass(frozen=True)
class Parsed:
    source: str
    ast: tuple
    uses_aggregates: bool


def _tokenize(src: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    while pos < len(src):
        if src[pos:].strip() == "":
            break
        m = _TOKEN.match(src, pos)
        if not m or m.end() == pos:
            raise FirewallError(f"expression: unexpected character at {pos}: {src[pos:pos + 10]!r}")
        pos = m.end()
        kind = m.lastgroup
        text = m.group(kind)
        if kind == "num" and len(text) > MAX_NUM_LEN:
            raise FirewallError("expression: number literal too long")
        out.append((kind, text))
    return out


class _Parser:
    def __init__(self, toks):
        self.t, self.i, self.depth, self.aggs = toks, 0, 0, False

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def eat(self, kind=None, text=None):
        k, v = self.peek()
        if k is None or (kind and k != kind) or (text and v != text):
            raise FirewallError(f"expression: expected {text or kind}, got {v!r}")
        self.i += 1
        return v

    def nest(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise FirewallError("expression: nested too deeply")

    def parse(self):
        node = self.or_()
        if self.i != len(self.t):
            raise FirewallError(f"expression: unexpected {self.peek()[1]!r}")
        return node

    def or_(self):
        n = self.and_()
        while self.peek() == ("name", "or"):
            self.i += 1
            n = ("or", n, self.and_())
        return n

    def and_(self):
        n = self.not_()
        while self.peek() == ("name", "and"):
            self.i += 1
            n = ("and", n, self.not_())
        return n

    def not_(self):
        if self.peek() == ("name", "not"):
            self.i += 1
            self.nest()
            n = ("not", self.not_())
            self.depth -= 1
            return n
        return self.cmp()

    def cmp(self):
        left = self.sum()
        k, v = self.peek()
        if k == "op" and v in CMP:
            self.i += 1
            right = self.sum()
            k2, v2 = self.peek()
            if k2 == "op" and v2 in CMP:
                raise FirewallError("expression: chained comparisons are not allowed; use 'and'")
            return ("cmp", v, left, right)
        return left

    def sum(self):
        n = self.prod()
        while self.peek()[0] == "op" and self.peek()[1] in ("+", "-"):
            op = self.eat()
            n = ("bin", op, n, self.prod())
        return n

    def prod(self):
        n = self.unary()
        while self.peek()[0] == "op" and self.peek()[1] in ("*", "/"):
            op = self.eat()
            n = ("bin", op, n, self.unary())
        return n

    def unary(self):
        if self.peek() == ("op", "-"):
            self.i += 1
            self.nest()
            n = ("neg", self.unary())
            self.depth -= 1
            return n
        return self.atom()

    def atom(self):
        k, v = self.peek()
        if k == "num":
            self.i += 1
            return ("num", Decimal(v))
        if k == "str":
            self.i += 1
            return ("str", v[1:-1])
        if k == "op" and v == "(":
            self.i += 1
            self.nest()
            n = self.or_()
            self.depth -= 1
            self.eat("op", ")")
            return n
        if k == "name":
            if v in KEYWORDS:
                raise FirewallError(f"expression: unexpected keyword {v!r}")
            if "__" in v:
                raise FirewallError(f"expression: field names may not contain '__' ({v!r})")
            self.i += 1
            if self.peek() == ("op", "(") and v in AGGS:
                self.i += 1
                field = self.eat("name")
                if field in KEYWORDS or field in AGGS and self.peek() == ("op", "("):
                    raise FirewallError(f"expression: {v}() takes a field name")
                self.eat("op", ")")
                self.aggs = True
                return ("agg", v, field)
            if self.peek() == ("op", "("):
                raise FirewallError(f"expression: unknown function {v!r}; only sum, count, min and max exist")
            return ("field", v)
        raise FirewallError(f"expression: unexpected {v!r}" if v else "expression: unexpected end")


@lru_cache(maxsize=2048)
def parse(src: str) -> Parsed:
    if not isinstance(src, str) or not src.strip():
        raise FirewallError("expression: must be a non-empty string")
    if len(src) > MAX_LEN:
        raise FirewallError(f"expression: longer than {MAX_LEN} characters")
    p = _Parser(_tokenize(src))
    ast = p.parse()
    if ast[0] not in ("cmp", "and", "or", "not"):
        raise FirewallError("expression: must be a condition (a comparison, optionally joined with and/or/not)")
    return Parsed(src, ast, p.aggs)


# ---- evaluation -----------------------------------------------------------------------------------
class _Absent(Exception):
    """A referenced field is not present: the condition does not apply."""


class _Bad(Exception):
    """Wrong type, divide by zero, etc.: the condition cannot be evaluated."""


def to_decimal(v):
    """int/float/Decimal -> Decimal (floats via their shortest repr); numeric strings accepted; everything else None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, Decimal):
        return v if v.is_finite() else None
    if isinstance(v, int):
        return Decimal(v)
    if isinstance(v, float):
        return Decimal(repr(v)) if math.isfinite(v) else None
    if isinstance(v, str) and _NUMSTR.fullmatch(v.strip()) and len(v) <= MAX_NUM_LEN:
        return Decimal(v.strip())
    return None


def _lookup(args: dict, name: str):
    cur = args
    for part in name.split("."):
        if not isinstance(cur, dict) or part not in cur or cur[part] is None:
            raise _Absent(name)
        cur = cur[part]
    return cur


def _fmt(v) -> str:
    if isinstance(v, Decimal):
        t = format(v.normalize(), "f") if v == v.to_integral_value() or abs(v) >= Decimal("1e-6") else str(v)
        return t
    return repr(v)


def aggregate_fields(parsed: "Parsed") -> set:
    """Field names used inside sum/count/min/max in this expression (what a transaction accumulator must track)."""
    out: set = set()
    def walk(n):
        if n[0] == "agg": out.add(n[2])
        elif n[0] in ("neg", "not"): walk(n[1])
        elif n[0] in ("bin", "cmp"): walk(n[2]); walk(n[3])
        elif n[0] in ("and", "or"): walk(n[1]); walk(n[2])
    walk(parsed.ast)
    return out


class _Eval:
    def __init__(self, args, steps, tol, acc=None):
        self.args, self.steps, self.tol, self.acc = args, steps, tol, acc
        self.trace: dict[str, str] = {}

    def num(self, v):
        d = to_decimal(v)
        if d is None:
            raise _Bad(f"{v!r} is not a number")
        return d

    def value(self, n):
        t = n[0]
        if t == "num":
            return n[1]
        if t == "str":
            return n[1]
        if t == "field":
            v = _lookup(self.args, n[1])
            self.trace[n[1]] = _fmt(to_decimal(v)) if to_decimal(v) is not None and not isinstance(v, str) else repr(v)
            return v
        if t == "agg":
            return self.agg(n[1], n[2])
        if t == "neg":
            return -self.num(self.value(n[1]))
        if t == "bin":
            a, b = self.num(self.value(n[2])), self.num(self.value(n[3]))
            with localcontext() as ctx:
                ctx.prec = 40
                ctx.traps[InvalidOperation] = ctx.traps[DivisionByZero] = True
                try:
                    return {"+": a + b, "-": a - b, "*": a * b, "/": (a / b if b != 0 else self._div0())}[n[1]]
                except (InvalidOperation, DivisionByZero, OverflowError) as e:
                    raise _Bad(f"arithmetic failed ({type(e).__name__})") from e
        if t in ("cmp", "and", "or", "not"):
            return self.truth(n)
        raise _Bad("unknown node")

    @staticmethod
    def _div0():
        raise _Bad("division by zero")

    def agg(self, fn, name):
        if self.acc is not None:                       # O(1): the running totals of the executed steps, plus the action being checked
            a = self.acc.get(name) or {"n": 0, "sum": Decimal(0), "min": None, "max": None, "bad": 0}
            if a["bad"]: raise _Bad(f"a non-numeric {name} was recorded in this transaction")
            n, tot, lo, hi = a["n"], a["sum"], a["min"], a["max"]
            try: cur = _lookup(self.args, name)
            except _Absent: cur = None
            if cur is not None:
                d = self.num(cur); n += 1; tot = tot + d; lo = d if lo is None else min(lo, d); hi = d if hi is None else max(hi, d)
            if fn == "count": r = Decimal(n)
            elif fn == "sum": r = tot
            elif lo is None: raise _Absent(f"{fn}({name})")
            else: r = lo if fn == "min" else hi
            self.trace[f"{fn}({name})"] = _fmt(r)
            return r
        vals = []
        for st in [*self.steps, self.args]:
            try:
                v = _lookup(st, name)
            except _Absent:
                continue
            vals.append(self.num(v))
        if fn == "count":
            r = Decimal(len(vals))
        elif fn == "sum":
            r = sum(vals, Decimal(0))
        elif not vals:
            raise _Absent(f"{fn}({name})")
        else:
            r = min(vals) if fn == "min" else max(vals)
        self.trace[f"{fn}({name})"] = _fmt(r)
        return r

    def truth(self, n):
        t = n[0]
        if t == "and":
            return self.truth(n[1]) and self.truth(n[2])
        if t == "or":
            return self.truth(n[1]) or self.truth(n[2])
        if t == "not":
            return not self.truth(n[1])
        if t == "cmp":
            op, a, b = n[1], self.value(n[2]), self.value(n[3])
            da, db = to_decimal(a), to_decimal(b)
            if da is not None and db is not None:
                tol = self.tol
                return {"==": abs(da - db) <= tol, "!=": abs(da - db) > tol, ">=": da >= db - tol, "<=": da <= db + tol,
                        ">": da - db > tol, "<": db - da > tol}[op]
            if isinstance(a, str) and isinstance(b, str) and op in ("==", "!="):
                return (a == b) == (op == "==")
            raise _Bad(f"cannot compare {a!r} {op} {b!r}")
        raise _Bad("not a condition")


def evaluate(parsed: Parsed, args: dict, steps: list[dict] | None = None, tolerance=0, acc: dict | None = None):
    """-> (result, trace). result True/False/None (None = cannot evaluate); trace maps each field/aggregate used to its value."""
    tol = to_decimal(tolerance)
    ev = _Eval(args, steps or [], tol if tol is not None and tol >= 0 else Decimal(0), acc)
    try:
        return bool(ev.truth(parsed.ast)), ev.trace
    except _Absent:
        return False, ev.trace
    except _Bad:
        return None, ev.trace


def describe(parsed: Parsed, trace: dict) -> str:
    """Human-readable: the expression, then each field/aggregate it used with its value."""
    used = ", ".join(f"{k}={v}" for k, v in trace.items())
    return f"{parsed.source}" + (f" [{used}]" if used else "")


def validate_condition(c) -> None:
    """Policy-load check for an {expr, tolerance?} item."""
    if set(c) - {"expr", "tolerance", "note"}:
        raise FirewallError("expression condition takes only expr, tolerance and note")
    parse(c["expr"])
    t = c.get("tolerance", 0)
    d = to_decimal(t)
    if d is None or d < 0:
        raise FirewallError("tolerance must be a non-negative number")
