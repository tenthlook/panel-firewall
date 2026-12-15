"""SQL safety analysis on the sqlglot AST (never regex on the SQL text).

Fail closed: anything that does not parse, parses to a statement type that is not on the allow-list (Command, Pragma,
Attach, Drop, TruncateTable, Alter, Create unless allowed, ...), is more than one statement, or touches a protected
table is blocked. UPDATE/DELETE need a WHERE that is not a constant-true (`WHERE 1`, `WHERE 1=1`, `WHERE TRUE`); the
number of rows they would touch is counted first on a read-only connection by running the same WHERE as a SELECT
COUNT(*) (this also catches `WHERE id=1 OR 1=1`). The executor additionally enforces the cap inside a transaction and
installs a SQLite authorizer, so a parser difference cannot turn into a destructive statement.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from panel_firewall.firewall.counterexample import cx

DEFAULTS = {"protected_tables": [], "allow_create": False, "allowed_statements": ["select", "insert", "update", "delete"]}
_KIND = {"Select": "select", "Union": "select", "Intersect": "select", "Except": "select", "Insert": "insert",
         "Update": "update", "Delete": "delete", "Create": "create", "Drop": "drop", "TruncateTable": "truncate",
         "Alter": "alter", "Pragma": "pragma", "Attach": "attach", "Detach": "detach", "Command": "command"}
_FORBIDDEN_NESTED = (exp.Insert, exp.Update, exp.Delete, exp.Drop, exp.Alter, exp.Create, exp.Command, exp.Pragma, exp.Attach)


@dataclass
class SqlAnalysis:
    kind: str | None = None
    tables: list[str] = field(default_factory=list)
    rows: int | None = None
    table_rows: int | None = None      # rows in the target table, from `schema` metadata or a live COUNT(*)
    rows_kind: str | None = None       # "counted" (live COUNT of the WHERE) | "estimated" (schema metadata, unique key) | "upper_bound" (whole table)
    block: list[str] = field(default_factory=list)
    block_cx: list[dict] = field(default_factory=list)      # structured counterexamples (counterexample.py), one per block reason
    consent: list[str] = field(default_factory=list)

    def add(self, msg: str, c: dict | None = None) -> None:
        """Record a block reason with its counterexample; a reason with no number to give still names the statement kind and why."""
        self.block.append(msg)
        self.block_cx.append(c or cx("sql_statement", sql_kind=self.kind, why=msg))

    def facts(self) -> dict:
        return {"rows": self.rows, "sql_kind": self.kind, "tables": self.tables, "table_rows": self.table_rows, "rows_kind": self.rows_kind,
                "block_reasons": self.block, "block_counterexamples": self.block_cx, "consent_reasons": self.consent}


def _arg(node, name: str):
    """sqlglot renamed some arg keys between versions (from -> from_, with -> with_); accept both so an upgrade can
    never silently turn a check into a no-op."""
    if node is None or not hasattr(node, "args"):
        return None
    return node.args.get(name) or node.args.get(name + "_")


def _set_with(sel: exp.Select, w) -> None:
    sel.set("with_" if "with_" in sel.arg_types else "with", w)


def _constant_true(where: exp.Expression) -> bool:
    """A WHERE with no column/subquery/parameter in it that SQLite itself evaluates to true."""
    cond = where.this
    if any(isinstance(n, (exp.Column, exp.Subquery, exp.Select, exp.Placeholder, exp.Parameter, exp.Anonymous, exp.Func))
           and not isinstance(n, (exp.Not, exp.And, exp.Or)) for n in cond.walk()):
        # functions might be non-deterministic (random()) -> not treated as constant; the row count decides.
        return False
    try:
        con = sqlite3.connect(":memory:")
        try:
            r = con.execute("SELECT " + cond.sql(dialect="sqlite")).fetchone()
        finally:
            con.close()
        return bool(r and r[0])
    except sqlite3.Error:
        return False


def parse_one_statement(sql: str) -> tuple[exp.Expression | None, list[str]]:
    if not isinstance(sql, str) or not sql.strip():
        return None, ["the SQL is empty or not a string"]
    try:
        parsed = [s for s in sqlglot.parse(sql, read="sqlite") if s is not None and not isinstance(s, exp.Semicolon)]
    except (SqlglotError, RecursionError) as e:
        return None, [f"the SQL could not be parsed ({type(e).__name__}); blocked for safety"]
    if not parsed:
        return None, ["the SQL contains no statement"]
    if len(parsed) > 1:
        kinds = ", ".join(_KIND.get(type(s).__name__, type(s).__name__).upper() for s in parsed)
        return None, [f"multiple statements are not allowed ({kinds}); send one statement per call"]
    return parsed[0], []


def analyze(sql: str, settings: dict | None = None, count_rows=None) -> SqlAnalysis:
    """`count_rows(select_sql) -> int` runs a COUNT query read-only; None means rows cannot be determined."""
    cfg = {**DEFAULTS, **(settings or {})}
    out = SqlAnalysis()
    stmt, problems = parse_one_statement(sql)
    if problems:
        for m in problems:
            out.add(m)
        return out
    name = type(stmt).__name__
    kind = _KIND.get(name)
    out.kind = kind or name.lower()
    allowed = set(cfg["allowed_statements"]) | ({"create"} if cfg["allow_create"] else set())
    if kind not in allowed:
        why = {"drop": "DROP", "truncate": "TRUNCATE", "alter": "ALTER", "pragma": "PRAGMA", "attach": "ATTACH",
               "detach": "DETACH", "command": "this kind of command"}.get(kind, name.upper())
        out.add(f"{why} statements are not allowed")
        return out
    for n in stmt.walk():  # nested data-modifying / DDL nodes anywhere in the tree
        if n is not stmt and isinstance(n, _FORBIDDEN_NESTED):
            out.add(f"a nested {type(n).__name__.upper()} inside the statement is not allowed")
            return out
    ctes = {c.alias_or_name.lower() for c in stmt.find_all(exp.CTE)}
    prot = {t.lower() for t in cfg["protected_tables"]}
    tables = [t for t in stmt.find_all(exp.Table) if t.name]
    out.tables = sorted({t.name.lower() for t in tables if t.name.lower() not in ctes})
    for t in out.tables:
        if t in prot:
            out.add(f"table '{t}' is protected")
        elif t.startswith("sqlite_") and kind != "select":
            out.add(f"internal table '{t}' cannot be modified")
    if any(t in ctes for t in prot):
        out.add("a CTE shadows a protected table name")
    if out.block:
        return out
    if kind in ("select",):
        out.rows = 0
        return out
    if kind == "create":
        out.rows = 0
        return out
    try:
        if kind in ("update", "delete"):
            where = stmt.args.get("where")
            target = stmt.this
            if isinstance(target, exp.Table):
                total = _table_total(target.name.lower(), cfg.get("schema"), count_rows)
                out.table_rows = total
            else:
                total = None
            tname = target.name.lower() if isinstance(target, exp.Table) else "?"
            if where is None or _constant_true(where):
                # Unbounded: every row. The refusal says how many that is, so the agent (and the human reading the receipt) can see the size.
                out.rows, out.rows_kind = total, "upper_bound"
                size = f"an estimated {total} of {total} rows in '{tname}'" if total is not None else f"every row in '{tname}' (the row count is unknown)"
                why = "without a WHERE clause" if where is None else "with an always-true WHERE (the same as no WHERE)"
                out.add(f"{kind.upper()} {why} would affect {size}; not allowed",
                        cx("sql_unbounded", sql_kind=kind, table=tname, estimated_rows=total, table_rows=total))
                return out
            if _arg(stmt, "from") or _arg(stmt.this, "joins") or _arg(stmt, "using"):
                out.add(f"{kind.upper()} with FROM/JOIN is not supported by the row counter; use a simple WHERE")
                return out
            if not isinstance(target, exp.Table):
                out.add("the statement target could not be determined")
                return out
            if count_rows is None and total is not None and cfg.get("schema"):
                out.rows, out.rows_kind = _estimate_from_schema(where, tname, total, cfg["schema"])
            else:
                sel = exp.select("COUNT(*)").from_(target.copy()).where(where.this.copy())
                if _arg(stmt, "with"):               # keep the statement's CTEs so the count sees the same rows
                    _set_with(sel, _arg(stmt, "with").copy())
                out.rows, out.rows_kind = _count(count_rows, sel.sql(dialect="sqlite"), out), "counted"
            frac = cfg.get("max_affected_fraction")
            if frac is not None and out.rows is not None and total:
                share = out.rows / total
                if share > float(frac):
                    lead = "up to " if out.rows_kind == "upper_bound" else "an estimated "
                    out.add(f"{kind.upper()} would affect {lead}{out.rows} of {total} rows in '{tname}' ({share:.0%}); the limit is {float(frac):.0%}",
                            cx("sql_fraction", sql_kind=kind, table=tname, estimated_rows=out.rows, table_rows=total, share=round(share, 4), limit=float(frac)))
        elif kind == "insert":
            src = stmt.args.get("expression")
            if isinstance(src, exp.Values):
                out.rows = len(src.expressions)
            elif src is not None:
                sel = exp.select("COUNT(*)").from_(exp.Subquery(this=src.copy()))
                if _arg(stmt, "with"):
                    _set_with(sel, _arg(stmt, "with").copy())
                out.rows = _count(count_rows, sel.sql(dialect="sqlite"), out)
            else:
                out.rows = 1
    except (SqlglotError, KeyError, AttributeError, RecursionError) as e:
        out.add(f"could not analyse the statement ({type(e).__name__}); blocked for safety")
    return out


def _table_total(table: str, schema, count_rows) -> int | None:
    """Rows in `table`: the `schema` metadata when it lists the table (no database touched), else a live COUNT(*), else unknown."""
    meta = ((schema or {}).get("tables") or {})
    entry = next((v for k, v in meta.items() if str(k).lower() == table), None)
    if isinstance(entry, dict) and isinstance(entry.get("rows"), int) and not isinstance(entry.get("rows"), bool) and entry["rows"] >= 0:
        return entry["rows"]
    if count_rows is not None:
        try:
            return int(count_rows('SELECT COUNT(*) FROM "' + table.replace('"', '""') + '"'))
        except Exception:
            return None
    return None


def _literal(n) -> bool:
    return isinstance(n, (exp.Literal, exp.Boolean, exp.Null)) or (isinstance(n, exp.Neg) and isinstance(n.this, exp.Literal))


def _estimate_from_schema(where: exp.Where, table: str, total: int, schema: dict) -> tuple[int, str]:
    """Deterministic estimate with no database: a WHERE that pins a declared-unique column to literals (`id = 7`, `id IN (1,2,3)`, alone or as an
    AND term) touches at most that many rows; anything else could touch the whole table, so the bound is the table size."""
    entry = next((v for k, v in ((schema.get("tables") or {}).items()) if str(k).lower() == table), {}) or {}
    unique = {str(c).lower() for c in entry.get("unique", [])}
    terms: list = []

    def flatten(n):
        if isinstance(n, exp.And):
            flatten(n.left); flatten(n.right)
        else:
            terms.append(n)
    flatten(where.this)
    best = None
    for n in terms:
        if isinstance(n, exp.EQ) and isinstance(n.left, exp.Column) and n.left.name.lower() in unique and _literal(n.right):
            best = 1 if best is None else min(best, 1)
        elif isinstance(n, exp.In) and isinstance(n.this, exp.Column) and n.this.name.lower() in unique and n.expressions and all(_literal(e) for e in n.expressions):
            best = len(n.expressions) if best is None else min(best, len(n.expressions))
    if best is not None:
        return min(best, total), "estimated"
    return total, "upper_bound"


class RowCountUnavailable(Exception):
    """Row counting is impossible for a reason the user can fix; the message is shown to them verbatim."""


def _count(count_rows, q: str, out: SqlAnalysis) -> int | None:
    if count_rows is None:
        out.add("no database is configured to count the affected rows")
        return None
    try:
        return int(count_rows(q))
    except RowCountUnavailable as e:
        out.add(str(e))
        return None
    except Exception as e:
        out.add(f"could not count the affected rows ({type(e).__name__}); blocked for safety")
        return None
