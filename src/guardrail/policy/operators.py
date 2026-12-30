"""Argument checks that understand the format they guard: email addresses, paths and SQL."""

import posixpath
import re
from collections.abc import Collection

import sqlglot
from sqlglot import exp

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})")
_PATH = re.compile(r"/[A-Za-z0-9._/ -]*")

# Everything a query may be made of. Listing what is permitted, rather than what is dangerous, means
# that syntax nobody thought of is refused.
_PERMITTED_SQL = (
    exp.Select,
    exp.SetOperation,
    exp.Subquery,
    exp.From,
    exp.Join,
    exp.Where,
    exp.Group,
    exp.Having,
    exp.Order,
    exp.Ordered,
    exp.Limit,
    exp.Offset,
    exp.Distinct,
    exp.Table,
    exp.TableAlias,
    exp.Alias,
    exp.Column,
    exp.Identifier,
    exp.Star,
    exp.Literal,
    exp.Null,
    exp.Boolean,
    exp.Paren,
    exp.Binary,
    exp.Not,
    exp.Neg,
    exp.Between,
    exp.In,
    exp.Case,
    exp.If,
    exp.Count,
    exp.Sum,
    exp.Avg,
    exp.Min,
    exp.Max,
    exp.Round,
    exp.Abs,
    exp.Lower,
    exp.Upper,
    exp.Length,
    exp.Coalesce,
)


def email_in_domains(value: str, domains: Collection[str]) -> bool:
    """True for exactly one plain address whose domain is listed. Subdomains do not count."""
    match = _EMAIL.fullmatch(value)
    return match is not None and match.group(1).lower() in domains


def path_is_under(value: str, roots: Collection[str]) -> bool:
    """True for an absolute, already normalised path inside one of the roots."""
    if not _PATH.fullmatch(value) or posixpath.normpath(value) != value:
        return False
    return any(value.startswith(root.rstrip("/") + "/") for root in roots)


def sql_only_reads(query: str, tables: Collection[str], dialect: str) -> bool:
    """True for a single SELECT that touches only the listed tables."""
    statements = sqlglot.parse(query, dialect=dialect)
    if len(statements) != 1 or not isinstance(statements[0], exp.Query):
        return False
    tree = statements[0]
    for node in tree.walk():
        if not isinstance(node, _PERMITTED_SQL):
            return False
        # SQLite reads `x IN customers` as a subquery, but the parser reports a column.
        if isinstance(node, exp.In) and node.args.get("field"):
            return False
    return all(
        isinstance(table.this, exp.Identifier)
        and not table.db
        and not table.catalog
        and table.name.lower() in tables
        for table in tree.find_all(exp.Table)
    )
