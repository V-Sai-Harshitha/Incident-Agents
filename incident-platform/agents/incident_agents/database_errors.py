"""Recognize database errors whose message states the cause.

MySQL, PostgreSQL, and SQLite report many failures with an exact, unambiguous
condition (for example "Table 'shop.orders' doesn't exist"). When the error text
contains such a condition, the cause is established by the database itself, so
the root-cause agent can state it instead of reporting "could not be determined".

Only the database's own wording is used; nothing is inferred beyond it.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Callable


@dataclass(frozen=True)
class DatabaseDiagnosis:
    code: str
    cause: str
    correction: str


def _q(value: str | None) -> str:
    return f"`{value}`" if value else "the referenced object"


def _in_query(query: str | None) -> str:
    return f" in the query `{query}`" if query else ""


_Rule = tuple[re.Pattern[str], Callable[[re.Match[str], str | None], DatabaseDiagnosis]]

_RULES: list[_Rule] = [
    (
        re.compile(r"\(1146,\s*\"Table '([^']+)' doesn't exist|Table '([^']+)' doesn't exist|no such table: (\S+)|relation \"([^\"]+)\" does not exist", re.I),
        lambda m, q: DatabaseDiagnosis(
            "TABLE_NOT_FOUND",
            f"the statement{_in_query(q)} references table {_q(next(g for g in m.groups() if g))}, which does not exist in the connected database",
            f"create table {_q(next(g for g in m.groups() if g))} through the application's schema migration, or change the statement to use the existing table that holds this data",
        ),
    ),
    (
        re.compile(r"Unknown column '([^']+)' in '([^']+)'|column \"([^\"]+)\" (?:of relation \"[^\"]+\" )?does not exist|no such column: (\S+)", re.I),
        lambda m, q: DatabaseDiagnosis(
            "COLUMN_NOT_FOUND",
            f"the statement{_in_query(q)} references column {_q(m.group(1) or m.group(3) or m.group(4))}, which does not exist on the target table",
            f"add column {_q(m.group(1) or m.group(3) or m.group(4))} with a schema migration, or change the statement to the column name defined by the table schema",
        ),
    ),
    (
        re.compile(r"Unknown database '([^']+)'|database \"([^\"]+)\" does not exist", re.I),
        lambda m, q: DatabaseDiagnosis(
            "DATABASE_NOT_FOUND",
            f"the connection targets database {_q(m.group(1) or m.group(2))}, which does not exist on the server",
            f"create database {_q(m.group(1) or m.group(2))} or correct the configured database name",
        ),
    ),
    (
        re.compile(r"Access denied for user '([^']+)'@'([^']+)'|password authentication failed for user \"([^\"]+)\"", re.I),
        lambda m, q: DatabaseDiagnosis(
            "ACCESS_DENIED",
            f"the database rejected the credentials for user {_q(m.group(1) or m.group(3))}",
            f"make the application's configured password for {_q(m.group(1) or m.group(3))} match the database account, or grant that account access from the connecting host",
        ),
    ),
    (
        re.compile(r"command denied to user '([^']+)'@'[^']+' for table '([^']+)'|permission denied for (?:table|relation) (\S+)", re.I),
        lambda m, q: DatabaseDiagnosis(
            "PERMISSION_DENIED",
            f"user {_q(m.group(1))} lacks the privilege required on table {_q(m.group(2) or m.group(3))}",
            f"grant the required privilege on {_q(m.group(2) or m.group(3))} to the application's database account",
        ),
    ),
    (
        re.compile(r"Duplicate entry '([^']*)' for key '([^']+)'|duplicate key value violates unique constraint \"([^\"]+)\"|UNIQUE constraint failed: (\S+)", re.I),
        lambda m, q: DatabaseDiagnosis(
            "UNIQUE_VIOLATION",
            f"the insert or update{_in_query(q)} wrote a value that already exists under unique key {_q(m.group(2) or m.group(3) or m.group(4))}",
            f"check for an existing row before writing, or handle the unique-key conflict on {_q(m.group(2) or m.group(3) or m.group(4))} explicitly (update instead of insert, or return a conflict response)",
        ),
    ),
    (
        re.compile(r"foreign key constraint fails|violates foreign key constraint \"([^\"]+)\"|FOREIGN KEY constraint failed", re.I),
        lambda m, q: DatabaseDiagnosis(
            "FOREIGN_KEY_VIOLATION",
            f"the statement{_in_query(q)} violated a foreign key constraint: it references a parent row that does not exist, or deletes a parent row that is still referenced",
            "create or keep the referenced parent row before writing the child row, or delete dependent rows first",
        ),
    ),
    (
        re.compile(r"Column '([^']+)' cannot be null|null value in column \"([^\"]+)\"|NOT NULL constraint failed: (\S+)", re.I),
        lambda m, q: DatabaseDiagnosis(
            "NOT_NULL_VIOLATION",
            f"the statement{_in_query(q)} wrote NULL into required column {_q(m.group(1) or m.group(2) or m.group(3))}",
            f"provide a value for {_q(m.group(1) or m.group(2) or m.group(3))} before writing, or validate the input that supplies it",
        ),
    ),
    (
        re.compile(r"Data too long for column '([^']+)'|value too long for type", re.I),
        lambda m, q: DatabaseDiagnosis(
            "VALUE_TOO_LONG",
            f"the statement wrote a value longer than column {_q(m.group(1) if m.lastindex else None)} allows",
            "validate the input length before writing, or widen the column with a schema migration",
        ),
    ),
    (
        re.compile(r"\(1064,|You have an error in your SQL syntax|syntax error at or near", re.I),
        lambda m, q: DatabaseDiagnosis(
            "SQL_SYNTAX",
            f"the database rejected the statement{_in_query(q)} as invalid SQL",
            "correct the SQL statement syntax at the position reported by the database",
        ),
    ),
    (
        re.compile(r"Deadlock found when trying to get lock|deadlock detected", re.I),
        lambda m, q: DatabaseDiagnosis(
            "DEADLOCK",
            "the transaction was chosen as a deadlock victim because concurrent transactions locked the same rows in conflicting order",
            "retry the transaction on deadlock and access shared rows in a consistent order",
        ),
    ),
    (
        re.compile(r"Lock wait timeout exceeded", re.I),
        lambda m, q: DatabaseDiagnosis(
            "LOCK_WAIT_TIMEOUT",
            "the statement waited longer than the lock wait timeout for a row lock held by another transaction",
            "identify and shorten the long-running transaction holding the lock, then retry the operation",
        ),
    ),
    (
        re.compile(r"Can't connect to MySQL server on '([^']+)'|could not connect to server: Connection refused", re.I),
        lambda m, q: DatabaseDiagnosis(
            "CONNECTION_REFUSED",
            f"the application could not open a connection to the database server{f' {_q(m.group(1))}' if m.lastindex else ''}",
            "confirm the database server is running and reachable at the configured host and port",
        ),
    ),
    (
        re.compile(r"Lost connection to MySQL server|MySQL server has gone away|server closed the connection unexpectedly", re.I),
        lambda m, q: DatabaseDiagnosis(
            "CONNECTION_LOST",
            "the database connection was closed while the statement was running",
            "enable connection health checks (pre-ping) and retry, and check the server log for the reason the connection was closed",
        ),
    ),
    (
        re.compile(r"Too many connections|too many clients already|remaining connection slots are reserved", re.I),
        lambda m, q: DatabaseDiagnosis(
            "TOO_MANY_CONNECTIONS",
            "the database refused the connection because its connection limit was reached",
            "reduce the application's connection pool size or release idle connections, or raise the server connection limit",
        ),
    ),
]


def diagnose(message: str | None, query: str | None = None) -> DatabaseDiagnosis | None:
    """Return the established cause when the database error text states it."""
    if not message:
        return None
    for pattern, build in _RULES:
        match = pattern.search(message)
        if match:
            return build(match, query)
    return None
