"""Core SQLite inspection, baseline diffing, audit-chain, and integrity helpers."""

from __future__ import annotations

import datetime
import hashlib
import html
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

import pandas as pd


def q(identifier: str) -> str:
    """Safely double-quote a SQLite identifier."""
    return '"' + str(identifier).replace('"', '""') + '"'


def connect(path: str | Path) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory and foreign keys enabled."""
    con = sqlite3.connect(path, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def list_objects(path: str | Path, include_views: bool = True) -> list[dict[str, str]]:
    """Return user-defined tables and optionally views in a SQLite database."""
    types = "('table', 'view')" if include_views else "('table')"
    with connect(path) as con:
        rows = con.execute(
            f"SELECT name, type FROM sqlite_master WHERE type IN {types} ORDER BY type, name"
        ).fetchall()
    return [
        {"name": row["name"], "type": row["type"]}
        for row in rows
        if not row["name"].startswith("sqlite_")
    ]


def list_tables(path: str | Path, include_views: bool = False) -> list[str]:
    """Return table names (and optionally views) excluding internal SQLite tables."""
    return [obj["name"] for obj in list_objects(path, include_views=include_views)]


def object_type(path: str | Path, name: str) -> str | None:
    """Return 'table' or 'view' for a database object, or None if missing."""
    with connect(path) as con:
        row = con.execute(
            "SELECT type FROM sqlite_master WHERE name = ? AND type IN ('table', 'view')",
            (name,),
        ).fetchone()
    return row["type"] if row else None


def table_info(path: str | Path, table: str) -> list[dict[str, Any]]:
    """Return SQLite PRAGMA table_info metadata for a table or view."""
    with connect(path) as con:
        rows = con.execute(f"PRAGMA table_info({q(table)})").fetchall()
    return [dict(row) for row in rows]


def primary_key(path: str | Path, table: str) -> str | None:
    """Return the single-column primary key name, if present."""
    cols = table_info(path, table)
    keys = [col["name"] for col in sorted(cols, key=lambda c: c["pk"]) if col["pk"]]
    return keys[0] if len(keys) == 1 else None


def row_count(path: str | Path, table: str) -> int:
    """Return exact row count via SELECT COUNT(*) without loading rows into pandas."""
    with connect(path) as con:
        row = con.execute(f"SELECT COUNT(*) FROM {q(table)}").fetchone()
    return int(row[0]) if row else 0


def read_table(
    path: str | Path, table: str, limit: int | None = None
) -> pd.DataFrame:
    """Load rows from a table or view into a DataFrame."""
    sql = f"SELECT * FROM {q(table)}"
    if limit is not None:
        sql += f" LIMIT {int(limit)}"
    with connect(path) as con:
        return pd.read_sql_query(sql, con)


def norm(value: Any) -> Any:
    """Convert pandas/numpy scalars and NA values into JSON-serialisable Python types."""
    if pd.isna(value):
        return None
    return value.item() if hasattr(value, "item") else value


def snapshot(
    path: str | Path, table: str, key: str
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Capture a keyed JSON-compatible snapshot of every row in `table`."""
    with connect(path) as con:
        rows = con.execute(f"SELECT * FROM {q(table)}").fetchall()
        cols = [col["name"] for col in con.execute(f"PRAGMA table_info({q(table)})").fetchall()]

    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        record = {col: norm(row[col]) for col in cols}
        record_key = json.dumps(record.get(key), sort_keys=True, ensure_ascii=False)
        if record_key in out:
            raise ValueError(f"'{key}' is not unique; choose a unique key column.")
        out[record_key] = record
    return out, cols


def init_meta(meta_path: str | Path) -> None:
    """Initialise DBTrace metadata tables and migrate older schemas safely."""
    with sqlite3.connect(meta_path) as con:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS baselines (
                id INTEGER PRIMARY KEY,
                db_label TEXT,
                table_name TEXT,
                key_column TEXT,
                created_at TEXT,
                row_count INTEGER,
                columns_json TEXT,
                snapshot_json TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY,
                event_time TEXT,
                actor TEXT,
                table_name TEXT,
                record_key TEXT,
                field_name TEXT,
                old_value TEXT,
                new_value TEXT,
                reason TEXT,
                previous_hash TEXT,
                event_hash TEXT
            );
            CREATE TABLE IF NOT EXISTS experiments (
                id INTEGER PRIMARY KEY,
                run_time TEXT,
                method TEXT,
                threshold TEXT,
                tp INTEGER,
                fp INTEGER,
                tn INTEGER,
                fn INTEGER,
                precision REAL,
                recall REAL,
                f1 REAL,
                accuracy REAL,
                fpr REAL,
                runtime_ms REAL,
                seed_count INTEGER,
                dataset_name TEXT
            );
            """
        )
        existing_cols = {
            row[1] for row in con.execute("PRAGMA table_info(experiments)").fetchall()
        }
        migrations = {
            "fpr": "REAL",
            "runtime_ms": "REAL",
            "seed_count": "INTEGER",
            "dataset_name": "TEXT",
        }
        for col_name, col_type in migrations.items():
            if col_name not in existing_cols:
                con.execute(f"ALTER TABLE experiments ADD COLUMN {col_name} {col_type}")


def save_baseline(
    meta_path: str | Path,
    label: str,
    table: str,
    key: str,
    snap: dict[str, dict[str, Any]],
    cols: list[str],
) -> None:
    """Persist a point-in-time table snapshot to metadata storage."""
    now = datetime.datetime.now().isoformat(timespec="seconds")
    with sqlite3.connect(meta_path) as con:
        con.execute(
            """
            INSERT INTO baselines (
                db_label, table_name, key_column, created_at,
                row_count, columns_json, snapshot_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                label,
                table,
                key,
                now,
                len(snap),
                json.dumps(cols),
                json.dumps(snap, ensure_ascii=False),
            ),
        )


def get_baseline(
    meta_path: str | Path, table: str, label: str
) -> dict[str, Any] | None:
    """Fetch the most recent saved baseline for `(table, label)`."""
    with sqlite3.connect(meta_path) as con:
        con.row_factory = sqlite3.Row
        row = con.execute(
            """
            SELECT * FROM baselines
            WHERE table_name = ? AND db_label = ?
            ORDER BY id DESC LIMIT 1
            """,
            (table, label),
        ).fetchone()
    return dict(row) if row else None


def list_baselines(
    meta_path: str | Path, table: str, label: str
) -> list[dict[str, Any]]:
    """Return all saved baselines for `(table, label)` ordered newest-first."""
    with sqlite3.connect(meta_path) as con:
        con.row_factory = sqlite3.Row
        rows = con.execute(
            """
            SELECT * FROM baselines
            WHERE table_name = ? AND db_label = ?
            ORDER BY id DESC
            """,
            (table, label),
        ).fetchall()
    return [dict(r) for r in rows]


def compare(
    baseline_snap: dict[str, dict[str, Any]],
    current_snap: dict[str, dict[str, Any]],
) -> pd.DataFrame:
    """Compare baseline and current snapshots, returning INSERTED/DELETED/UPDATED diffs."""
    out: list[dict[str, str]] = []
    baseline_keys = set(baseline_snap)
    current_keys = set(current_snap)

    for key in sorted(baseline_keys - current_keys):
        out.append(
            {
                "change_type": "DELETED",
                "record_key": key,
                "field": "—",
                "old_value": json.dumps(baseline_snap[key], ensure_ascii=False),
                "new_value": "—",
            }
        )
    for key in sorted(current_keys - baseline_keys):
        out.append(
            {
                "change_type": "INSERTED",
                "record_key": key,
                "field": "—",
                "old_value": "—",
                "new_value": json.dumps(current_snap[key], ensure_ascii=False),
            }
        )
    for key in sorted(baseline_keys & current_keys):
        all_cols = list(dict.fromkeys([*baseline_snap[key].keys(), *current_snap[key].keys()]))
        for col in all_cols:
            old_val = baseline_snap[key].get(col)
            new_val = current_snap[key].get(col)
            if old_val != new_val:
                out.append(
                    {
                        "change_type": "UPDATED",
                        "record_key": key,
                        "field": col,
                        "old_value": str(old_val),
                        "new_value": str(new_val),
                    }
                )
    return pd.DataFrame(
        out, columns=["change_type", "record_key", "field", "old_value", "new_value"]
    )


def digest(payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for an audit payload."""
    encoded = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def append_audit(
    meta_path: str | Path,
    actor: str,
    table: str,
    key: Any,
    field: str,
    old: Any,
    new: Any,
    reason: str,
) -> str:
    """Append a hash-chained audit event and return its SHA-256 event hash."""
    now = datetime.datetime.now().isoformat(timespec="seconds")
    with sqlite3.connect(meta_path) as con:
        row = con.execute(
            "SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev = row[0] if row else "GENESIS"
        payload = {
            "event_time": now,
            "actor": actor,
            "table_name": table,
            "record_key": str(key),
            "field_name": field,
            "old_value": str(old),
            "new_value": str(new),
            "reason": reason,
            "previous_hash": prev,
        }
        event_hash = digest(payload)
        con.execute(
            """
            INSERT INTO audit_events (
                event_time, actor, table_name, record_key, field_name,
                old_value, new_value, reason, previous_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                actor,
                table,
                str(key),
                field,
                str(old),
                str(new),
                reason,
                prev,
                event_hash,
            ),
        )
    return event_hash


def _verify_rows(rows: list[tuple[Any, ...]]) -> tuple[bool, str, list[dict[str, Any]]]:
    """Verify hash-chain links over raw audit rows."""
    prev = "GENESIS"
    details: list[dict[str, Any]] = []
    first_failure: str | None = None

    for idx, row in enumerate(rows, 1):
        event_id = row[0]
        payload = {
            "event_time": row[1],
            "actor": row[2],
            "table_name": row[3],
            "record_key": row[4],
            "field_name": row[5],
            "old_value": row[6],
            "new_value": row[7],
            "reason": row[8],
            "previous_hash": prev,
        }
        expected_hash = digest(payload)
        link_ok = row[9] == prev
        hash_ok = row[10] == expected_hash
        row_ok = link_ok and hash_ok
        if not row_ok and first_failure is None:
            first_failure = f"Chain verification failed at event #{idx} (id={event_id})"
        details.append(
            {
                "id": event_id,
                "event_time": row[1],
                "actor": row[2],
                "table_name": row[3],
                "record_key": row[4],
                "field_name": row[5],
                "old_value": row[6],
                "new_value": row[7],
                "previous_hash": row[9],
                "expected_previous_hash": prev,
                "event_hash": row[10],
                "expected_hash": expected_hash,
                "link_ok": link_ok,
                "hash_ok": hash_ok,
                "status": "Valid" if row_ok else "Tampered / Broken",
            }
        )
        prev = row[10]

    if first_failure is not None:
        return False, first_failure, details
    return True, f"Verified {len(rows)} audit events.", details


def verify_detailed(meta_path: str | Path) -> tuple[bool, str, list[dict[str, Any]]]:
    """Verify the audit chain and return per-event verification status."""
    with sqlite3.connect(meta_path) as con:
        rows = con.execute(
            """
            SELECT id, event_time, actor, table_name, record_key, field_name,
                   old_value, new_value, reason, previous_hash, event_hash
            FROM audit_events
            ORDER BY id
            """
        ).fetchall()
    return _verify_rows(rows)


def verify(meta_path: str | Path) -> tuple[bool, str]:
    """Verify the SHA-256 hash chain stored in `meta_path`."""
    ok, msg, _ = verify_detailed(meta_path)
    return ok, msg


def simulate_tamper_demo(
    meta_path: str | Path, tamper_position: int = 0
) -> tuple[int, bool, str, list[dict[str, Any]]]:
    """Run a non-destructive tamper simulation on an in-memory copy of the audit log.

    If no audit events exist yet in `meta_path`, creates a 3-event sample chain in
    memory so users can still demonstrate tamper detection safely.
    """
    with sqlite3.connect(meta_path) as con:
        rows = con.execute(
            """
            SELECT id, event_time, actor, table_name, record_key, field_name,
                   old_value, new_value, reason, previous_hash, event_hash
            FROM audit_events
            ORDER BY id
            """
        ).fetchall()

    if not rows:
        sample_con = sqlite3.connect(":memory:")
        init_meta(":memory:")  # no-op check; initialise sample DB directly
        sample_con.executescript(
            """
            CREATE TABLE audit_events (
                id INTEGER PRIMARY KEY,
                event_time TEXT,
                actor TEXT,
                table_name TEXT,
                record_key TEXT,
                field_name TEXT,
                old_value TEXT,
                new_value TEXT,
                reason TEXT,
                previous_hash TEXT,
                event_hash TEXT
            );
            """
        )
        prev = "GENESIS"
        sample_events = [
            ("2026-01-10T09:15:00", "operator_01", "orders", "104", "shipping_fee", "40.0", "0.0", "Waived shipping"),
            ("2026-01-10T09:20:00", "operator_01", "orders", "209", "discount_rate", "0.0", "0.15", "Loyalty discount"),
            ("2026-01-10T09:25:00", "operator_02", "payments", "209", "payment_status", "Paid", "Refunded", "Customer return"),
        ]
        for ts, actor, tbl, rk, fld, old_v, new_v, rsn in sample_events:
            payload = {
                "event_time": ts,
                "actor": actor,
                "table_name": tbl,
                "record_key": rk,
                "field_name": fld,
                "old_value": old_v,
                "new_value": new_v,
                "reason": rsn,
                "previous_hash": prev,
            }
            ev_hash = digest(payload)
            sample_con.execute(
                """
                INSERT INTO audit_events (
                    event_time, actor, table_name, record_key, field_name,
                    old_value, new_value, reason, previous_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, actor, tbl, rk, fld, old_v, new_v, rsn, prev, ev_hash),
            )
            prev = ev_hash
        rows = sample_con.execute(
            """
            SELECT id, event_time, actor, table_name, record_key, field_name,
                   old_value, new_value, reason, previous_hash, event_hash
            FROM audit_events
            ORDER BY id
            """
        ).fetchall()
        sample_con.close()

    idx = max(0, min(tamper_position, len(rows) - 1))
    mutated_rows = [list(r) for r in rows]
    mutated_rows[idx][7] = f"{mutated_rows[idx][7]} [TAMPERED]"
    tampered_id = int(mutated_rows[idx][0])
    ok, msg, details = _verify_rows([tuple(r) for r in mutated_rows])
    return tampered_id, ok, msg, details


def audit_df(meta_path: str | Path) -> pd.DataFrame:
    """Return recorded audit events ordered newest-first."""
    with sqlite3.connect(meta_path) as con:
        return pd.read_sql_query(
            """
            SELECT id, event_time, actor, table_name, record_key, field_name,
                   old_value, new_value, reason, event_hash
            FROM audit_events
            ORDER BY id DESC
            """,
            con,
        )


def baseline_df(meta_path: str | Path) -> pd.DataFrame:
    """Return saved baseline inventory ordered newest-first."""
    with sqlite3.connect(meta_path) as con:
        return pd.read_sql_query(
            """
            SELECT id, db_label, table_name, key_column, created_at, row_count
            FROM baselines
            ORDER BY id DESC
            """,
            con,
        )


def update_record(
    db_path: str | Path,
    meta_path: str | Path,
    table: str,
    keycol: str,
    keyval: Any,
    field: str,
    new: Any,
    actor: str,
    reason: str,
) -> tuple[Any, Any]:
    """Apply a controlled edit to a base table and append a hash-chained audit event."""
    if object_type(db_path, table) == "view":
        raise ValueError("Views are read-only; select a base table to modify records.")

    info = {col["name"]: col for col in table_info(db_path, table)}
    if field not in info or field == keycol:
        raise ValueError("Choose a valid non-key field.")

    if hasattr(keyval, "item"):
        keyval = keyval.item()
    if isinstance(keyval, (bytearray, memoryview)):
        keyval = bytes(keyval)

    typ = (info[field]["type"] or "").upper()
    try:
        if "INT" in typ:
            value: Any = int(new)
        elif any(tok in typ for tok in ("REAL", "FLOA", "DOUB", "NUM")):
            value = float(new)
        else:
            value = str(new)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Value is invalid for column type {typ or 'TEXT'}.") from exc

    with connect(db_path) as con:
        row = con.execute(
            f"SELECT {q(field)} FROM {q(table)} WHERE {q(keycol)} = ?",
            (keyval,),
        ).fetchone()
        if row is None:
            raise ValueError(
                f"Record not found: {keycol}={keyval!r}. Check that the identifier is unique and exists."
            )
        old = row[0]
        con.execute(
            f"UPDATE {q(table)} SET {q(field)} = ? WHERE {q(keycol)} = ?",
            (value, keyval),
        )
        if con.total_changes == 0:
            raise ValueError("The database did not update the selected record.")

    append_audit(meta_path, actor, table, keyval, field, old, value, reason)
    return old, value


def numeric_columns(path: str | Path, table: str) -> list[str]:
    """Return column names whose declared SQLite affinity or sampled values are numeric."""
    cols = table_info(path, table)
    declared = [
        col["name"]
        for col in cols
        if any(tok in (col["type"] or "").upper() for tok in ("INT", "REAL", "FLOA", "DOUB", "NUM"))
    ]
    if declared:
        return declared
    # Views / typeless expressions may omit declared types; infer from sample rows.
    sample = read_table(path, table, limit=100)
    return [
        col
        for col in sample.columns
        if pd.api.types.is_numeric_dtype(sample[col])
    ]


def check_relational_integrity(db_path: str | Path) -> dict[str, pd.DataFrame]:
    """Run foreign-key verification and relational business-rule checks."""
    with connect(db_path) as con:
        fk_rows = con.execute("PRAGMA foreign_key_check").fetchall()
        fk_df = pd.DataFrame(
            [
                {
                    "table": r[0],
                    "rowid": r[1],
                    "parent_table": r[2],
                    "fk_index": r[3],
                }
                for r in fk_rows
            ]
        )

        tables = set(list_tables(db_path, include_views=False))
        checks: list[dict[str, Any]] = [
            {
                "rule": "Foreign Key Constraints (PRAGMA foreign_key_check)",
                "violations": len(fk_df),
                "status": "Pass" if fk_df.empty else "Fail",
            }
        ]
        issues: list[dict[str, Any]] = []

        if {"orders", "order_items", "payments"}.issubset(tables):
            mismatch_rows = con.execute(
                """
                SELECT
                    o.order_id,
                    o.order_status,
                    ROUND(MAX(0.0, COALESCE(SUM(oi.line_total), 0.0) * (1.0 - o.discount_rate) + o.shipping_fee), 2) AS expected_total,
                    ROUND(COALESCE(p.payment_amount, 0.0), 2) AS payment_amount,
                    COALESCE(p.payment_status, 'Missing') AS payment_status
                FROM orders o
                LEFT JOIN order_items oi ON oi.order_id = o.order_id
                LEFT JOIN payments p ON p.order_id = o.order_id
                GROUP BY o.order_id
                HAVING ABS(payment_amount - expected_total) > 0.05
                """
            ).fetchall()
            checks.append(
                {
                    "rule": "Payment amount matches item total - discount + shipping",
                    "violations": len(mismatch_rows),
                    "status": "Pass" if not mismatch_rows else "Fail",
                }
            )
            for r in mismatch_rows:
                issues.append(
                    {
                        "rule": "Payment Total Mismatch",
                        "record_ref": f"order_id={r['order_id']}",
                        "details": (
                            f"expected={r['expected_total']}, paid={r['payment_amount']} "
                            f"(order_status={r['order_status']}, payment_status={r['payment_status']})"
                        ),
                    }
                )

            ret_rows = con.execute(
                """
                SELECT o.order_id, o.order_status, p.payment_status, p.payment_amount
                FROM orders o
                JOIN payments p ON p.order_id = o.order_id
                WHERE o.order_status = 'Returned' AND p.payment_status != 'Refunded'
                """
            ).fetchall()
            checks.append(
                {
                    "rule": "Returned orders must have Refunded payment status",
                    "violations": len(ret_rows),
                    "status": "Pass" if not ret_rows else "Fail",
                }
            )
            for r in ret_rows:
                issues.append(
                    {
                        "rule": "Returned Order Not Refunded",
                        "record_ref": f"order_id={r['order_id']}",
                        "details": f"order_status=Returned, payment_status={r['payment_status']}, amount={r['payment_amount']}",
                    }
                )

            cancel_rows = con.execute(
                """
                SELECT o.order_id, o.order_status, p.payment_status, p.payment_amount
                FROM orders o
                JOIN payments p ON p.order_id = o.order_id
                WHERE o.order_status = 'Cancelled' AND p.payment_status = 'Paid'
                """
            ).fetchall()
            checks.append(
                {
                    "rule": "Cancelled orders must not remain Paid",
                    "violations": len(cancel_rows),
                    "status": "Pass" if not cancel_rows else "Fail",
                }
            )
            for r in cancel_rows:
                issues.append(
                    {
                        "rule": "Cancelled Order Still Paid",
                        "record_ref": f"order_id={r['order_id']}",
                        "details": f"order_status=Cancelled, payment_status=Paid, amount={r['payment_amount']}",
                    }
                )

            item_rows = con.execute(
                """
                SELECT item_id, order_id, quantity, unit_price, line_total
                FROM order_items
                WHERE quantity <= 0 OR unit_price < 0 OR ABS(line_total - ROUND(quantity * unit_price, 2)) > 0.05
                """
            ).fetchall()
            checks.append(
                {
                    "rule": "Order item quantity > 0, unit_price >= 0, line_total = qty * price",
                    "violations": len(item_rows),
                    "status": "Pass" if not item_rows else "Fail",
                }
            )
            for r in item_rows:
                issues.append(
                    {
                        "rule": "Order Item Arithmetic / Bound Error",
                        "record_ref": f"item_id={r['item_id']} (order_id={r['order_id']})",
                        "details": f"qty={r['quantity']}, unit_price={r['unit_price']}, line_total={r['line_total']}",
                    }
                )

    return {
        "checks": pd.DataFrame(checks),
        "issues": pd.DataFrame(issues, columns=["rule", "record_ref", "details"]),
        "fk_violations": fk_df,
    }


def _sanitize_columns(columns: list[Any]) -> list[str]:
    """Sanitise and deduplicate imported dataframe column names for SQLite."""
    seen: dict[str, int] = {}
    cleaned: list[str] = []
    for idx, col in enumerate(columns, 1):
        base = re.sub(r"[^A-Za-z0-9_]+", "_", str(col).strip()).strip("_") or f"col_{idx}"
        if base[0].isdigit():
            base = f"col_{base}"
        count = seen.get(base, 0) + 1
        seen[base] = count
        cleaned.append(base if count == 1 else f"{base}_{count}")
    return cleaned


def import_file(upload: Any, db_path: str | Path, sheet: int = 0) -> tuple[str, int]:
    """Import an uploaded CSV or Excel file into SQLite and return `(table_name, row_count)`."""
    name_raw = getattr(upload, "name", "imported_data")
    df = (
        pd.read_csv(upload)
        if name_raw.lower().endswith(".csv")
        else pd.read_excel(upload, sheet_name=sheet)
    )
    if df.empty:
        raise ValueError("File has no data rows.")

    df.columns = _sanitize_columns(list(df.columns))
    table_name = re.sub(r"[^A-Za-z0-9_]+", "_", Path(name_raw).stem.lower()).strip("_")
    table_name = (table_name[:40] if table_name else "imported_data")
    if table_name[0].isdigit():
        table_name = f"tbl_{table_name}"

    with sqlite3.connect(db_path) as con:
        df.to_sql(table_name, con, if_exists="replace", index=False)
    return table_name, len(df)


def run_readonly_sql(
    db_path: str | Path, query: str, max_rows: int = 500
) -> pd.DataFrame:
    """Execute a read-only SQL query (`SELECT`, `WITH`, `PRAGMA`, `EXPLAIN`)."""
    cleaned = query.strip().rstrip(";").strip()
    if not cleaned:
        raise ValueError("Enter a SQL query to run.")
    if ";" in cleaned:
        raise ValueError("Only a single read-only SQL statement is permitted.")
    first_word = cleaned.split(None, 1)[0].upper()
    if first_word not in {"SELECT", "WITH", "PRAGMA", "EXPLAIN"}:
        raise ValueError(
            "Only read-only queries (SELECT, WITH, PRAGMA, EXPLAIN) are allowed here."
        )

    uri = f"file:{Path(db_path).resolve().as_posix()}?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=20)
    try:
        df = pd.read_sql_query(cleaned, con)
    finally:
        con.close()
    return df.head(int(max_rows))


def simulate_external_modification(
    db_path: str | Path,
    scenario: str = "inflate_payment",
    target_table: str | None = None,
) -> str:
    """Apply an unlogged SQL modification directly to `db_path` (no audit log entry).

    Used to demonstrate how DBTrace detects external tampering via baseline diffs,
    anomaly screening, and relational business-rule verification.
    """
    tables = set(list_tables(db_path, include_views=False))
    with connect(db_path) as con:
        if scenario == "modify_selected" and target_table:
            tbl = "payments" if target_table == "order_summary" and "payments" in tables else target_table
            if tbl in tables:
                pk = primary_key(db_path, tbl)
                cols_info = table_info(db_path, tbl)
                non_pk_nums = [c for c in numeric_columns(db_path, tbl) if c != pk]
                non_pk_text = [c["name"] for c in cols_info if c["name"] != pk and c["name"] not in non_pk_nums]
                key_col = pk or (cols_info[0]["name"] if cols_info else None)
                if key_col and (non_pk_nums or non_pk_text):
                    field = non_pk_nums[0] if non_pk_nums else non_pk_text[0]
                    row = con.execute(
                        f"SELECT {q(key_col)}, {q(field)} FROM {q(tbl)} LIMIT 1"
                    ).fetchone()
                    if row:
                        old_val = row[1]
                        if field in non_pk_nums and old_val is not None:
                            new_val: Any = round(float(old_val) + 1000.0, 2)
                        else:
                            s = str(old_val or "")
                            new_val = s[:-6] if s.endswith(" [EXT]") else f"{s} [EXT]"
                        con.execute(
                            f"UPDATE {q(tbl)} SET {q(field)} = ? WHERE {q(key_col)} = ?",
                            (new_val, row[0]),
                        )
                        return (
                            f"External UPDATE on `{tbl}` ({key_col}={row[0]}): "
                            f"{field} {old_val} → {new_val} (no audit entry written)."
                        )

        if {"orders", "order_items", "payments"}.issubset(tables):
            if scenario == "inflate_payment":
                row = con.execute(
                    "SELECT payment_id, order_id, payment_amount FROM payments ORDER BY payment_id LIMIT 1"
                ).fetchone()
                if not row:
                    raise ValueError("No rows found in `payments`.")
                new_amt = round(float(row["payment_amount"]) + 18500.0, 2)
                con.execute(
                    "UPDATE payments SET payment_amount = ? WHERE payment_id = ?",
                    (new_amt, row["payment_id"]),
                )
                return (
                    f"External UPDATE on `payments` (payment_id={row['payment_id']}, "
                    f"order_id={row['order_id']}): payment_amount {row['payment_amount']} → {new_amt} "
                    "(no audit entry written)."
                )

            if scenario == "unrefunded_return":
                row = con.execute(
                    """
                    SELECT o.order_id, o.order_status, p.payment_status
                    FROM orders o
                    JOIN payments p ON p.order_id = o.order_id
                    WHERE o.order_status != 'Returned' AND p.payment_status = 'Paid'
                    ORDER BY o.order_id LIMIT 1
                    """
                ).fetchone()
                if not row:
                    raise ValueError("No suitable paid order found to mark Returned.")
                con.execute(
                    "UPDATE orders SET order_status = 'Returned' WHERE order_id = ?",
                    (row["order_id"],),
                )
                return (
                    f"External UPDATE on `orders` (order_id={row['order_id']}): "
                    "order_status changed to 'Returned' while payment remained 'Paid' "
                    "(no audit entry written)."
                )

            if scenario == "insert_suspicious_order":
                cust = con.execute("SELECT customer_id FROM customers ORDER BY customer_id LIMIT 1").fetchone()
                prod = con.execute("SELECT product_id FROM products ORDER BY product_id LIMIT 1").fetchone()
                if not cust or not prod:
                    raise ValueError("Missing customer or product reference rows.")
                max_oid = con.execute("SELECT COALESCE(MAX(order_id), 0) FROM orders").fetchone()[0]
                max_iid = con.execute("SELECT COALESCE(MAX(item_id), 0) FROM order_items").fetchone()[0]
                max_pid = con.execute("SELECT COALESCE(MAX(payment_id), 0) FROM payments").fetchone()[0]
                new_oid = int(max_oid) + 1
                now_str = datetime.datetime.now().isoformat(timespec="minutes")
                con.execute(
                    "INSERT INTO orders VALUES (?, ?, ?, 'Processing', 2500.0, 0.0)",
                    (new_oid, cust["customer_id"], now_str),
                )
                con.execute(
                    "INSERT INTO order_items VALUES (?, ?, ?, 40, 1500.0, 60000.0)",
                    (int(max_iid) + 1, new_oid, prod["product_id"]),
                )
                con.execute(
                    "INSERT INTO payments VALUES (?, ?, 'Card', 62500.0, 'Paid', ?)",
                    (int(max_pid) + 1, new_oid, f"EXT{new_oid:08d}"),
                )
                return (
                    f"External INSERT across `orders`/`order_items`/`payments` for order_id={new_oid} "
                    "(item_count=40, total_amount=62500.0, no audit entry written)."
                )

            if scenario == "delete_last_payment":
                row = con.execute(
                    "SELECT payment_id, order_id, payment_amount FROM payments ORDER BY payment_id DESC LIMIT 1"
                ).fetchone()
                if not row:
                    raise ValueError("No rows found in `payments`.")
                con.execute("DELETE FROM payments WHERE payment_id = ?", (row["payment_id"],))
                return (
                    f"External DELETE on `payments` (payment_id={row['payment_id']}, "
                    f"order_id={row['order_id']}, amount={row['payment_amount']}, no audit entry written)."
                )

            raise ValueError(f"Unknown simulation scenario: {scenario}")

        # Fallback for custom uploaded SQLite databases without the demo schema
        for tbl in sorted(tables):
            nums = numeric_columns(db_path, tbl)
            pk = primary_key(db_path, tbl)
            non_pk_nums = [c for c in nums if c != pk]
            if pk and non_pk_nums:
                target_col = non_pk_nums[0]
                row = con.execute(
                    f"SELECT {q(pk)}, {q(target_col)} FROM {q(tbl)} LIMIT 1"
                ).fetchone()
                if row and row[1] is not None:
                    new_val = float(row[1]) + 1000.0
                    con.execute(
                        f"UPDATE {q(tbl)} SET {q(target_col)} = ? WHERE {q(pk)} = ?",
                        (new_val, row[0]),
                    )
                    return (
                        f"External UPDATE on `{tbl}` ({pk}={row[0]}): "
                        f"{target_col} {row[1]} → {new_val} (no audit entry written)."
                    )
        raise ValueError("No editable table with a primary key and numeric column was found.")


def build_forensic_report(
    db_path: str | Path, meta_path: str | Path, db_label: str
) -> tuple[str, str]:
    """Generate combined Markdown and HTML forensic investigation reports."""
    generated_at = datetime.datetime.now().isoformat(timespec="seconds")
    objs = list_objects(db_path, include_views=True)
    obj_rows = [
        {"Object": o["name"], "Type": o["type"].upper(), "Rows": row_count(db_path, o["name"])}
        for o in objs
    ]
    obj_df = pd.DataFrame(obj_rows)

    rel = check_relational_integrity(db_path)
    ok, verify_msg, _ = verify_detailed(meta_path)
    baselines = baseline_df(meta_path)
    audits = audit_df(meta_path).head(20)
    with sqlite3.connect(meta_path) as con:
        exps = pd.read_sql_query("SELECT * FROM experiments ORDER BY id DESC LIMIT 20", con)

    def _md_table(df: pd.DataFrame, empty_msg: str) -> str:
        if df.empty:
            return f"_{empty_msg}_\n"
        headers = " | ".join(str(c) for c in df.columns)
        sep = " | ".join("---" for _ in df.columns)
        lines = [f"| {headers} |", f"| {sep} |"]
        for _, r in df.iterrows():
            vals = " | ".join(str(v).replace("|", "\\|").replace("\n", " ") for v in r.values)
            lines.append(f"| {vals} |")
        return "\n".join(lines) + "\n"

    md_parts = [
        "# DBTrace Forensic & Integrity Report",
        "",
        f"- **Generated:** `{generated_at}`",
        f"- **Database source:** `{db_label}` (`{Path(db_path).name}`)",
        f"- **Audit chain status:** {'VALID' if ok else 'BROKEN'} — {verify_msg}",
        "",
        "## 1. Database Objects",
        _md_table(obj_df, "No tables or views found."),
        "## 2. Relational & Business-Rule Integrity",
        _md_table(rel["checks"], "No relational checks available."),
    ]
    if not rel["issues"].empty:
        md_parts.extend(["### Detected Relational Issues", _md_table(rel["issues"].head(50), "None")])

    md_parts.extend(
        [
            "## 3. Saved Baselines",
            _md_table(baselines, "No baselines saved yet."),
            "## 4. Recent Audit Events (Top 20)",
            _md_table(audits, "No audit events recorded."),
            "## 5. Recent Benchmark Experiments (Top 20)",
            _md_table(exps, "No experiment runs recorded."),
        ]
    )
    md_text = "\n".join(md_parts)

    def _html_table(df: pd.DataFrame, empty_msg: str) -> str:
        if df.empty:
            return f"<p><em>{html.escape(empty_msg)}</em></p>"
        return df.to_html(index=False, border=0, classes="tbl")

    status_badge = (
        '<span class="badge ok">VALID</span>'
        if ok
        else '<span class="badge fail">BROKEN</span>'
    )
    html_text = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DBTrace Forensic Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0b1220; color:#e5edf7; margin:32px auto; max-width:1100px; padding:0 20px; }}
  h1, h2, h3 {{ color:#75ded1; }}
  .meta {{ background:#142238; border:1px solid #29405d; border-radius:10px; padding:16px; margin-bottom:24px; }}
  .badge {{ padding:3px 9px; border-radius:6px; font-weight:600; font-size:0.85rem; }}
  .badge.ok {{ background:#065f46; color:#a7f3d0; }}
  .badge.fail {{ background:#7f1d1d; color:#fecaca; }}
  table.tbl {{ width:100%; border-collapse:collapse; margin:12px 0 24px; background:#142238; font-size:0.9rem; }}
  table.tbl th, table.tbl td {{ border:1px solid #29405d; padding:8px 10px; text-align:left; }}
  table.tbl th {{ background:#101a2b; color:#75ded1; }}
</style>
</head>
<body>
  <h1>DBTrace Forensic &amp; Integrity Report</h1>
  <div class="meta">
    <div><strong>Generated:</strong> {html.escape(generated_at)}</div>
    <div><strong>Database Source:</strong> {html.escape(db_label)} ({html.escape(Path(db_path).name)})</div>
    <div><strong>Audit Chain Status:</strong> {status_badge} {html.escape(verify_msg)}</div>
  </div>
  <h2>1. Database Objects</h2>
  {_html_table(obj_df, "No tables or views found.")}
  <h2>2. Relational &amp; Business-Rule Integrity</h2>
  {_html_table(rel["checks"], "No relational checks available.")}
  {"<h3>Detected Relational Issues</h3>" + _html_table(rel["issues"].head(50), "None") if not rel["issues"].empty else ""}
  <h2>3. Saved Baselines</h2>
  {_html_table(baselines, "No baselines saved yet.")}
  <h2>4. Recent Audit Events (Top 20)</h2>
  {_html_table(audits, "No audit events recorded.")}
  <h2>5. Recent Benchmark Experiments (Top 20)</h2>
  {_html_table(exps, "No experiment runs recorded.")}
</body>
</html>"""
    return md_text, html_text
