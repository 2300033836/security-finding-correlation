import json
from datetime import datetime, timezone

from database.db import get_connection


def _decode_json(value):
    if isinstance(value, str):
        return json.loads(value)
    return value


def _source_tools(finding):
    tools = finding.get("source_tools")
    if not tools:
        tools = finding.get("source_tool") or finding.get("tool") or []
    if isinstance(tools, str):
        tools = tools.split(",")
    return [str(tool).strip() for tool in tools if str(tool).strip()]


def ensure_scan_runs_table():
    connection = get_connection()
    cursor = None

    try:
        cursor = connection.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_runs (
                id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                user_id BIGINT UNSIGNED NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                findings_json JSON NOT NULL,
                duplicate_pairs_json JSON NULL,
                correlations_json JSON NOT NULL,
                summary_json JSON NOT NULL,
                tools_json JSON NOT NULL,
                PRIMARY KEY (id),
                KEY idx_scan_runs_user_id (user_id, id)
            ) ENGINE=InnoDB
              DEFAULT CHARACTER SET utf8mb4
              COLLATE utf8mb4_unicode_ci
        """)
        cursor.execute(
            "SHOW COLUMNS FROM scan_runs LIKE %s",
            ("duplicate_pairs_json",)
        )
        if cursor.fetchone() is None:
            cursor.execute("""
                ALTER TABLE scan_runs
                ADD COLUMN duplicate_pairs_json JSON NULL
                AFTER findings_json
            """)
        connection.commit()
    finally:
        if cursor is not None:
            cursor.close()
        connection.close()


def save_scan_run(user_id, result):
    findings = result.get("merged_findings", [])
    correlations = result.get("correlations", [])
    tools = sorted({
        tool
        for finding in findings
        for tool in _source_tools(finding)
    })
    summary = {
        "original_findings": result.get("original_count", 0),
        "duplicate_matches": len(result.get("duplicate_pairs", [])),
        "consolidated_findings": len(findings),
        "correlations": len(correlations)
    }

    ensure_scan_runs_table()
    connection = get_connection()
    cursor = None

    try:
        cursor = connection.cursor()
        cursor.execute("""
            INSERT INTO scan_runs (
                user_id,
                findings_json,
                duplicate_pairs_json,
                correlations_json,
                summary_json,
                tools_json
            )
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (
            user_id,
            json.dumps(findings, ensure_ascii=False),
            json.dumps([
                {
                    **pair,
                    "review_status": pair.get("review_status", "pending")
                }
                for pair in result.get("duplicate_pairs", [])
            ], ensure_ascii=False),
            json.dumps(correlations, ensure_ascii=False),
            json.dumps(summary),
            json.dumps(tools)
        ))
        connection.commit()
        return cursor.lastrowid
    finally:
        if cursor is not None:
            cursor.close()
        connection.close()


def get_latest_duplicate_pairs_for_user(user_id):
    ensure_scan_runs_table()
    connection = get_connection()
    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("""
            SELECT id, duplicate_pairs_json
            FROM scan_runs
            WHERE user_id = %s
            ORDER BY id DESC
            LIMIT 1
        """, (user_id,))
        row = cursor.fetchone()
        if row is None:
            return []

        pairs = _decode_json(row.get("duplicate_pairs_json")) or []
        return [
            {**pair, "scan_run_id": row["id"]}
            for pair in pairs
        ]
    finally:
        if cursor is not None:
            cursor.close()
        connection.close()


def update_duplicate_review(
    scan_run_id,
    user_id,
    finding1_id,
    finding2_id,
    review_status
):
    if review_status not in {
        "pending",
        "confirmed_duplicate",
        "not_duplicate"
    }:
        raise ValueError("Unsupported duplicate review status.")

    ensure_scan_runs_table()
    connection = get_connection()
    cursor = None

    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT duplicate_pairs_json
            FROM scan_runs
            WHERE id = %s AND user_id = %s
            FOR UPDATE
        """, (scan_run_id, user_id))
        row = cursor.fetchone()
        if row is None:
            return False

        pairs = _decode_json(row[0]) or []
        target_ids = frozenset((finding1_id, finding2_id))

        for pair in pairs:
            if frozenset((
                pair.get("finding1"),
                pair.get("finding2")
            )) == target_ids:
                pair["review_status"] = review_status
                pair["reviewed_at"] = (
                    datetime.now(timezone.utc).isoformat()
                    if review_status != "pending"
                    else None
                )
                cursor.execute("""
                    UPDATE scan_runs
                    SET duplicate_pairs_json = %s
                    WHERE id = %s AND user_id = %s
                """, (
                    json.dumps(pairs, ensure_ascii=False),
                    scan_run_id,
                    user_id
                ))
                connection.commit()
                return True

        return False
    finally:
        if cursor is not None:
            cursor.close()
        connection.close()


def list_scan_runs_for_user(user_id):
    ensure_scan_runs_table()
    connection = get_connection()
    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("""
            SELECT
                id,
                created_at,
                summary_json,
                tools_json
            FROM scan_runs
            WHERE user_id = %s
            ORDER BY id DESC
        """, (user_id,))
        rows = cursor.fetchall()
        for row in rows:
            row["created_at"] = row["created_at"].strftime("%Y-%m-%d %H:%M:%S")
            row["summary"] = _decode_json(row.pop("summary_json"))
            row["tools"] = _decode_json(row.pop("tools_json"))
        return rows
    finally:
        if cursor is not None:
            cursor.close()
        connection.close()


def get_scan_run_for_user(run_id, user_id):
    ensure_scan_runs_table()
    connection = get_connection()
    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("""
            SELECT
                id,
                created_at,
                findings_json,
                correlations_json,
                summary_json,
                tools_json
            FROM scan_runs
            WHERE id = %s AND user_id = %s
            LIMIT 1
        """, (run_id, user_id))
        row = cursor.fetchone()
        if row is None:
            return None

        row["created_at"] = row["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        row["findings"] = _decode_json(row.pop("findings_json"))
        row["correlations"] = _decode_json(row.pop("correlations_json"))
        row["summary"] = _decode_json(row.pop("summary_json"))
        row["tools"] = _decode_json(row.pop("tools_json"))
        return row
    finally:
        if cursor is not None:
            cursor.close()
        connection.close()
