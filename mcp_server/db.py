"""SQLite persistence for syscope alerts, allowlist rules, process baselines, and collector state."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = ROOT_DIR / "data" / "alerts.db"

DEFAULT_ALLOWLIST: list[tuple[str, str, str]] = [
    ("curl", "/.ssh/known_hosts", "Default SSH known_hosts lookup by curl"),
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def alert_target(alert: dict) -> str:
    """Return a concise target string for an alert."""
    if alert.get("path"):
        return str(alert["path"])
    if alert.get("name"):
        return str(alert["name"])
    if "target_pid" in alert:
        return f"pid:{alert['target_pid']}"
    if alert.get("daddr") is not None:
        return f"{alert.get('daddr')}:{alert.get('dport')}"
    return ""


def init_db(db_path: Path | None = None) -> sqlite3.Connection:
    """Open the SQLite database, ensure schema and migrations exist, and seed default allowlist."""
    target_path = DEFAULT_DB_PATH if db_path is None else db_path
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path), timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            severity TEXT NOT NULL,
            reason TEXT NOT NULL,
            pid INTEGER NOT NULL,
            ppid INTEGER NOT NULL,
            uid INTEGER,
            comm TEXT NOT NULL,
            target TEXT,
            argv TEXT,
            risk_score INTEGER DEFAULT 0,
            lineage TEXT DEFAULT '',
            payload_json TEXT NOT NULL
        )
        """
    )
    # Safe migration for pre-existing alerts tables
    for col_def in (
        "risk_score INTEGER DEFAULT 0",
        "lineage TEXT DEFAULT ''",
    ):
        try:
            conn.execute(f"ALTER TABLE alerts ADD COLUMN {col_def}")
        except sqlite3.OperationalError:
            pass

    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity)")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS allowlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            comm TEXT NOT NULL,
            target TEXT NOT NULL,
            reason TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            UNIQUE(comm, target)
        )
        """
    )
    # Seed default allowlist only if table is empty
    existing = conn.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0]
    if existing == 0:
        now = _utc_now()
        conn.executemany(
            "INSERT OR IGNORE INTO allowlist (comm, target, reason, created_at) VALUES (?, ?, ?, ?)",
            [(c, t, r, now) for c, t, r in DEFAULT_ALLOWLIST],
        )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS process_baseline (
            parent_comm TEXT NOT NULL,
            comm TEXT NOT NULL,
            seen_count INTEGER NOT NULL DEFAULT 1,
            last_seen TEXT NOT NULL,
            PRIMARY KEY (parent_comm, comm)
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS collector_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            pid INTEGER,
            status TEXT NOT NULL DEFAULT 'stopped',
            comm_filter TEXT,
            started_at TEXT,
            last_heartbeat TEXT,
            events_processed INTEGER NOT NULL DEFAULT 0,
            alerts_generated INTEGER NOT NULL DEFAULT 0,
            last_error TEXT DEFAULT ''
        )
        """
    )
    conn.commit()
    return conn


def save_alerts(alerts: list[dict], db_path: Path | None = None) -> int:
    """Persist security alerts to SQLite and return inserted row count."""
    if not alerts:
        return 0
    ts = _utc_now()
    rows = [
        (
            ts,
            a.get("severity", "UNKNOWN"),
            a.get("reason", ""),
            int(a.get("pid", 0)),
            int(a.get("ppid", 0)),
            a.get("uid"),
            a.get("comm", ""),
            alert_target(a),
            a.get("argv"),
            int(a.get("risk_score", 0)),
            str(a.get("lineage", "")),
            json.dumps(a),
        )
        for a in alerts
    ]
    conn = init_db(db_path)
    try:
        conn.executemany(
            """
            INSERT INTO alerts (
                timestamp, severity, reason, pid, ppid, uid, comm, target, argv,
                risk_score, lineage, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()
    return len(rows)


def query_alerts_db(
    since_minutes: int = 60,
    severity: str | None = None,
    comm: str | None = None,
    limit: int = 50,
    db_path: Path | None = None,
) -> list[dict]:
    """Query persisted alerts from SQLite newest-first."""
    since_minutes = max(1, since_minutes)
    limit = max(1, min(limit, 500))
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=since_minutes)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    clauses = ["timestamp >= ?"]
    params: list[object] = [cutoff]
    if severity:
        clauses.append("severity = ?")
        params.append(severity.upper())
    if comm:
        clauses.append("comm = ?")
        params.append(comm)
    params.append(limit)

    sql = (
        "SELECT id, timestamp, payload_json FROM alerts "
        f"WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT ?"
    )
    conn = init_db(db_path)
    try:
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()

    alerts: list[dict] = []
    for row_id, ts, payload_json in rows:
        item: dict = {"id": row_id, "timestamp": ts}
        try:
            item.update(json.loads(payload_json))
        except json.JSONDecodeError:
            pass
        alerts.append(item)
    return alerts


def get_allowlist_pairs(db_path: Path | None = None) -> list[tuple[str, str]]:
    """Return persistent allowlist rules as (comm, target) pairs."""
    conn = init_db(db_path)
    try:
        rows = conn.execute("SELECT comm, target FROM allowlist ORDER BY id ASC").fetchall()
    finally:
        conn.close()
    return [(r[0], r[1]) for r in rows]


def list_allowlist_rules(db_path: Path | None = None) -> list[dict]:
    """Return full persistent allowlist rules."""
    conn = init_db(db_path)
    try:
        rows = conn.execute(
            "SELECT id, comm, target, reason, created_at FROM allowlist ORDER BY id ASC"
        ).fetchall()
    finally:
        conn.close()
    return [
        {"id": r[0], "comm": r[1], "target": r[2], "reason": r[3], "created_at": r[4]}
        for r in rows
    ]


def add_allowlist_rule(
    comm: str,
    target: str,
    reason: str = "",
    db_path: Path | None = None,
) -> dict:
    """Insert or update a persistent allowlist rule."""
    conn = init_db(db_path)
    try:
        now = _utc_now()
        conn.execute(
            """
            INSERT INTO allowlist (comm, target, reason, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(comm, target) DO UPDATE SET reason = excluded.reason
            """,
            (comm, target, reason, now),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id, comm, target, reason, created_at FROM allowlist WHERE comm = ? AND target = ?",
            (comm, target),
        ).fetchone()
    finally:
        conn.close()
    return {
        "id": row[0],
        "comm": row[1],
        "target": row[2],
        "reason": row[3],
        "created_at": row[4],
    }


def remove_allowlist_rule(
    rule_id: int | None = None,
    comm: str | None = None,
    target: str | None = None,
    db_path: Path | None = None,
) -> int:
    """Remove allowlist rule(s) by id or (comm, target). Returns deleted row count."""
    conn = init_db(db_path)
    try:
        if rule_id is not None:
            cur = conn.execute("DELETE FROM allowlist WHERE id = ?", (rule_id,))
        elif comm and target:
            cur = conn.execute(
                "DELETE FROM allowlist WHERE comm = ? AND target = ?",
                (comm, target),
            )
        else:
            return 0
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def record_baseline_edges(
    edges: list[tuple[str, str]],
    db_path: Path | None = None,
) -> None:
    """Record observed (parent_comm, comm) process edges into baseline table."""
    if not edges:
        return
    now = _utc_now()
    conn = init_db(db_path)
    try:
        conn.executemany(
            """
            INSERT INTO process_baseline (parent_comm, comm, seen_count, last_seen)
            VALUES (?, ?, 1, ?)
            ON CONFLICT(parent_comm, comm) DO UPDATE SET
                seen_count = seen_count + 1,
                last_seen = excluded.last_seen
            """,
            [(p, c, now) for p, c in edges if p and c],
        )
        conn.commit()
    finally:
        conn.close()


def get_known_edges(db_path: Path | None = None) -> set[tuple[str, str]]:
    """Return set of previously observed (parent_comm, comm) pairs."""
    conn = init_db(db_path)
    try:
        rows = conn.execute(
            "SELECT parent_comm, comm FROM process_baseline"
        ).fetchall()
    finally:
        conn.close()
    return {(r[0], r[1]) for r in rows}


def update_collector_state(
    status: str,
    pid: int | None = None,
    comm_filter: str | None = None,
    started_at: str | None = None,
    events_delta: int = 0,
    alerts_delta: int = 0,
    last_error: str = "",
    db_path: Path | None = None,
) -> None:
    """Upsert singleton background collector status row."""
    now = _utc_now()
    conn = init_db(db_path)
    try:
        existing = conn.execute(
            "SELECT started_at, events_processed, alerts_generated FROM collector_state WHERE id = 1"
        ).fetchone()
        if existing is None:
            conn.execute(
                """
                INSERT INTO collector_state (
                    id, pid, status, comm_filter, started_at, last_heartbeat,
                    events_processed, alerts_generated, last_error
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid,
                    status,
                    comm_filter,
                    started_at or now,
                    now,
                    events_delta,
                    alerts_delta,
                    last_error,
                ),
            )
        else:
            prev_started, prev_ev, prev_al = existing
            conn.execute(
                """
                UPDATE collector_state
                SET pid = ?,
                    status = ?,
                    comm_filter = COALESCE(?, comm_filter),
                    started_at = COALESCE(?, ?),
                    last_heartbeat = ?,
                    events_processed = ?,
                    alerts_generated = ?,
                    last_error = ?
                WHERE id = 1
                """,
                (
                    pid,
                    status,
                    comm_filter,
                    started_at,
                    prev_started,
                    now,
                    prev_ev + events_delta,
                    prev_al + alerts_delta,
                    last_error,
                ),
            )
        conn.commit()
    finally:
        conn.close()


def get_collector_state(db_path: Path | None = None) -> dict:
    """Fetch singleton background collector status."""
    conn = init_db(db_path)
    try:
        row = conn.execute(
            """
            SELECT pid, status, comm_filter, started_at, last_heartbeat,
                   events_processed, alerts_generated, last_error
            FROM collector_state WHERE id = 1
            """
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return {
            "pid": None,
            "status": "stopped",
            "comm_filter": None,
            "started_at": None,
            "last_heartbeat": None,
            "events_processed": 0,
            "alerts_generated": 0,
            "last_error": "",
        }
    return {
        "pid": row[0],
        "status": row[1],
        "comm_filter": row[2],
        "started_at": row[3],
        "last_heartbeat": row[4],
        "events_processed": row[5],
        "alerts_generated": row[6],
        "last_error": row[7],
    }
