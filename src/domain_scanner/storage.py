from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class ScanRunSummary:
    scan_id: int
    started_at: str
    finished_at: str | None
    total_checks: int
    completed_checks: int
    scan_type: str
    mode: str
    source_scan_id: int | None


class Storage:
    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    total_checks INTEGER NOT NULL,
                    completed_checks INTEGER NOT NULL DEFAULT 0,
                    scan_type TEXT NOT NULL DEFAULT 'full',
                    mode TEXT NOT NULL DEFAULT 'fast',
                    source_scan_id INTEGER
                );

                CREATE TABLE IF NOT EXISTS scan_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    domain TEXT NOT NULL,
                    tld TEXT NOT NULL,
                    status TEXT NOT NULL,
                    checked_at TEXT NOT NULL,
                    source TEXT,
                    http_status INTEGER,
                    latency_ms INTEGER,
                    error TEXT,
                    attempt INTEGER NOT NULL DEFAULT 1,
                    confidence TEXT NOT NULL DEFAULT 'low',
                    FOREIGN KEY(scan_id) REFERENCES scan_runs(id)
                );

                CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id);
                CREATE INDEX IF NOT EXISTS idx_scan_results_status ON scan_results(status);
                CREATE INDEX IF NOT EXISTS idx_scan_results_domain ON scan_results(domain);
                """
            )
            self._ensure_column("scan_runs", "scan_type", "TEXT NOT NULL DEFAULT 'full'")
            self._ensure_column("scan_runs", "mode", "TEXT NOT NULL DEFAULT 'fast'")
            self._ensure_column("scan_runs", "source_scan_id", "INTEGER")
            self._ensure_column("scan_results", "attempt", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column("scan_results", "confidence", "TEXT NOT NULL DEFAULT 'low'")
            self._conn.commit()

    def _ensure_column(self, table: str, column: str, definition: str) -> None:
        rows = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
        existing = {row[1] for row in rows}
        if column not in existing:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def create_scan_run(
        self,
        total_checks: int,
        scan_type: str = "full",
        mode: str = "fast",
        source_scan_id: int | None = None,
    ) -> int:
        started_at = _now_iso()
        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT INTO scan_runs(started_at, total_checks, completed_checks, scan_type, mode, source_scan_id)
                VALUES (?, ?, 0, ?, ?, ?)
                """,
                (started_at, total_checks, scan_type, mode, source_scan_id),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def increment_completed(self, scan_id: int, count: int = 1) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE scan_runs SET completed_checks = completed_checks + ? WHERE id = ?",
                (count, scan_id),
            )

    def finish_scan_run(self, scan_id: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE scan_runs SET finished_at = ? WHERE id = ?",
                (_now_iso(), scan_id),
            )
            self._conn.commit()

    def insert_result(
        self,
        scan_id: int,
        domain: str,
        tld: str,
        status: str,
        source: str | None,
        http_status: int | None,
        latency_ms: int | None,
        error: str | None,
        attempt: int = 1,
        confidence: str = "low",
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO scan_results(
                    scan_id, domain, tld, status, checked_at, source, http_status, latency_ms, error, attempt, confidence
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (scan_id, domain, tld, status, _now_iso(), source, http_status, latency_ms, error, attempt, confidence),
            )

    def commit(self) -> None:
        with self._lock:
            self._conn.commit()

    def list_scan_runs(self, limit: int = 50) -> list[ScanRunSummary]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, started_at, finished_at, total_checks, completed_checks, scan_type, mode, source_scan_id
                FROM scan_runs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            ScanRunSummary(
                scan_id=row["id"],
                started_at=row["started_at"],
                finished_at=row["finished_at"],
                total_checks=row["total_checks"],
                completed_checks=row["completed_checks"],
                scan_type=row["scan_type"],
                mode=row["mode"],
                source_scan_id=row["source_scan_id"],
            )
            for row in rows
        ]

    def get_scan_run(self, scan_id: int) -> ScanRunSummary | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT id, started_at, finished_at, total_checks, completed_checks, scan_type, mode, source_scan_id
                FROM scan_runs
                WHERE id = ?
                """,
                (scan_id,),
            ).fetchone()
        if not row:
            return None
        return ScanRunSummary(
            scan_id=row["id"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            total_checks=row["total_checks"],
            completed_checks=row["completed_checks"],
            scan_type=row["scan_type"],
            mode=row["mode"],
            source_scan_id=row["source_scan_id"],
        )

    def get_results(
        self,
        scan_id: int,
        status_filter: str | None = None,
        query: str | None = None,
        limit: int = 2000,
    ) -> list[sqlite3.Row]:
        sql = """
            SELECT domain, tld, status, checked_at, source, http_status, latency_ms, error, attempt, confidence
            FROM scan_results
            WHERE scan_id = ?
        """
        params: list[object] = [scan_id]

        if status_filter and status_filter != "all":
            sql += " AND status = ?"
            params.append(status_filter)

        if query:
            sql += " AND domain LIKE ?"
            params.append(f"%{query.lower()}%")

        sql += " ORDER BY domain ASC LIMIT ?"
        params.append(limit)

        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchall()

    def get_status_counts(self, scan_id: int) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT status, COUNT(*) AS count
                FROM scan_results
                WHERE scan_id = ?
                GROUP BY status
                """,
                (scan_id,),
            ).fetchall()
        out = {"available": 0, "registered": 0, "uncertain": 0, "error": 0}
        for row in rows:
            out[row["status"]] = row["count"]
        return out

    def export_scan_to_csv(self, scan_id: int, output_path: Path) -> int:
        import csv

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT domain, tld, status, checked_at, source, http_status, latency_ms, error, attempt, confidence
                FROM scan_results
                WHERE scan_id = ?
                ORDER BY domain ASC
                """,
                (scan_id,),
            ).fetchall()

        with output_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                ["domain", "tld", "status", "checked_at", "source", "http_status", "latency_ms", "error", "attempt", "confidence"]
            )
            for row in rows:
                writer.writerow(
                    [
                        row["domain"],
                        row["tld"],
                        row["status"],
                        row["checked_at"],
                        row["source"],
                        row["http_status"],
                        row["latency_ms"],
                        row["error"],
                        row["attempt"],
                        row["confidence"],
                    ]
                )
        return len(rows)

    def get_uncertain_domains(self, scan_id: int) -> list[tuple[str, str]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT domain, tld
                FROM scan_results
                WHERE scan_id = ? AND status = 'uncertain'
                ORDER BY domain ASC
                """,
                (scan_id,),
            ).fetchall()
        return [(row["domain"], row["tld"]) for row in rows]

    def get_kpi_payload(self, scan_id: int) -> dict[str, object]:
        with self._lock:
            totals_row = self._conn.execute(
                "SELECT COUNT(*) total FROM scan_results WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
            total = int(totals_row["total"]) if totals_row else 0

            status_rows = self._conn.execute(
                """
                SELECT status, COUNT(*) count
                FROM scan_results
                WHERE scan_id = ?
                GROUP BY status
                """,
                (scan_id,),
            ).fetchall()

            by_tld_rows = self._conn.execute(
                """
                SELECT tld, status, COUNT(*) count
                FROM scan_results
                WHERE scan_id = ?
                GROUP BY tld, status
                ORDER BY tld, status
                """,
                (scan_id,),
            ).fetchall()

            confidence_rows = self._conn.execute(
                """
                SELECT confidence, COUNT(*) count
                FROM scan_results
                WHERE scan_id = ?
                GROUP BY confidence
                ORDER BY count DESC
                """,
                (scan_id,),
            ).fetchall()

            http_rows = self._conn.execute(
                """
                SELECT COALESCE(CAST(http_status AS TEXT), 'NULL') http_status, COUNT(*) count
                FROM scan_results
                WHERE scan_id = ?
                GROUP BY http_status
                ORDER BY count DESC
                LIMIT 10
                """,
                (scan_id,),
            ).fetchall()

            err_rows = self._conn.execute(
                """
                SELECT COALESCE(error, 'NULL') error, COUNT(*) count
                FROM scan_results
                WHERE scan_id = ?
                GROUP BY error
                ORDER BY count DESC
                LIMIT 12
                """,
                (scan_id,),
            ).fetchall()

            attempt_rows = self._conn.execute(
                """
                SELECT attempt, COUNT(*) count
                FROM scan_results
                WHERE scan_id = ?
                GROUP BY attempt
                ORDER BY attempt ASC
                """,
                (scan_id,),
            ).fetchall()

            available_rows = self._conn.execute(
                """
                SELECT domain
                FROM scan_results
                WHERE scan_id = ? AND status = 'available'
                ORDER BY domain ASC
                LIMIT 120
                """,
                (scan_id,),
            ).fetchall()

            latency_rows = self._conn.execute(
                """
                SELECT latency_ms
                FROM scan_results
                WHERE scan_id = ? AND latency_ms IS NOT NULL
                ORDER BY latency_ms ASC
                """,
                (scan_id,),
            ).fetchall()

        status_counts = {"available": 0, "registered": 0, "uncertain": 0, "error": 0}
        for row in status_rows:
            status_counts[row["status"]] = row["count"]

        by_tld: dict[str, dict[str, int]] = {}
        for row in by_tld_rows:
            tld = row["tld"]
            if tld not in by_tld:
                by_tld[tld] = {"available": 0, "registered": 0, "uncertain": 0, "error": 0}
            by_tld[tld][row["status"]] = row["count"]

        confidence_counts = {row["confidence"]: row["count"] for row in confidence_rows}
        http_counts = [{"http_status": row["http_status"], "count": row["count"]} for row in http_rows]
        top_errors = [{"error": row["error"], "count": row["count"]} for row in err_rows]
        attempt_counts = [{"attempt": row["attempt"], "count": row["count"]} for row in attempt_rows]
        available_domains = [row["domain"] for row in available_rows]
        latencies = [row["latency_ms"] for row in latency_rows]
        latency_stats = _latency_stats(latencies)

        available = status_counts["available"]
        registered = status_counts["registered"]
        uncertain = status_counts["uncertain"]
        coverage_pct = round((available + registered) * 100 / total, 2) if total else 0.0
        uncertain_pct = round(uncertain * 100 / total, 2) if total else 0.0
        available_pct = round(available * 100 / total, 2) if total else 0.0

        return {
            "total": total,
            "status_counts": status_counts,
            "coverage_pct": coverage_pct,
            "uncertain_pct": uncertain_pct,
            "available_pct": available_pct,
            "by_tld": by_tld,
            "confidence_counts": confidence_counts,
            "http_counts": http_counts,
            "top_errors": top_errors,
            "attempt_counts": attempt_counts,
            "available_domains": available_domains,
            "latency_stats": latency_stats,
        }


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _latency_stats(values: list[int]) -> dict[str, float | int | None]:
    if not values:
        return {"count": 0, "min": None, "p50": None, "p95": None, "max": None, "avg": None}

    n = len(values)
    total = sum(values)
    return {
        "count": n,
        "min": values[0],
        "p50": values[n // 2],
        "p95": values[min(n - 1, int(n * 0.95))],
        "max": values[-1],
        "avg": round(total / n, 2),
    }
