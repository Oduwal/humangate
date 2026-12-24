"""Local SQLite + FTS5 persistence for documents, chunks, runtime settings, and audit log."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class VaultDB:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS documents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    doc_type TEXT NOT NULL,
                    category TEXT NOT NULL,
                    vendor TEXT NOT NULL DEFAULT '',
                    amount REAL,
                    currency TEXT NOT NULL DEFAULT 'USD',
                    doc_date TEXT DEFAULT '',
                    due_date TEXT DEFAULT '',
                    deadline_note TEXT DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    raw_text TEXT NOT NULL,
                    page_count INTEGER NOT NULL DEFAULT 1,
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    sha256 TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS chunks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    document_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                    page_num INTEGER NOT NULL DEFAULT 1,
                    line_start INTEGER NOT NULL DEFAULT 1,
                    content TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
                    content,
                    title,
                    vendor,
                    category,
                    chunk_id UNINDEXED,
                    document_id UNINDEXED,
                    page_num UNINDEXED,
                    line_start UNINDEXED
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    outbound_bytes INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS runtime_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def get_state(self, key: str, default: str = "") -> str:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM runtime_state WHERE key = ?", (key,)
            ).fetchone()
            return row["value"] if row else default

    def set_state(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO runtime_state(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def log_event(
        self,
        actor: str,
        action: str,
        target: str,
        decision: str,
        detail: str = "",
        outbound_bytes: int = 0,
    ) -> dict[str, Any]:
        ts = utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_log(timestamp, actor, action, target, decision, detail, outbound_bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, actor, action, target, decision, detail, outbound_bytes),
            )
            event_id = cur.lastrowid
        return {
            "id": event_id,
            "timestamp": ts,
            "actor": actor,
            "action": action,
            "target": target,
            "decision": decision,
            "detail": detail,
            "outbound_bytes": outbound_bytes,
        }

    def list_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def sovereignty_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total_outbound = conn.execute(
                "SELECT COALESCE(SUM(outbound_bytes), 0) AS b FROM audit_log"
            ).fetchone()["b"]
            blocked_count = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_log WHERE decision = 'BLOCKED'"
            ).fetchone()["c"]
            mcp_calls = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_log WHERE actor LIKE 'mcp:%'"
            ).fetchone()["c"]
            doc_count = conn.execute("SELECT COUNT(*) AS c FROM documents").fetchone()["c"]
        db_size = self.db_path.stat().st_size if self.db_path.exists() else 0
        return {
            "outbound_bytes": int(total_outbound),
            "blocked_requests": int(blocked_count),
            "mcp_queries": int(mcp_calls),
            "document_count": int(doc_count),
            "db_size_bytes": db_size,
        }

    def insert_document(
        self,
        *,
        title: str,
        filename: str,
        doc_type: str,
        category: str,
        vendor: str,
        amount: float | None,
        currency: str,
        doc_date: str,
        due_date: str,
        deadline_note: str,
        summary: str,
        raw_text: str,
        page_count: int,
        size_bytes: int,
        sha256: str,
        chunks: list[dict[str, Any]],
    ) -> dict[str, Any]:
        created_at = utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO documents(
                    title, filename, doc_type, category, vendor, amount, currency,
                    doc_date, due_date, deadline_note, summary, raw_text,
                    page_count, size_bytes, sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    title,
                    filename,
                    doc_type,
                    category,
                    vendor,
                    amount,
                    currency,
                    doc_date,
                    due_date,
                    deadline_note,
                    summary,
                    raw_text,
                    page_count,
                    size_bytes,
                    sha256,
                    created_at,
                ),
            )
            doc_id = int(cur.lastrowid)
            for ch in chunks:
                ch_cur = conn.execute(
                    "INSERT INTO chunks(document_id, page_num, line_start, content) VALUES (?, ?, ?, ?)",
                    (doc_id, ch["page_num"], ch["line_start"], ch["content"]),
                )
                chunk_id = int(ch_cur.lastrowid)
                conn.execute(
                    """
                    INSERT INTO chunks_fts(content, title, vendor, category, chunk_id, document_id, page_num, line_start)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ch["content"],
                        title,
                        vendor,
                        category,
                        chunk_id,
                        doc_id,
                        ch["page_num"],
                        ch["line_start"],
                    ),
                )
        return self.get_document(doc_id)  # type: ignore[return-value]

    def list_documents(self, category: str | None = None, search: str | None = None) -> list[dict[str, Any]]:
        query = (
            "SELECT id, title, filename, doc_type, category, vendor, amount, currency, "
            "doc_date, due_date, deadline_note, summary, page_count, size_bytes, created_at "
            "FROM documents"
        )
        clauses: list[str] = []
        params: list[Any] = []
        if category and category != "all":
            clauses.append("category = ?")
            params.append(category)
        if search and search.strip():
            like = f"%{search.strip()}%"
            clauses.append("(title LIKE ? OR vendor LIKE ? OR raw_text LIKE ? OR summary LIKE ?)")
            params.extend([like, like, like, like])
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY id DESC"
        with self._connect() as conn:
            return [dict(r) for r in conn.execute(query, params).fetchall()]

    def get_document(self, doc_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
            if not row:
                return None
            doc = dict(row)
            chunks = conn.execute(
                "SELECT id, page_num, line_start, content FROM chunks WHERE document_id = ? ORDER BY id ASC",
                (doc_id,),
            ).fetchall()
            doc["chunks"] = [dict(c) for c in chunks]
            return doc

    def delete_document(self, doc_id: int) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT id FROM documents WHERE id = ?", (doc_id,)).fetchone()
            if not row:
                return False
            conn.execute("DELETE FROM chunks_fts WHERE document_id = ?", (doc_id,))
            conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
            return True

    def document_exists_by_sha(self, sha256: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM documents WHERE sha256 = ? LIMIT 1", (sha256,)).fetchone()
            return row is not None

    def search_chunks(self, tokens: list[str], limit: int = 8) -> list[dict[str, Any]]:
        cleaned = [t for t in tokens if t and len(t) >= 2]
        if not cleaned:
            return []
        fts_query = " OR ".join(f'"{t.replace(chr(34), "")}"*' for t in cleaned[:10])
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    f.chunk_id,
                    f.document_id,
                    f.page_num,
                    f.line_start,
                    f.content,
                    d.title,
                    d.vendor,
                    d.category,
                    d.amount,
                    d.currency,
                    d.doc_date,
                    d.due_date,
                    d.deadline_note,
                    bm25(chunks_fts) AS rank
                FROM chunks_fts f
                JOIN documents d ON d.id = f.document_id
                WHERE chunks_fts MATCH ?
                ORDER BY rank ASC
                LIMIT ?
                """,
                (fts_query, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_insights(self) -> dict[str, Any]:
        with self._connect() as conn:
            docs = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, title, vendor, category, amount, currency, doc_date, due_date, deadline_note "
                    "FROM documents ORDER BY id DESC"
                ).fetchall()
            ]

        total_spend = 0.0
        by_category: dict[str, float] = {}
        deadlines: list[dict[str, Any]] = []
        today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        for d in docs:
            amt = d.get("amount")
            cat = d.get("category") or "Other"
            # Treat Invoices/Income separately from Expenses if titled Client Invoice
            if amt is not None and amt > 0:
                if cat.lower() != "income":
                    total_spend += float(amt)
                    by_category[cat] = round(by_category.get(cat, 0.0) + float(amt), 2)
            if d.get("due_date"):
                days_left = None
                try:
                    dt_due = datetime.strptime(d["due_date"][:10], "%Y-%m-%d").date()
                    dt_now = datetime.strptime(today_str, "%Y-%m-%d").date()
                    days_left = (dt_due - dt_now).days
                except ValueError:
                    pass
                urgency = "upcoming"
                if days_left is not None:
                    if days_left < 0:
                        urgency = "overdue"
                    elif days_left <= 14:
                        urgency = "urgent"
                    elif days_left <= 45:
                        urgency = "soon"
                deadlines.append(
                    {
                        "document_id": d["id"],
                        "title": d["title"],
                        "vendor": d["vendor"],
                        "category": cat,
                        "due_date": d["due_date"],
                        "days_left": days_left,
                        "urgency": urgency,
                        "note": d.get("deadline_note") or "",
                        "amount": d.get("amount"),
                        "currency": d.get("currency") or "USD",
                    }
                )

        deadlines.sort(key=lambda x: (x["days_left"] is None, x["days_left"] if x["days_left"] is not None else 99999))
        category_breakdown = [
            {"category": k, "total": v}
            for k, v in sorted(by_category.items(), key=lambda kv: kv[1], reverse=True)
        ]
        return {
            "document_count": len(docs),
            "total_tracked_spend": round(total_spend, 2),
            "currency": "USD",
            "spend_by_category": category_breakdown,
            "deadlines": deadlines,
        }
