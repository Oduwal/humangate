"""SQLite persistence for HumanGate policies, pending agent approvals, signed seals, and audit trail."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class GateDB:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS policy_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agent_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    decided_at TEXT DEFAULT '',
                    agent_name TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    description TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    amount REAL NOT NULL DEFAULT 0,
                    currency TEXT NOT NULL DEFAULT 'PI',
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    secrets_scrubbed INTEGER NOT NULL DEFAULT 0,
                    scrub_findings_json TEXT NOT NULL DEFAULT '[]',
                    clean_payload TEXT NOT NULL DEFAULT '',
                    seal_id INTEGER
                );

                CREATE TABLE IF NOT EXISTS seals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content_preview TEXT NOT NULL,
                    content_text TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    seal_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    amount_saved REAL NOT NULL DEFAULT 0,
                    secrets_blocked INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS pi_orders (
                    order_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    product_code TEXT NOT NULL,
                    direction TEXT NOT NULL DEFAULT 'user_to_app',
                    expected_amount REAL NOT NULL,
                    memo TEXT NOT NULL,
                    reference_id INTEGER,
                    draft_title TEXT NOT NULL DEFAULT '',
                    draft_content TEXT NOT NULL DEFAULT '',
                    pi_username TEXT NOT NULL DEFAULT '',
                    payment_id TEXT UNIQUE,
                    txid TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'created',
                    fulfilled_resource_id INTEGER
                );
                """
            )

    def get_policy_value(self, key: str, default: str) -> str:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM policy_state WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_policy_value(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO policy_state(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def log_audit(
        self,
        actor: str,
        action: str,
        decision: str,
        detail: str = "",
        amount_saved: float = 0.0,
        secrets_blocked: int = 0,
    ) -> dict[str, Any]:
        ts = utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_log(timestamp, actor, action, decision, detail, amount_saved, secrets_blocked)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, actor, action, decision, detail, amount_saved, secrets_blocked),
            )
            eid = int(cur.lastrowid)
        return {
            "id": eid,
            "timestamp": ts,
            "actor": actor,
            "action": action,
            "decision": decision,
            "detail": detail,
            "amount_saved": amount_saved,
            "secrets_blocked": secrets_blocked,
        }

    def list_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def spent_today(self) -> float:
        prefix = utc_today()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COALESCE(SUM(amount), 0.0) AS total
                FROM agent_actions
                WHERE status IN ('AUTO_ALLOWED', 'HUMAN_APPROVED')
                  AND created_at LIKE ?
                """,
                (f"{prefix}%",),
            ).fetchone()
            return round(float(row["total"]), 2)

    def create_action(
        self,
        *,
        agent_name: str,
        action_type: str,
        description: str,
        target: str,
        amount: float,
        currency: str,
        status: str,
        reason: str,
        secrets_scrubbed: int,
        scrub_findings: list[dict[str, Any]],
        clean_payload: str,
        seal_id: int | None = None,
    ) -> dict[str, Any]:
        now = utc_now()
        decided = "" if status == "PENDING_HUMAN_APPROVAL" else now
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO agent_actions(
                    created_at, decided_at, agent_name, action_type, description, target,
                    amount, currency, status, reason, secrets_scrubbed, scrub_findings_json,
                    clean_payload, seal_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    decided,
                    agent_name,
                    action_type,
                    description,
                    target,
                    amount,
                    currency,
                    status,
                    reason,
                    secrets_scrubbed,
                    json.dumps(scrub_findings),
                    clean_payload,
                    seal_id,
                ),
            )
            aid = int(cur.lastrowid)
        return self.get_action(aid)  # type: ignore[return-value]

    def get_action(self, action_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM agent_actions WHERE id = ?", (action_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["scrub_findings"] = json.loads(d.pop("scrub_findings_json", "[]"))
            return d

    def update_action_decision(
        self, action_id: int, status: str, reason: str, seal_id: int | None = None
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE agent_actions
                SET status = ?, reason = ?, decided_at = ?, seal_id = COALESCE(?, seal_id)
                WHERE id = ?
                """,
                (status, reason, utc_now(), seal_id, action_id),
            )
        return self.get_action(action_id)

    def list_actions(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM agent_actions ORDER BY CASE WHEN status = 'PENDING_HUMAN_APPROVAL' THEN 0 ELSE 1 END, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["scrub_findings"] = json.loads(d.pop("scrub_findings_json", "[]"))
                out.append(d)
            return out

    def save_seal(
        self,
        *,
        kind: str,
        title: str,
        content_text: str,
        seal: dict[str, Any],
    ) -> dict[str, Any]:
        now = utc_now()
        preview = content_text.strip().replace("\n", " ")[:160]
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO seals(created_at, kind, title, content_preview, content_text, content_sha256, seal_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    kind,
                    title,
                    preview,
                    content_text,
                    seal["content_sha256"],
                    json.dumps(seal),
                ),
            )
            sid = int(cur.lastrowid)
        return self.get_seal(sid)  # type: ignore[return-value]

    def get_seal(self, seal_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM seals WHERE id = ?", (seal_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["seal"] = json.loads(d.pop("seal_json"))
            return d

    def list_seals(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM seals ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["seal"] = json.loads(d.pop("seal_json"))
                out.append(d)
            return out

    def create_pi_order(
        self,
        *,
        order_id: str,
        product_code: str,
        expected_amount: float,
        memo: str,
        reference_id: int | None = None,
        draft_title: str = "",
        draft_content: str = "",
        pi_username: str = "",
    ) -> dict[str, Any]:
        now = utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO pi_orders(
                    order_id, created_at, updated_at, product_code, direction,
                    expected_amount, memo, reference_id, draft_title, draft_content,
                    pi_username, status
                ) VALUES (?, ?, ?, ?, 'user_to_app', ?, ?, ?, ?, ?, ?, 'created')
                """,
                (
                    order_id,
                    now,
                    now,
                    product_code,
                    expected_amount,
                    memo,
                    reference_id,
                    draft_title,
                    draft_content,
                    pi_username,
                ),
            )
        return self.get_pi_order(order_id)  # type: ignore[return-value]

    def get_pi_order(self, order_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM pi_orders WHERE order_id = ?", (order_id,)).fetchone()
            return dict(row) if row else None

    def get_pi_order_by_payment_id(self, payment_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM pi_orders WHERE payment_id = ?", (payment_id,)).fetchone()
            return dict(row) if row else None

    def bind_pi_payment(self, order_id: str, payment_id: str, status: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE pi_orders SET payment_id = ?, status = ?, updated_at = ? WHERE order_id = ?",
                (payment_id, status, utc_now(), order_id),
            )
        return self.get_pi_order(order_id)

    def mark_pi_order_fulfilled(
        self,
        order_id: str,
        payment_id: str,
        txid: str,
        fulfilled_resource_id: int,
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE pi_orders
                SET payment_id = ?, txid = ?, status = 'fulfilled',
                    fulfilled_resource_id = ?, updated_at = ?
                WHERE order_id = ?
                """,
                (payment_id, txid, fulfilled_resource_id, utc_now(), order_id),
            )
        return self.get_pi_order(order_id)

    def list_pi_orders(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT order_id, created_at, updated_at, product_code, direction,
                       expected_amount, memo, reference_id, pi_username, payment_id,
                       txid, status, fulfilled_resource_id
                FROM pi_orders ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def dashboard_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            pending = conn.execute(
                "SELECT COUNT(*) AS c FROM agent_actions WHERE status = 'PENDING_HUMAN_APPROVAL'"
            ).fetchone()["c"]
            blocked_money = conn.execute(
                "SELECT COALESCE(SUM(amount_saved), 0.0) AS s FROM audit_log"
            ).fetchone()["s"]
            secrets_caught = conn.execute(
                "SELECT COALESCE(SUM(secrets_blocked), 0) AS s FROM audit_log"
            ).fetchone()["s"]
            seals_count = conn.execute("SELECT COUNT(*) AS c FROM seals").fetchone()["c"]
        return {
            "pending_approvals": int(pending),
            "spent_today": self.spent_today(),
            "money_saved": round(float(blocked_money), 2),
            "secrets_scrubbed": int(secrets_caught),
            "human_seals_issued": int(seals_count),
        }
