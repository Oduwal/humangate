"""SQLite persistence with per-owner multi-tenant isolation, atomic payment locks, WAL mode, and clean connection closing."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class GateDB:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._init_schema()

    @contextmanager
    def _session(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            isolation_level=None if immediate else "",
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            if immediate:
                conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def _ensure_column(self, conn: sqlite3.Connection, table: str, col: str, ddl: str) -> None:
        cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    def _init_schema(self) -> None:
        with self._session() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS owner_policy (
                    owner_id TEXT NOT NULL,
                    key TEXT NOT NULL,
                    value TEXT NOT NULL,
                    PRIMARY KEY (owner_id, key)
                );

                CREATE TABLE IF NOT EXISTS agent_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id TEXT NOT NULL DEFAULT 'local_owner',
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
                    owner_id TEXT NOT NULL DEFAULT 'local_owner',
                    public_id TEXT UNIQUE,
                    created_at TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content_preview TEXT NOT NULL,
                    content_text TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    seal_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS mcp_tokens (
                    owner_id TEXT PRIMARY KEY,
                    token_hash TEXT UNIQUE NOT NULL,
                    token_prefix TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_used_at TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id TEXT NOT NULL DEFAULT 'local_owner',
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
                    owner_id TEXT NOT NULL DEFAULT 'local_owner',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    product_code TEXT NOT NULL,
                    direction TEXT NOT NULL DEFAULT 'user_to_app',
                    expected_amount REAL NOT NULL,
                    memo TEXT NOT NULL,
                    reference_id INTEGER,
                    draft_title TEXT NOT NULL DEFAULT '',
                    draft_content TEXT NOT NULL DEFAULT '',
                    pi_uid TEXT NOT NULL DEFAULT '',
                    pi_username TEXT NOT NULL DEFAULT '',
                    payment_id TEXT UNIQUE,
                    txid TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'created',
                    fulfilled_resource_id INTEGER
                );
                """
            )
            # Safe migration for any pre-hardening local DB
            for tbl in ("agent_actions", "seals", "audit_log", "pi_orders"):
                self._ensure_column(conn, tbl, "owner_id", "TEXT NOT NULL DEFAULT 'local_owner'")
            self._ensure_column(conn, "pi_orders", "pi_uid", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "seals", "public_id", "TEXT")
            # Backfill public_id on any legacy seals
            missing = conn.execute("SELECT id FROM seals WHERE public_id IS NULL OR public_id = ''").fetchall()
            for row in missing:
                conn.execute(
                    "UPDATE seals SET public_id = ? WHERE id = ?",
                    (f"hg_{secrets.token_hex(8)}", row["id"]),
                )
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_seals_public_id ON seals(public_id)")

    def get_policy_value(self, owner_id: str, key: str, default: str) -> str:
        with self._session() as conn:
            row = conn.execute(
                "SELECT value FROM owner_policy WHERE owner_id = ? AND key = ?", (owner_id, key)
            ).fetchone()
            return row["value"] if row else default

    def set_policy_value(self, owner_id: str, key: str, value: str) -> None:
        with self._session() as conn:
            conn.execute(
                "INSERT INTO owner_policy(owner_id, key, value) VALUES(?, ?, ?) "
                "ON CONFLICT(owner_id, key) DO UPDATE SET value = excluded.value",
                (owner_id, key, value),
            )

    def log_audit(
        self,
        owner_id: str,
        actor: str,
        action: str,
        decision: str,
        detail: str = "",
        amount_saved: float = 0.0,
        secrets_blocked: int = 0,
    ) -> dict[str, Any]:
        ts = utc_now()
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_log(owner_id, timestamp, actor, action, decision, detail, amount_saved, secrets_blocked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (owner_id, ts, actor, action, decision, detail, max(0.0, amount_saved), max(0, secrets_blocked)),
            )
            eid = int(cur.lastrowid)
        return {
            "id": eid,
            "owner_id": owner_id,
            "timestamp": ts,
            "actor": actor,
            "action": action,
            "decision": decision,
            "detail": detail,
            "amount_saved": max(0.0, amount_saved),
            "secrets_blocked": max(0, secrets_blocked),
        }

    def list_audit(self, owner_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE owner_id = ? ORDER BY id DESC LIMIT ?",
                (owner_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def spent_today(self, owner_id: str) -> float:
        prefix = utc_today()
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT COALESCE(SUM(amount), 0.0) AS total
                FROM agent_actions
                WHERE owner_id = ?
                  AND amount > 0
                  AND status IN ('AUTO_ALLOWED', 'HUMAN_APPROVED')
                  AND created_at LIKE ?
                """,
                (owner_id, f"{prefix}%"),
            ).fetchone()
            return round(float(row["total"]), 2)

    def create_action(
        self,
        *,
        owner_id: str,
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
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO agent_actions(
                    owner_id, created_at, decided_at, agent_name, action_type, description, target,
                    amount, currency, status, reason, secrets_scrubbed, scrub_findings_json,
                    clean_payload, seal_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    owner_id,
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
        return self.get_action(aid, owner_id=owner_id)  # type: ignore[return-value]

    def get_action(self, action_id: int, owner_id: str | None = None) -> dict[str, Any] | None:
        with self._session() as conn:
            if owner_id is not None:
                row = conn.execute(
                    "SELECT * FROM agent_actions WHERE id = ? AND owner_id = ?", (action_id, owner_id)
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM agent_actions WHERE id = ?", (action_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["scrub_findings"] = json.loads(d.pop("scrub_findings_json", "[]"))
            return d

    def update_action_decision(
        self, action_id: int, owner_id: str, status: str, reason: str, seal_id: int | None = None
    ) -> dict[str, Any] | None:
        with self._session() as conn:
            conn.execute(
                """
                UPDATE agent_actions
                SET status = ?, reason = ?, decided_at = ?, seal_id = COALESCE(?, seal_id)
                WHERE id = ? AND owner_id = ?
                """,
                (status, reason, utc_now(), seal_id, action_id, owner_id),
            )
        return self.get_action(action_id, owner_id=owner_id)

    def list_actions(self, owner_id: str, limit: int = 30) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM agent_actions
                WHERE owner_id = ?
                ORDER BY CASE WHEN status = 'PENDING_HUMAN_APPROVAL' THEN 0 ELSE 1 END, id DESC
                LIMIT ?
                """,
                (owner_id, limit),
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
        owner_id: str,
        kind: str,
        title: str,
        content_text: str,
        seal: dict[str, Any],
    ) -> dict[str, Any]:
        now = utc_now()
        public_id = f"hg_{secrets.token_hex(8)}"
        preview = content_text.strip().replace("\n", " ")[:160]
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO seals(owner_id, public_id, created_at, kind, title, content_preview, content_text, content_sha256, seal_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    owner_id,
                    public_id,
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
        return self.get_seal(sid, owner_id=owner_id)  # type: ignore[return-value]

    def get_seal_by_public_id(self, public_id: str) -> dict[str, Any] | None:
        clean = public_id.strip()
        if not clean:
            return None
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT public_id, created_at, kind, title, content_sha256, seal_json
                FROM seals WHERE public_id = ?
                """,
                (clean,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["seal"] = json.loads(d.pop("seal_json"))
            return d

    def rotate_mcp_token(self, owner_id: str) -> dict[str, Any]:
        raw_token = f"hgmcp_{secrets.token_hex(20)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        prefix = f"{raw_token[:12]}...{raw_token[-4:]}"
        now = utc_now()
        with self._session(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO mcp_tokens(owner_id, token_hash, token_prefix, created_at, last_used_at)
                VALUES (?, ?, ?, ?, '')
                ON CONFLICT(owner_id) DO UPDATE SET
                    token_hash = excluded.token_hash,
                    token_prefix = excluded.token_prefix,
                    created_at = excluded.created_at,
                    last_used_at = ''
                """,
                (owner_id, token_hash, prefix, now),
            )
        return {"token": raw_token, "token_prefix": prefix, "created_at": now}

    def get_mcp_token_meta(self, owner_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT token_prefix, created_at, last_used_at FROM mcp_tokens WHERE owner_id = ?",
                (owner_id,),
            ).fetchone()
            return dict(row) if row else None

    def resolve_mcp_token(self, raw_token: str) -> str | None:
        clean = raw_token.strip()
        if not clean.startswith("hgmcp_"):
            return None
        token_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        with self._session() as conn:
            row = conn.execute(
                "SELECT owner_id FROM mcp_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            oid = str(row["owner_id"])
            conn.execute(
                "UPDATE mcp_tokens SET last_used_at = ? WHERE owner_id = ?",
                (utc_now(), oid),
            )
            return oid

    def get_seal(self, seal_id: int, owner_id: str | None = None) -> dict[str, Any] | None:
        with self._session() as conn:
            if owner_id is not None:
                row = conn.execute(
                    "SELECT * FROM seals WHERE id = ? AND owner_id = ?", (seal_id, owner_id)
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM seals WHERE id = ?", (seal_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["seal"] = json.loads(d.pop("seal_json"))
            return d

    def list_seals(self, owner_id: str, limit: int = 25) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM seals WHERE owner_id = ? ORDER BY id DESC LIMIT ?", (owner_id, limit)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["seal"] = json.loads(d.pop("seal_json"))
                out.append(d)
            return out

    def create_pi_order(
        self,
        *,
        owner_id: str,
        order_id: str,
        product_code: str,
        expected_amount: float,
        memo: str,
        reference_id: int | None = None,
        draft_title: str = "",
        draft_content: str = "",
        pi_uid: str = "",
        pi_username: str = "",
    ) -> dict[str, Any]:
        now = utc_now()
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO pi_orders(
                    order_id, owner_id, created_at, updated_at, product_code, direction,
                    expected_amount, memo, reference_id, draft_title, draft_content,
                    pi_uid, pi_username, status
                ) VALUES (?, ?, ?, ?, ?, 'user_to_app', ?, ?, ?, ?, ?, ?, ?, 'created')
                """,
                (
                    order_id,
                    owner_id,
                    now,
                    now,
                    product_code,
                    expected_amount,
                    memo,
                    reference_id,
                    draft_title,
                    draft_content,
                    pi_uid,
                    pi_username,
                ),
            )
        return self.get_pi_order(order_id)  # type: ignore[return-value]

    def get_pi_order(self, order_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute("SELECT * FROM pi_orders WHERE order_id = ?", (order_id,)).fetchone()
            return dict(row) if row else None

    def get_pi_order_by_payment_id(self, payment_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute("SELECT * FROM pi_orders WHERE payment_id = ?", (payment_id,)).fetchone()
            return dict(row) if row else None

    def bind_pi_payment(self, order_id: str, payment_id: str, status: str) -> dict[str, Any] | None:
        with self._session(immediate=True) as conn:
            conn.execute(
                "UPDATE pi_orders SET payment_id = ?, status = ?, updated_at = ? WHERE order_id = ?",
                (payment_id, status, utc_now(), order_id),
            )
        return self.get_pi_order(order_id)

    def claim_pi_order_for_fulfillment(self, order_id: str, payment_id: str, txid: str) -> str:
        """Atomically claim an order for fulfillment using BEGIN IMMEDIATE to prevent double-granting."""
        with self._session(immediate=True) as conn:
            row = conn.execute("SELECT status FROM pi_orders WHERE order_id = ?", (order_id,)).fetchone()
            if not row:
                return "not_found"
            st = row["status"]
            if st == "fulfilled":
                return "already_fulfilled"
            if st == "fulfilling":
                return "in_progress"
            cur = conn.execute(
                """
                UPDATE pi_orders
                SET status = 'fulfilling', payment_id = ?, txid = ?, updated_at = ?
                WHERE order_id = ? AND status NOT IN ('fulfilling', 'fulfilled')
                """,
                (payment_id, txid, utc_now(), order_id),
            )
            return "claimed" if cur.rowcount == 1 else "in_progress"

    def release_pi_order_claim(self, order_id: str) -> None:
        with self._session(immediate=True) as conn:
            conn.execute(
                "UPDATE pi_orders SET status = 'approved', updated_at = ? WHERE order_id = ? AND status = 'fulfilling'",
                (utc_now(), order_id),
            )

    def mark_pi_order_fulfilled(
        self,
        order_id: str,
        payment_id: str,
        txid: str,
        fulfilled_resource_id: int,
    ) -> dict[str, Any] | None:
        with self._session(immediate=True) as conn:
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

    def list_pi_orders(self, owner_id: str, limit: int = 25) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT order_id, created_at, updated_at, product_code, direction,
                       expected_amount, memo, reference_id, pi_username, payment_id,
                       txid, status, fulfilled_resource_id
                FROM pi_orders WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (owner_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def dashboard_stats(self, owner_id: str) -> dict[str, Any]:
        with self._session() as conn:
            pending = conn.execute(
                "SELECT COUNT(*) AS c FROM agent_actions WHERE owner_id = ? AND status = 'PENDING_HUMAN_APPROVAL'",
                (owner_id,),
            ).fetchone()["c"]
            blocked_money = conn.execute(
                "SELECT COALESCE(SUM(amount_saved), 0.0) AS s FROM audit_log WHERE owner_id = ?",
                (owner_id,),
            ).fetchone()["s"]
            secrets_caught = conn.execute(
                "SELECT COALESCE(SUM(secrets_blocked), 0) AS s FROM audit_log WHERE owner_id = ?",
                (owner_id,),
            ).fetchone()["s"]
            seals_count = conn.execute(
                "SELECT COUNT(*) AS c FROM seals WHERE owner_id = ?",
                (owner_id,),
            ).fetchone()["c"]
        return {
            "pending_approvals": int(pending),
            "spent_today": self.spent_today(owner_id),
            "money_saved": round(float(blocked_money), 2),
            "secrets_scrubbed": int(secrets_caught),
            "human_seals_issued": int(seals_count),
        }
