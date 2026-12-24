"""HumanGate FastAPI application — Agent Firewall, Phone Kill-Switch & Ed25519 Proof-of-Human Signer."""
from __future__ import annotations

import hashlib
import hmac
import secrets
from pathlib import Path
from typing import Any

from fastapi import Cookie, Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .config import Settings, load_settings
from .crypto_engine import CryptoEngine
from .database import GateDB
from .firewall import scrub_secrets
from .mcp_server import handle_mcp_rpc
from .pi_payments import (
    CERTIFIED_SEAL_PRICE_PI,
    PiPaymentError,
    PiPlatformClient,
    validate_u2a_payment_against_order,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
SESSION_COOKIE = "humangate_session"
PI_USER_COOKIE = "humangate_pi_user"


class PinRequest(BaseModel):
    pin: str


class PiSessionRequest(BaseModel):
    username: str
    uid: str = ""
    access_token: str = ""


class PolicyUpdateRequest(BaseModel):
    daily_spend_cap: float | None = None
    approval_threshold: float | None = None
    auto_scrub_secrets: bool | None = None
    master_kill_switch: bool | None = None


class AgentEvaluateRequest(BaseModel):
    agent_name: str = "OpenClaw"
    action_type: str = "payment"
    description: str
    target: str = "external-api"
    amount: float = 0.0
    currency: str = "PI"
    payload: str = ""


class ScrubRequest(BaseModel):
    agent_name: str = "OpenClaw"
    text: str


class SealTextRequest(BaseModel):
    title: str
    content: str
    kind: str = "document"


class VerifyTextRequest(BaseModel):
    content: str
    seal: dict[str, Any]


class CallCodeVerifyRequest(BaseModel):
    code: str


class PiPaymentPrepareRequest(BaseModel):
    product_code: str
    title: str = ""
    content: str = ""
    action_id: int | None = None


class PiPaymentApproveRequest(BaseModel):
    payment_id: str


class PiPaymentCompleteRequest(BaseModel):
    payment_id: str
    txid: str


class PiIncompletePaymentRequest(BaseModel):
    payment: dict[str, Any]


def _make_session_token(settings: Settings) -> str:
    return hmac.new(
        settings.session_secret.encode("utf-8"),
        settings.gate_pin.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def create_app(
    settings_override: Settings | None = None,
    pi_client_override: PiPlatformClient | None = None,
) -> FastAPI:
    settings = settings_override or load_settings()
    db = GateDB(settings.db_path)
    crypto = CryptoEngine(settings.key_path, settings.call_secret_path)
    pi_client = pi_client_override or PiPlatformClient(settings.pi_network_api_key)

    app = FastAPI(title=settings.gate_name, version="0.1.0", docs_url="/api/docs", redoc_url=None)

    @app.middleware("http")
    async def solohost_headers(request: Request, call_next):
        response = await call_next(request)
        # Pi Sandbox & Pi Browser embed headers per developers.minepi.com/agents.md (no X-Frame-Options)
        response.headers["Content-Security-Policy"] = (
            "frame-ancestors 'self' https://*.pinet.com https://*.minepi.com; "
            "connect-src 'self' https://socialchain.app https://api.minepi.com;"
        )
        response.headers["X-HumanGate-Local-Key"] = crypto.key_fingerprint()
        response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api") else "public, max-age=60"
        return response

    def get_live_policy() -> dict[str, Any]:
        return {
            "daily_spend_cap": float(db.get_policy_value("daily_spend_cap", str(settings.daily_spend_cap))),
            "approval_threshold": float(db.get_policy_value("approval_threshold", str(settings.approval_threshold))),
            "auto_scrub_secrets": db.get_policy_value(
                "auto_scrub_secrets", "true" if settings.auto_scrub_secrets else "false"
            ).lower()
            == "true",
            "master_kill_switch": db.get_policy_value("master_kill_switch", "false").lower() == "true",
        }

    def signer_label(pi_user: str | None = None) -> str:
        active_pi = (pi_user or "").strip() or settings.pi_username
        if active_pi:
            return f"@{active_pi.lstrip('@')} (Pi Verified)"
        return f"{settings.gate_name} Local Owner"

    def require_unlocked(humangate_session: str | None = Cookie(default=None)) -> None:
        if not settings.pin_enabled:
            return
        expected = _make_session_token(settings)
        if not humangate_session or not hmac.compare_digest(humangate_session, expected):
            raise HTTPException(status_code=401, detail="HumanGate is locked. Enter your PIN.")

    def evaluate_agent_action(
        *,
        agent_name: str,
        action_type: str,
        description: str,
        target: str,
        amount: float,
        currency: str = "PI",
        raw_payload: str = "",
    ) -> dict[str, Any]:
        pol = get_live_policy()
        scrub_res = scrub_secrets(raw_payload, enabled=pol["auto_scrub_secrets"])
        secrets_count = scrub_res["secrets_scrubbed"]
        clean_payload = scrub_res["clean_text"]
        spent_now = db.spent_today()

        if pol["master_kill_switch"]:
            action = db.create_action(
                agent_name=agent_name,
                action_type=action_type,
                description=description,
                target=target,
                amount=amount,
                currency=currency,
                status="BLOCKED_KILL_SWITCH",
                reason="Master Kill Switch is ON — all autonomous agent actions are frozen.",
                secrets_scrubbed=secrets_count,
                scrub_findings=scrub_res["findings"],
                clean_payload=clean_payload,
            )
            db.log_audit(
                actor=f"agent:{agent_name}",
                action=action_type,
                decision="BLOCKED",
                detail=f"Kill Switch stopped {amount:,.2f} PI action: {description}",
                amount_saved=amount,
                secrets_blocked=secrets_count,
            )
            return action

        needs_human = False
        reason = "Within daily cap and auto-approval threshold."
        if amount > pol["approval_threshold"]:
            needs_human = True
            reason = (
                f"FROZEN: {amount:,.2f} PI exceeds your {pol['approval_threshold']:,.2f} PI single-action limit. "
                "Waiting for 1-tap human approval."
            )
        elif spent_now + amount > pol["daily_spend_cap"]:
            needs_human = True
            reason = (
                f"FROZEN: Would push daily spend ({spent_now + amount:,.2f} PI) above your "
                f"{pol['daily_spend_cap']:,.2f} PI daily cap."
            )
        elif secrets_count > 0:
            reason = f"ALLOWED AFTER SCRUBBING: Redacted {secrets_count} secret(s) before outbound dispatch."

        status = "PENDING_HUMAN_APPROVAL" if needs_human else "AUTO_ALLOWED"
        action = db.create_action(
            agent_name=agent_name,
            action_type=action_type,
            description=description,
            target=target,
            amount=amount,
            currency=currency,
            status=status,
            reason=reason,
            secrets_scrubbed=secrets_count,
            scrub_findings=scrub_res["findings"],
            clean_payload=clean_payload,
        )
        db.log_audit(
            actor=f"agent:{agent_name}",
            action=action_type,
            decision="FROZEN" if needs_human else ("SCRUBBED" if secrets_count else "ALLOWED"),
            detail=reason,
            amount_saved=0.0,
            secrets_blocked=secrets_count,
        )
        return action

    @app.get("/", response_class=HTMLResponse)
    async def serve_index():
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/privacy", response_class=HTMLResponse)
    async def serve_privacy():
        return FileResponse(STATIC_DIR / "privacy.html")

    @app.get("/validation-key.txt", response_class=PlainTextResponse)
    async def serve_validation_key():
        if not settings.pi_validation_key:
            raise HTTPException(status_code=404, detail="Not configured")
        return PlainTextResponse(settings.pi_validation_key)

    @app.get("/health")
    async def health():
        return {
            "status": "ok",
            "app": settings.gate_name,
            "key_fingerprint": crypto.key_fingerprint(),
            "outbound_bytes": 0,
            "kill_switch": get_live_policy()["master_kill_switch"],
        }

    @app.get("/api/state")
    async def get_state(
        humangate_session: str | None = Cookie(default=None),
        humangate_pi_user: str | None = Cookie(default=None),
        x_pi_username: str | None = Header(default=None),
    ):
        unlocked = True
        if settings.pin_enabled:
            unlocked = bool(
                humangate_session
                and hmac.compare_digest(humangate_session, _make_session_token(settings))
            )
        pol = get_live_policy()
        auth_pi = (humangate_pi_user or "").strip() or (x_pi_username or "").strip().lstrip("@")
        active_pi = auth_pi or settings.pi_username
        return {
            "gate_name": settings.gate_name,
            "pi_username": active_pi,
            "pi_authenticated": bool(auth_pi),
            "pi_sandbox": settings.pi_sandbox,
            "pi_payments_key_configured": pi_client.configured,
            "certified_seal_price_pi": CERTIFIED_SEAL_PRICE_PI,
            "signer_label": signer_label(auth_pi),
            "key_fingerprint": crypto.key_fingerprint(),
            "public_key_b64": crypto.public_key_b64(),
            "pin_enabled": settings.pin_enabled,
            "unlocked": unlocked,
            "policy": pol,
            "stats": db.dashboard_stats(),
            "call_code": crypto.get_live_call_code(),
        }

    @app.post("/api/pi/session")
    async def set_pi_session(body: PiSessionRequest, response: Response):
        clean_user = body.username.strip().lstrip("@")[:64]
        if not clean_user:
            raise HTTPException(status_code=400, detail="Pi username is required.")
        response.set_cookie(
            key=PI_USER_COOKIE,
            value=clean_user,
            httponly=True,
            samesite="none" if not settings.pi_sandbox else "lax",
            secure=not settings.pi_sandbox,
            max_age=60 * 60 * 24 * 7,
        )
        db.log_audit(
            actor=f"pi:@{clean_user}",
            action="pi_sign_in",
            decision="VERIFIED",
            detail=f"Authenticated via Pi Sign-In (@{clean_user})",
        )
        return {
            "pi_username": clean_user,
            "pi_authenticated": True,
            "signer_label": signer_label(clean_user),
        }

    def _fulfill_pi_order(
        order: dict[str, Any],
        payment_id: str,
        txid: str,
        pi_user: str | None = None,
    ) -> dict[str, Any]:
        # Idempotent: already fulfilled -> return existing resource without double granting
        if order["status"] == "fulfilled" and order.get("fulfilled_resource_id"):
            existing_seal = db.get_seal(int(order["fulfilled_resource_id"]))
            return {
                "status": "fulfilled",
                "already_fulfilled": True,
                "order": order,
                "seal_record": existing_seal,
                "action": db.get_action(int(order["reference_id"])) if order.get("reference_id") else None,
            }

        active_user = (pi_user or "").strip() or order.get("pi_username") or settings.pi_username
        label = signer_label(active_user)

        if order["product_code"] == "certified_human_seal":
            seal = crypto.sign_content(
                kind="pi_certified_seal",
                title=order["draft_title"] or "Pi-Certified Human Document",
                content_bytes=order["draft_content"].encode("utf-8"),
                signer_label=label,
                metadata={
                    "pi_payment_id": payment_id,
                    "pi_txid": txid,
                    "amount_pi": order["expected_amount"],
                    "direction": "user_to_app",
                },
            )
            saved_seal = db.save_seal(
                kind="pi_certified_seal",
                title=f"[Pi Certified] {order['draft_title'] or 'Signed Document'}",
                content_text=order["draft_content"],
                seal=seal,
            )
            updated_order = db.mark_pi_order_fulfilled(order["order_id"], payment_id, txid, saved_seal["id"])
            db.log_audit(
                actor=f"pi:@{active_user}" if active_user else "user:human",
                action="pi_payment_seal_fulfilled",
                decision="PAID_SEALED",
                detail=f"Verified {order['expected_amount']} PI payment ({payment_id}) -> Seal #{saved_seal['id']}",
            )
            return {
                "status": "fulfilled",
                "already_fulfilled": False,
                "order": updated_order,
                "seal_record": saved_seal,
            }

        if order["product_code"] == "agent_spend_approval" and order.get("reference_id"):
            act_id = int(order["reference_id"])
            act = db.get_action(act_id)
            if not act:
                raise HTTPException(status_code=404, detail="Referenced agent action not found.")
            approval_text = (
                f"HumanGate Pi-Paid Approval Receipt #{act_id}\n"
                f"Agent: {act['agent_name']}\n"
                f"Action: {act['description']}\n"
                f"Target: {act['target']}\n"
                f"Amount: {act['amount']:,.2f} PI\n"
                f"Pi Payment ID: {payment_id}\n"
                f"Pi TxID: {txid}\n"
                f"Approved By: {label}"
            )
            seal = crypto.sign_content(
                kind="pi_agent_approval",
                title=f"[Pi Paid] Approved {act['agent_name']} ({act['amount']:,.2f} PI)",
                content_bytes=approval_text.encode("utf-8"),
                signer_label=label,
                metadata={
                    "action_id": act_id,
                    "pi_payment_id": payment_id,
                    "pi_txid": txid,
                    "amount_pi": order["expected_amount"],
                },
            )
            saved_seal = db.save_seal(
                kind="pi_agent_approval",
                title=f"[Pi Paid] Approved {act['agent_name']} ({act['amount']:,.2f} PI)",
                content_text=approval_text,
                seal=seal,
            )
            updated_action = db.update_action_decision(
                act_id,
                status="HUMAN_APPROVED",
                reason=f"Approved via verified {order['expected_amount']:,.2f} PI payment (tx {txid[:10]}...) & Ed25519 sealed.",
                seal_id=saved_seal["id"],
            )
            updated_order = db.mark_pi_order_fulfilled(order["order_id"], payment_id, txid, saved_seal["id"])
            db.log_audit(
                actor=f"pi:@{active_user}" if active_user else "user:human",
                action="pi_payment_approval_fulfilled",
                decision="PAID_APPROVED",
                detail=f"Verified {order['expected_amount']} PI payment ({payment_id}) -> Approved action #{act_id} & Seal #{saved_seal['id']}",
            )
            return {
                "status": "fulfilled",
                "already_fulfilled": False,
                "order": updated_order,
                "action": updated_action,
                "seal_record": saved_seal,
            }

        raise HTTPException(status_code=400, detail="Unsupported order product_code.")

    def _approve_pi_payment(payment_id: str) -> dict[str, Any]:
        try:
            pi_payment = pi_client.get_payment(payment_id)
        except PiPaymentError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        meta = pi_payment.get("metadata") or {}
        order_id = str(meta.get("order_id") or "")
        order = db.get_pi_order(order_id) or db.get_pi_order_by_payment_id(payment_id)
        if not order:
            raise HTTPException(status_code=404, detail="Unknown server order for this Pi payment.")

        try:
            validate_u2a_payment_against_order(pi_payment, order)
        except PiPaymentError as exc:
            db.log_audit("pi:payments", "pi_payment_approve", "BLOCKED", exc.message)
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        if order["status"] in ("approved", "fulfilled"):
            return {"status": order["status"], "payment_id": payment_id, "order_id": order["order_id"]}

        # Persist payment_id before approving so retries are idempotent
        db.bind_pi_payment(order["order_id"], payment_id, "approving")
        try:
            pi_status = pi_payment.get("status") or {}
            if not pi_status.get("developer_approved"):
                pi_client.approve_payment(payment_id)
        except PiPaymentError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        db.bind_pi_payment(order["order_id"], payment_id, "approved")
        db.log_audit(
            actor="pi:payments",
            action="pi_payment_approve",
            decision="APPROVED",
            detail=f"Server-approved U2A payment {payment_id} ({order['expected_amount']} PI) for {order['product_code']}",
        )
        return {"status": "approved", "payment_id": payment_id, "order_id": order["order_id"]}

    def _complete_pi_payment(payment_id: str, txid: str, pi_user: str | None = None) -> dict[str, Any]:
        clean_txid = txid.strip()
        if not clean_txid:
            raise HTTPException(status_code=400, detail="txid is required.")

        existing = db.get_pi_order_by_payment_id(payment_id)
        if existing and existing["status"] == "fulfilled":
            return _fulfill_pi_order(existing, payment_id, existing["txid"] or clean_txid, pi_user=pi_user)

        try:
            pi_payment = pi_client.get_payment(payment_id)
        except PiPaymentError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        meta = pi_payment.get("metadata") or {}
        order_id = str(meta.get("order_id") or "")
        order = existing or db.get_pi_order(order_id)
        if not order:
            raise HTTPException(status_code=404, detail="Unknown server order for this Pi payment.")

        try:
            validate_u2a_payment_against_order(pi_payment, order, require_txid=clean_txid)
            pi_status = pi_payment.get("status") or {}
            if not pi_status.get("developer_completed"):
                pi_client.complete_payment(payment_id, clean_txid)
        except PiPaymentError as exc:
            db.log_audit("pi:payments", "pi_payment_complete", "BLOCKED", exc.message)
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        return _fulfill_pi_order(order, payment_id, clean_txid, pi_user=pi_user)

    @app.post("/api/pi/payments/prepare")
    async def prepare_pi_payment(
        body: PiPaymentPrepareRequest,
        humangate_pi_user: str | None = Cookie(default=None),
        x_pi_username: str | None = Header(default=None),
        _: None = Depends(require_unlocked),
    ):
        active_user = (humangate_pi_user or "").strip() or (x_pi_username or "").strip().lstrip("@")
        order_id = f"hg_{secrets.token_hex(8)}"

        if body.product_code == "certified_human_seal":
            if not body.content.strip():
                raise HTTPException(status_code=400, detail="Document content is required to certify a seal.")
            title = body.title.strip() or "Signed Human Document"
            order = db.create_pi_order(
                order_id=order_id,
                product_code="certified_human_seal",
                expected_amount=CERTIFIED_SEAL_PRICE_PI,
                memo=f"HumanGate Certified Seal: {title[:40]}",
                draft_title=title,
                draft_content=body.content,
                pi_username=active_user,
            )
        elif body.product_code == "agent_spend_approval":
            if not body.action_id:
                raise HTTPException(status_code=400, detail="action_id is required.")
            act = db.get_action(body.action_id)
            if not act:
                raise HTTPException(status_code=404, detail="Frozen agent action not found.")
            if act["status"] != "PENDING_HUMAN_APPROVAL":
                raise HTTPException(status_code=400, detail="Action is no longer pending approval.")
            amount_pi = round(float(act["amount"]), 6)
            if amount_pi <= 0:
                raise HTTPException(status_code=400, detail="Action amount must be greater than 0 PI.")
            order = db.create_pi_order(
                order_id=order_id,
                product_code="agent_spend_approval",
                expected_amount=amount_pi,
                memo=f"HumanGate Approve {act['agent_name']} #{act['id']}",
                reference_id=act["id"],
                pi_username=active_user,
            )
        else:
            raise HTTPException(status_code=400, detail="Unknown product_code.")

        return {
            "order_id": order["order_id"],
            "product_code": order["product_code"],
            "amount": order["expected_amount"],
            "memo": order["memo"],
            "metadata": {
                "order_id": order["order_id"],
                "product_code": order["product_code"],
            },
        }

    @app.post("/api/pi/payments/approve")
    async def api_approve_pi_payment(body: PiPaymentApproveRequest, _: None = Depends(require_unlocked)):
        return _approve_pi_payment(body.payment_id.strip())

    @app.post("/api/pi/payments/complete")
    async def api_complete_pi_payment(
        body: PiPaymentCompleteRequest,
        humangate_pi_user: str | None = Cookie(default=None),
        x_pi_username: str | None = Header(default=None),
        _: None = Depends(require_unlocked),
    ):
        active_user = (humangate_pi_user or "").strip() or (x_pi_username or "").strip().lstrip("@")
        return _complete_pi_payment(body.payment_id.strip(), body.txid.strip(), pi_user=active_user)

    @app.post("/api/pi/payments/incomplete")
    async def api_incomplete_pi_payment(
        body: PiIncompletePaymentRequest,
        humangate_pi_user: str | None = Cookie(default=None),
        x_pi_username: str | None = Header(default=None),
    ):
        payment = body.payment or {}
        payment_id = str(payment.get("identifier") or "").strip()
        if not payment_id:
            raise HTTPException(status_code=400, detail="Incomplete payment missing identifier.")
        status_obj = payment.get("status") or {}
        tx_obj = payment.get("transaction") or {}
        txid = str(tx_obj.get("txid") or "").strip()
        active_user = (humangate_pi_user or "").strip() or (x_pi_username or "").strip().lstrip("@")

        if status_obj.get("cancelled") or status_obj.get("user_cancelled"):
            return {"handled": True, "status": "cancelled", "payment_id": payment_id}
        if not status_obj.get("developer_approved"):
            return {"handled": True, **_approve_pi_payment(payment_id)}
        if txid and not status_obj.get("developer_completed"):
            return {"handled": True, **_complete_pi_payment(payment_id, txid, pi_user=active_user)}
        return {"handled": True, "status": "checked", "payment_id": payment_id}

    @app.get("/api/pi/payments")
    async def list_pi_payments(_: None = Depends(require_unlocked)):
        return {"payments": db.list_pi_orders(limit=25), "key_configured": pi_client.configured}

    @app.post("/api/auth/unlock")
    async def unlock(body: PinRequest, response: Response):
        if not settings.pin_enabled:
            return {"unlocked": True}
        if not hmac.compare_digest(body.pin.strip(), settings.gate_pin):
            db.log_audit("user:web", "pin_unlock", "BLOCKED", "Incorrect PIN entered")
            raise HTTPException(status_code=401, detail="Incorrect PIN.")
        response.set_cookie(
            key=SESSION_COOKIE,
            value=_make_session_token(settings),
            httponly=True,
            samesite="lax",
            max_age=60 * 60 * 24 * 7,
        )
        db.log_audit("user:web", "pin_unlock", "ALLOWED", "HumanGate unlocked locally")
        return {"unlocked": True}

    @app.post("/api/auth/logout")
    async def logout(response: Response):
        response.delete_cookie(SESSION_COOKIE)
        return {"unlocked": False}

    @app.post("/api/policy")
    async def update_policy(body: PolicyUpdateRequest, _: None = Depends(require_unlocked)):
        if body.daily_spend_cap is not None and body.daily_spend_cap >= 0:
            db.set_policy_value("daily_spend_cap", str(round(body.daily_spend_cap, 2)))
        if body.approval_threshold is not None and body.approval_threshold >= 0:
            db.set_policy_value("approval_threshold", str(round(body.approval_threshold, 2)))
        if body.auto_scrub_secrets is not None:
            db.set_policy_value("auto_scrub_secrets", "true" if body.auto_scrub_secrets else "false")
        if body.master_kill_switch is not None:
            db.set_policy_value("master_kill_switch", "true" if body.master_kill_switch else "false")
            db.log_audit(
                "user:human",
                "master_kill_switch",
                "KILL_SWITCH_ON" if body.master_kill_switch else "KILL_SWITCH_OFF",
                "All AI agents frozen" if body.master_kill_switch else "AI agent firewall resumed",
            )
        return {"policy": get_live_policy(), "stats": db.dashboard_stats()}

    @app.get("/api/actions")
    async def list_actions(_: None = Depends(require_unlocked)):
        return {"actions": db.list_actions(limit=30), "stats": db.dashboard_stats(), "policy": get_live_policy()}

    @app.post("/api/firewall/evaluate")
    async def api_evaluate_action(body: AgentEvaluateRequest, _: None = Depends(require_unlocked)):
        action = evaluate_agent_action(
            agent_name=body.agent_name,
            action_type=body.action_type,
            description=body.description,
            target=body.target,
            amount=body.amount,
            currency=body.currency,
            raw_payload=body.payload,
        )
        return {"action": action, "stats": db.dashboard_stats(), "audit": db.list_audit(limit=25)}

    @app.post("/api/firewall/scrub")
    async def api_scrub(body: ScrubRequest, _: None = Depends(require_unlocked)):
        pol = get_live_policy()
        res = scrub_secrets(body.text, enabled=pol["auto_scrub_secrets"])
        db.log_audit(
            actor=f"agent:{body.agent_name}",
            action="outbound_secret_scan",
            decision="SCRUBBED" if res["secrets_scrubbed"] > 0 else "CLEAN",
            detail=(
                f"Scrubbed {res['secrets_scrubbed']} leaked secret(s) before leaving Pi Desktop"
                if res["secrets_scrubbed"] > 0
                else "Outbound prompt passed secret check cleanly"
            ),
            secrets_blocked=res["secrets_scrubbed"],
        )
        return {"result": res, "stats": db.dashboard_stats(), "audit": db.list_audit(limit=25)}

    @app.post("/api/actions/{action_id}/approve")
    async def approve_action(
        action_id: int,
        humangate_pi_user: str | None = Cookie(default=None),
        x_pi_username: str | None = Header(default=None),
        _: None = Depends(require_unlocked),
    ):
        act = db.get_action(action_id)
        if not act:
            raise HTTPException(status_code=404, detail="Action not found.")
        if act["status"] != "PENDING_HUMAN_APPROVAL":
            return {"action": act, "stats": db.dashboard_stats()}

        label = signer_label((humangate_pi_user or "").strip() or (x_pi_username or "").strip())
        approval_text = (
            f"HumanGate Approval Receipt #{action_id}\n"
            f"Agent: {act['agent_name']}\n"
            f"Action: {act['description']}\n"
            f"Target: {act['target']}\n"
            f"Amount: {act['currency']} {act['amount']:,.2f}\n"
            f"Approved By: {label}"
        )
        seal = crypto.sign_content(
            kind="agent_approval",
            title=f"Approved: {act['agent_name']} ({act['amount']:,.2f} PI)",
            content_bytes=approval_text.encode("utf-8"),
            signer_label=label,
            metadata={"action_id": action_id, "agent": act["agent_name"], "amount": act["amount"], "currency": "PI"},
        )
        saved_seal = db.save_seal(
            kind="agent_approval",
            title=f"Approved: {act['agent_name']} ({act['amount']:,.2f} PI)",
            content_text=approval_text,
            seal=seal,
        )
        updated = db.update_action_decision(
            action_id,
            status="HUMAN_APPROVED",
            reason=f"Approved & cryptographically sealed by human ({crypto.key_fingerprint()}).",
            seal_id=saved_seal["id"],
        )
        db.log_audit(
            actor="user:human",
            action="approve_and_seal",
            decision="APPROVED_SEALED",
            detail=f"Approved {act['agent_name']} ({act['amount']:,.2f} PI) with Ed25519 Proof-of-Human seal #{saved_seal['id']}",
        )
        return {"action": updated, "seal_record": saved_seal, "stats": db.dashboard_stats()}

    @app.post("/api/actions/{action_id}/block")
    async def block_action(action_id: int, _: None = Depends(require_unlocked)):
        act = db.get_action(action_id)
        if not act:
            raise HTTPException(status_code=404, detail="Action not found.")
        if act["status"] != "PENDING_HUMAN_APPROVAL":
            return {"action": act, "stats": db.dashboard_stats()}
        updated = db.update_action_decision(
            action_id,
            status="HUMAN_BLOCKED",
            reason=f"Stopped by human Kill-Switch decision — {act['amount']:,.2f} PI saved.",
        )
        db.log_audit(
            actor="user:human",
            action="block_agent_action",
            decision="BLOCKED",
            detail=f"Blocked {act['agent_name']} action ({act['description']}) — saved {act['amount']:,.2f} PI",
            amount_saved=float(act["amount"]),
        )
        return {"action": updated, "stats": db.dashboard_stats()}

    @app.get("/api/seals")
    async def list_seals(_: None = Depends(require_unlocked)):
        return {"seals": db.list_seals(limit=25), "key_fingerprint": crypto.key_fingerprint()}

    @app.post("/api/seals/sign-text")
    async def sign_text(
        body: SealTextRequest,
        humangate_pi_user: str | None = Cookie(default=None),
        x_pi_username: str | None = Header(default=None),
        _: None = Depends(require_unlocked),
    ):
        if not body.content.strip():
            raise HTTPException(status_code=400, detail="Content to sign cannot be empty.")
        seal = crypto.sign_content(
            kind=body.kind,
            title=body.title.strip() or "Signed Human Document",
            content_bytes=body.content.encode("utf-8"),
            signer_label=signer_label((humangate_pi_user or "").strip() or (x_pi_username or "").strip()),
        )
        record = db.save_seal(
            kind=body.kind,
            title=body.title.strip() or "Signed Human Document",
            content_text=body.content,
            seal=seal,
        )
        db.log_audit(
            actor="user:human",
            action="proof_of_human_sign",
            decision="SEALED",
            detail=f"Issued Ed25519 Proof-of-Human seal #{record['id']} for '{record['title']}'",
        )
        return {"seal_record": record, "stats": db.dashboard_stats()}

    @app.post("/api/seals/sign-file")
    async def sign_file(
        file: UploadFile = File(...),
        title: str = Form(default=""),
        humangate_pi_user: str | None = Cookie(default=None),
        x_pi_username: str | None = Header(default=None),
        _: None = Depends(require_unlocked),
    ):
        raw = await file.read()
        if not raw:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")
        if len(raw) > 15 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="File exceeds 15 MB limit.")
        fname = file.filename or "document.bin"
        label = title.strip() or fname
        seal = crypto.sign_content(
            kind="file",
            title=label,
            content_bytes=raw,
            signer_label=signer_label((humangate_pi_user or "").strip() or (x_pi_username or "").strip()),
            metadata={"filename": fname, "bytes": len(raw)},
        )
        preview_txt = raw[:400].decode("utf-8", errors="replace")
        record = db.save_seal(kind="file", title=label, content_text=preview_txt, seal=seal)
        db.log_audit(
            actor="user:human",
            action="proof_of_human_sign_file",
            decision="SEALED",
            detail=f"Stamped file '{fname}' ({len(raw)} B) with Ed25519 seal #{record['id']}",
        )
        return {"seal_record": record, "stats": db.dashboard_stats()}

    @app.post("/api/seals/verify-text")
    async def verify_text(body: VerifyTextRequest, _: None = Depends(require_unlocked)):
        verdict = crypto.verify_content(body.content.encode("utf-8"), body.seal)
        db.log_audit(
            actor="user:verifier",
            action="verify_human_seal",
            decision="VERIFIED" if verdict["verified"] else "TAMPER_ALERT",
            detail=verdict["headline"],
        )
        return {"verdict": verdict, "stats": db.dashboard_stats()}

    @app.get("/api/call-code")
    async def get_call_code(_: None = Depends(require_unlocked)):
        return crypto.get_live_call_code()

    @app.post("/api/call-code/verify")
    async def verify_call_code(body: CallCodeVerifyRequest, _: None = Depends(require_unlocked)):
        res = crypto.verify_call_code(body.code)
        db.log_audit(
            actor="user:caller",
            action="anti_deepfake_call_check",
            decision="VERIFIED" if res["verified"] else "BLOCKED",
            detail=res["headline"],
        )
        return {"verdict": res}

    @app.get("/api/audit")
    async def get_audit(limit: int = 40, _: None = Depends(require_unlocked)):
        return {"events": db.list_audit(limit=min(limit, 100)), "stats": db.dashboard_stats()}

    @app.post("/mcp")
    async def mcp_endpoint(request: Request, x_agent_name: str | None = Header(default="solohost-agent")):
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON"}},
            )
        return handle_mcp_rpc(
            payload,
            agent_name=x_agent_name or "solohost-agent",
            evaluate_action=evaluate_agent_action,
            scrub_fn=lambda t: scrub_secrets(t, enabled=get_live_policy()["auto_scrub_secrets"]),
            verify_call_fn=crypto.verify_call_code,
        )

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    return app


app = create_app()
