"""HumanGate FastAPI application — Hardened Multi-Tenant Agent Firewall, Phone Kill-Switch & Ed25519 Proof-of-Human Signer."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import Cookie, Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator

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
PI_SESSION_COOKIE = "humangate_pi_session"
GUEST_COOKIE = "humangate_guest"

MAX_PI_AMOUNT = 1_000_000.0
RATE_WINDOW_SECONDS = 300
PIN_MAX_FAILS = 5
CALL_CODE_MAX_FAILS = 10


def _validate_non_negative_amount(v: float | None) -> float | None:
    if v is None:
        return None
    if not isinstance(v, (int, float)) or not math.isfinite(v):
        raise ValueError("Amount must be a finite number.")
    if v < 0:
        raise ValueError("Amount cannot be negative.")
    if v > MAX_PI_AMOUNT:
        raise ValueError(f"Amount cannot exceed {MAX_PI_AMOUNT:,.0f} PI.")
    return float(v)


class PinRequest(BaseModel):
    pin: str


class PiSessionRequest(BaseModel):
    access_token: str = ""
    username: str = ""
    uid: str = ""


class PolicyUpdateRequest(BaseModel):
    daily_spend_cap: float | None = None
    approval_threshold: float | None = None
    auto_scrub_secrets: bool | None = None
    master_kill_switch: bool | None = None

    @field_validator("daily_spend_cap", "approval_threshold")
    @classmethod
    def _check_policy_numbers(cls, v: float | None) -> float | None:
        return _validate_non_negative_amount(v)


class AgentEvaluateRequest(BaseModel):
    agent_name: str = "OpenClaw"
    action_type: str = "payment"
    description: str
    target: str = "external-api"
    amount: float = 0.0
    currency: str = "PI"
    payload: str = ""

    @field_validator("amount")
    @classmethod
    def _check_amount(cls, v: float) -> float:
        checked = _validate_non_negative_amount(v)
        assert checked is not None
        return checked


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


class PublicVerifyTextRequest(BaseModel):
    content: str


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


@dataclass(frozen=True)
class OwnerContext:
    owner_id: str
    pi_uid: str
    pi_username: str
    pi_authenticated: bool
    guest_token: str = ""


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter for PIN & Call-Code brute-force protection."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def _prune(self, key: str, now: float, window: int) -> deque[float]:
        dq = self._hits.setdefault(key, deque())
        cutoff = now - window
        while dq and dq[0] <= cutoff:
            dq.popleft()
        return dq

    def is_limited(self, scope: str, client_ip: str, limit: int, window: int = RATE_WINDOW_SECONDS) -> bool:
        now = time.monotonic()
        key = f"{scope}:{client_ip}"
        with self._lock:
            dq = self._prune(key, now, window)
            return len(dq) >= limit

    def record_failure(self, scope: str, client_ip: str, window: int = RATE_WINDOW_SECONDS) -> int:
        now = time.monotonic()
        key = f"{scope}:{client_ip}"
        with self._lock:
            dq = self._prune(key, now, window)
            dq.append(now)
            return len(dq)

    def reset(self, scope: str, client_ip: str) -> None:
        key = f"{scope}:{client_ip}"
        with self._lock:
            self._hits.pop(key, None)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _sign_token(secret: str, payload: dict[str, Any], ttl_seconds: int = 60 * 60 * 24 * 7) -> str:
    body = {**payload, "exp": int(time.time()) + ttl_seconds}
    encoded = _b64url_encode(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{sig}"


def _verify_token(secret: str, token: str | None, expected_purpose: str) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    try:
        encoded, sig = token.rsplit(".", 1)
        expected_sig = hmac.new(secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
        if payload.get("p") != expected_purpose:
            return None
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def _make_session_token(settings: Settings) -> str:
    return hmac.new(
        settings.session_secret.encode("utf-8"),
        settings.gate_pin.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _is_https_request(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    fwd = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return fwd == "https"


def _client_ip(request: Request) -> str:
    fwd = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    if fwd:
        return fwd
    return request.client.host if request.client and request.client.host else "local"


def create_app(
    settings_override: Settings | None = None,
    pi_client_override: PiPlatformClient | None = None,
) -> FastAPI:
    settings = settings_override or load_settings()
    db = GateDB(settings.db_path)
    crypto = CryptoEngine(settings.key_path, settings.call_secret_path, master_seed=settings.master_seed)
    pi_client = pi_client_override or PiPlatformClient(settings.pi_network_api_key)
    rate_limiter = SlidingWindowRateLimiter()

    app = FastAPI(title=settings.gate_name, version="0.2.0", docs_url="/api/docs", redoc_url=None)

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

    def _set_auth_cookie(response: Response, request: Request, key: str, value: str, max_age: int = 60 * 60 * 24 * 7) -> None:
        is_https = _is_https_request(request)
        response.set_cookie(
            key=key,
            value=value,
            httponly=True,
            samesite="none" if is_https else "lax",
            secure=is_https,
            max_age=max_age,
        )

    def resolve_owner(
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        x_guest_token: str | None = Header(default=None),
        humangate_pi_session: str | None = Cookie(default=None),
        humangate_guest: str | None = Cookie(default=None),
    ) -> OwnerContext:
        # 1. Server-verified Pi Sign-In session (Bearer header preferred for iframe compatibility, else HttpOnly cookie)
        bearer = ""
        if authorization and authorization.lower().startswith("bearer "):
            bearer = authorization[7:].strip()

        for raw_tok in (bearer, humangate_pi_session):
            payload = _verify_token(settings.session_secret, raw_tok, expected_purpose="pi")
            if payload and payload.get("uid") and payload.get("u"):
                uid = str(payload["uid"])
                uname = str(payload["u"])
                return OwnerContext(
                    owner_id=f"pi:{uid}",
                    pi_uid=uid,
                    pi_username=uname,
                    pi_authenticated=True,
                )

        # 2. SoloHost single-owner local installation (PI_USERNAME configured via env)
        if settings.pi_username:
            return OwnerContext(
                owner_id="local_owner",
                pi_uid="",
                pi_username=settings.pi_username,
                pi_authenticated=False,
            )

        # 3. Public multi-tenant guest isolation via server-signed guest session token
        for raw_guest in (x_guest_token, humangate_guest):
            g_payload = _verify_token(settings.session_secret, raw_guest, expected_purpose="guest")
            if g_payload and g_payload.get("oid"):
                return OwnerContext(
                    owner_id=str(g_payload["oid"]),
                    pi_uid="",
                    pi_username="",
                    pi_authenticated=False,
                    guest_token=str(raw_guest),
                )

        # Mint a brand-new isolated guest tenant
        guest_oid = f"guest:{secrets.token_hex(12)}"
        new_guest_token = _sign_token(settings.session_secret, {"p": "guest", "oid": guest_oid})
        _set_auth_cookie(response, request, GUEST_COOKIE, new_guest_token)
        return OwnerContext(
            owner_id=guest_oid,
            pi_uid="",
            pi_username="",
            pi_authenticated=False,
            guest_token=new_guest_token,
        )

    def get_live_policy(owner_id: str) -> dict[str, Any]:
        return {
            "daily_spend_cap": float(db.get_policy_value(owner_id, "daily_spend_cap", str(settings.daily_spend_cap))),
            "approval_threshold": float(
                db.get_policy_value(owner_id, "approval_threshold", str(settings.approval_threshold))
            ),
            "auto_scrub_secrets": db.get_policy_value(
                owner_id, "auto_scrub_secrets", "true" if settings.auto_scrub_secrets else "false"
            ).lower()
            == "true",
            "master_kill_switch": db.get_policy_value(owner_id, "master_kill_switch", "false").lower() == "true",
        }

    def signer_label(owner: OwnerContext) -> str:
        if owner.pi_authenticated and owner.pi_username:
            return f"@{owner.pi_username.lstrip('@')} (Pi Verified)"
        if owner.pi_username:
            return f"@{owner.pi_username.lstrip('@')} (SoloHost Local)"
        return f"{settings.gate_name} Local Owner"

    def require_unlocked(humangate_session: str | None = Cookie(default=None)) -> None:
        if not settings.pin_enabled:
            return
        expected = _make_session_token(settings)
        if not humangate_session or not hmac.compare_digest(humangate_session, expected):
            raise HTTPException(status_code=401, detail="HumanGate is locked. Enter your PIN.")

    def evaluate_agent_action(
        *,
        owner_id: str,
        agent_name: str,
        action_type: str,
        description: str,
        target: str,
        amount: float,
        currency: str = "PI",
        raw_payload: str = "",
    ) -> dict[str, Any]:
        if not isinstance(amount, (int, float)) or not math.isfinite(amount) or amount < 0 or amount > MAX_PI_AMOUNT:
            raise HTTPException(status_code=400, detail="Amount must be a finite number between 0 and 1,000,000 PI.")

        pol = get_live_policy(owner_id)
        scrub_res = scrub_secrets(raw_payload, enabled=pol["auto_scrub_secrets"])
        secrets_count = scrub_res["secrets_scrubbed"]
        clean_payload = scrub_res["clean_text"]
        spent_now = db.spent_today(owner_id)

        if pol["master_kill_switch"]:
            action = db.create_action(
                owner_id=owner_id,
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
                owner_id=owner_id,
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
            owner_id=owner_id,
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
            owner_id=owner_id,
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

    @app.get("/terms", response_class=HTMLResponse)
    async def serve_terms():
        return FileResponse(STATIC_DIR / "terms.html")

    @app.get("/verify/{public_id}", response_class=HTMLResponse)
    async def serve_public_verify(public_id: str):
        return FileResponse(STATIC_DIR / "verify.html")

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
            "kill_switch": get_live_policy("local_owner")["master_kill_switch"],
        }

    @app.get("/api/state")
    async def get_state(
        owner: OwnerContext = Depends(resolve_owner),
        humangate_session: str | None = Cookie(default=None),
    ):
        unlocked = True
        if settings.pin_enabled:
            unlocked = bool(
                humangate_session
                and hmac.compare_digest(humangate_session, _make_session_token(settings))
            )
        pol = get_live_policy(owner.owner_id)
        return {
            "gate_name": settings.gate_name,
            "pi_username": owner.pi_username,
            "pi_authenticated": owner.pi_authenticated,
            "guest_token": owner.guest_token,
            "pi_sandbox": settings.pi_sandbox,
            "pi_payments_key_configured": pi_client.configured,
            "certified_seal_price_pi": CERTIFIED_SEAL_PRICE_PI,
            "signer_label": signer_label(owner),
            "key_fingerprint": crypto.key_fingerprint(),
            "public_key_b64": crypto.public_key_b64(),
            "pin_enabled": settings.pin_enabled,
            "unlocked": unlocked,
            "policy": pol,
            "stats": db.dashboard_stats(owner.owner_id),
            "call_code": crypto.get_live_call_code(owner.owner_id),
        }

    @app.post("/api/pi/session")
    async def set_pi_session(body: PiSessionRequest, request: Request, response: Response):
        """Verify Pi access_token directly against Pi Platform API /v2/me before issuing a signed session."""
        try:
            verified = pi_client.verify_access_token(body.access_token)
        except PiPaymentError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        clean_uid = verified["uid"]
        clean_user = verified["username"][:64]
        session_token = _sign_token(
            settings.session_secret,
            {"p": "pi", "uid": clean_uid, "u": clean_user},
        )
        _set_auth_cookie(response, request, PI_SESSION_COOKIE, session_token)
        owner = OwnerContext(
            owner_id=f"pi:{clean_uid}",
            pi_uid=clean_uid,
            pi_username=clean_user,
            pi_authenticated=True,
        )
        db.log_audit(
            owner_id=owner.owner_id,
            actor=f"pi:@{clean_user}",
            action="pi_sign_in",
            decision="VERIFIED",
            detail=f"Server-verified Pi Sign-In via /v2/me (@{clean_user})",
        )
        return {
            "pi_username": clean_user,
            "pi_uid": clean_uid,
            "pi_authenticated": True,
            "session_token": session_token,
            "signer_label": signer_label(owner),
        }

    def _build_fulfilled_response(order: dict[str, Any], *, already_fulfilled: bool) -> dict[str, Any]:
        oid = order["owner_id"]
        existing_seal = (
            db.get_seal(int(order["fulfilled_resource_id"]), owner_id=oid)
            if order.get("fulfilled_resource_id")
            else None
        )
        existing_action = (
            db.get_action(int(order["reference_id"]), owner_id=oid)
            if order.get("reference_id")
            else None
        )
        return {
            "status": "fulfilled",
            "already_fulfilled": already_fulfilled,
            "order": order,
            "seal_record": existing_seal,
            "action": existing_action,
        }

    def _fulfill_claimed_pi_order(
        order: dict[str, Any],
        payment_id: str,
        txid: str,
        owner: OwnerContext,
    ) -> dict[str, Any]:
        oid = order["owner_id"]
        label = signer_label(owner)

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
                owner_id=oid,
                kind="pi_certified_seal",
                title=f"[Pi Certified] {order['draft_title'] or 'Signed Document'}",
                content_text=order["draft_content"],
                seal=seal,
            )
            updated_order = db.mark_pi_order_fulfilled(order["order_id"], payment_id, txid, saved_seal["id"])
            db.log_audit(
                owner_id=oid,
                actor=f"pi:@{owner.pi_username}" if owner.pi_username else "user:human",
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
            act = db.get_action(act_id, owner_id=oid)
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
                owner_id=oid,
                kind="pi_agent_approval",
                title=f"[Pi Paid] Approved {act['agent_name']} ({act['amount']:,.2f} PI)",
                content_text=approval_text,
                seal=seal,
            )
            updated_action = db.update_action_decision(
                act_id,
                owner_id=oid,
                status="HUMAN_APPROVED",
                reason=f"Approved via verified {order['expected_amount']:,.2f} PI payment (tx {txid[:10]}...) & Ed25519 sealed.",
                seal_id=saved_seal["id"],
            )
            updated_order = db.mark_pi_order_fulfilled(order["order_id"], payment_id, txid, saved_seal["id"])
            db.log_audit(
                owner_id=oid,
                actor=f"pi:@{owner.pi_username}" if owner.pi_username else "user:human",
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

    def _approve_pi_payment(payment_id: str, owner: OwnerContext) -> dict[str, Any]:
        try:
            pi_payment = pi_client.get_payment(payment_id)
        except PiPaymentError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        meta = pi_payment.get("metadata") or {}
        order_id = str(meta.get("order_id") or "")
        order = db.get_pi_order(order_id) or db.get_pi_order_by_payment_id(payment_id)
        if not order:
            raise HTTPException(status_code=404, detail="Unknown server order for this Pi payment.")
        if order["owner_id"] != owner.owner_id:
            raise HTTPException(status_code=403, detail="This payment order belongs to a different account.")

        try:
            validate_u2a_payment_against_order(pi_payment, order)
        except PiPaymentError as exc:
            db.log_audit(owner.owner_id, "pi:payments", "pi_payment_approve", "BLOCKED", exc.message)
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        if order["status"] in ("approved", "fulfilling", "fulfilled"):
            return {"status": order["status"], "payment_id": payment_id, "order_id": order["order_id"]}

        db.bind_pi_payment(order["order_id"], payment_id, "approving")
        try:
            pi_status = pi_payment.get("status") or {}
            if not pi_status.get("developer_approved"):
                pi_client.approve_payment(payment_id)
        except PiPaymentError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        db.bind_pi_payment(order["order_id"], payment_id, "approved")
        db.log_audit(
            owner_id=owner.owner_id,
            actor="pi:payments",
            action="pi_payment_approve",
            decision="APPROVED",
            detail=f"Server-approved U2A payment {payment_id} ({order['expected_amount']} PI) for {order['product_code']}",
        )
        return {"status": "approved", "payment_id": payment_id, "order_id": order["order_id"]}

    def _complete_pi_payment(payment_id: str, txid: str, owner: OwnerContext) -> dict[str, Any]:
        clean_txid = txid.strip()
        if not clean_txid:
            raise HTTPException(status_code=400, detail="txid is required.")

        existing = db.get_pi_order_by_payment_id(payment_id)
        if existing:
            if existing["owner_id"] != owner.owner_id:
                raise HTTPException(status_code=403, detail="This payment order belongs to a different account.")
            if existing["status"] == "fulfilled":
                return _build_fulfilled_response(existing, already_fulfilled=True)

        try:
            pi_payment = pi_client.get_payment(payment_id)
        except PiPaymentError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        meta = pi_payment.get("metadata") or {}
        order_id = str(meta.get("order_id") or "")
        order = existing or db.get_pi_order(order_id)
        if not order:
            raise HTTPException(status_code=404, detail="Unknown server order for this Pi payment.")
        if order["owner_id"] != owner.owner_id:
            raise HTTPException(status_code=403, detail="This payment order belongs to a different account.")

        try:
            validate_u2a_payment_against_order(pi_payment, order, require_txid=clean_txid)
        except PiPaymentError as exc:
            db.log_audit(owner.owner_id, "pi:payments", "pi_payment_complete", "BLOCKED", exc.message)
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        # Atomic SQLite BEGIN IMMEDIATE lock — guarantees exactly one thread fulfills an order
        claim = db.claim_pi_order_for_fulfillment(order["order_id"], payment_id, clean_txid)
        if claim == "already_fulfilled":
            fresh = db.get_pi_order(order["order_id"]) or order
            return _build_fulfilled_response(fresh, already_fulfilled=True)

        if claim == "in_progress":
            # Wait briefly for the winning concurrent request to finish fulfilling
            for _ in range(30):
                time.sleep(0.05)
                fresh = db.get_pi_order(order["order_id"])
                if fresh and fresh["status"] == "fulfilled":
                    return _build_fulfilled_response(fresh, already_fulfilled=True)
            raise HTTPException(status_code=409, detail="Payment completion already in progress. Please retry.")

        if claim != "claimed":
            raise HTTPException(status_code=404, detail="Unknown server order for this Pi payment.")

        try:
            pi_status = pi_payment.get("status") or {}
            if not pi_status.get("developer_completed"):
                pi_client.complete_payment(payment_id, clean_txid)
            return _fulfill_claimed_pi_order(order, payment_id, clean_txid, owner)
        except PiPaymentError as exc:
            db.release_pi_order_claim(order["order_id"])
            db.log_audit(owner.owner_id, "pi:payments", "pi_payment_complete", "BLOCKED", exc.message)
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        except Exception:
            db.release_pi_order_claim(order["order_id"])
            raise

    @app.post("/api/pi/payments/prepare")
    async def prepare_pi_payment(
        body: PiPaymentPrepareRequest,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        order_id = f"hg_{secrets.token_hex(8)}"

        if body.product_code == "certified_human_seal":
            if not body.content.strip():
                raise HTTPException(status_code=400, detail="Document content is required to certify a seal.")
            title = body.title.strip() or "Signed Human Document"
            order = db.create_pi_order(
                owner_id=owner.owner_id,
                order_id=order_id,
                product_code="certified_human_seal",
                expected_amount=CERTIFIED_SEAL_PRICE_PI,
                memo=f"HumanGate Certified Seal: {title[:40]}",
                draft_title=title,
                draft_content=body.content,
                pi_uid=owner.pi_uid,
                pi_username=owner.pi_username,
            )
        elif body.product_code == "agent_spend_approval":
            if not body.action_id:
                raise HTTPException(status_code=400, detail="action_id is required.")
            act = db.get_action(body.action_id, owner_id=owner.owner_id)
            if not act:
                raise HTTPException(status_code=404, detail="Frozen agent action not found.")
            if act["status"] != "PENDING_HUMAN_APPROVAL":
                raise HTTPException(status_code=400, detail="Action is no longer pending approval.")
            amount_pi = round(float(act["amount"]), 6)
            if amount_pi <= 0:
                raise HTTPException(status_code=400, detail="Action amount must be greater than 0 PI.")
            order = db.create_pi_order(
                owner_id=owner.owner_id,
                order_id=order_id,
                product_code="agent_spend_approval",
                expected_amount=amount_pi,
                memo=f"HumanGate Approve {act['agent_name']} #{act['id']}",
                reference_id=act["id"],
                pi_uid=owner.pi_uid,
                pi_username=owner.pi_username,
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
    async def api_approve_pi_payment(
        body: PiPaymentApproveRequest,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        return _approve_pi_payment(body.payment_id.strip(), owner)

    @app.post("/api/pi/payments/complete")
    async def api_complete_pi_payment(
        body: PiPaymentCompleteRequest,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        return _complete_pi_payment(body.payment_id.strip(), body.txid.strip(), owner)

    @app.post("/api/pi/payments/incomplete")
    async def api_incomplete_pi_payment(
        body: PiIncompletePaymentRequest,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        payment = body.payment or {}
        payment_id = str(payment.get("identifier") or "").strip()
        if not payment_id:
            raise HTTPException(status_code=400, detail="Incomplete payment missing identifier.")
        status_obj = payment.get("status") or {}
        tx_obj = payment.get("transaction") or {}
        txid = str(tx_obj.get("txid") or "").strip()

        if status_obj.get("cancelled") or status_obj.get("user_cancelled"):
            return {"handled": True, "status": "cancelled", "payment_id": payment_id}
        if not status_obj.get("developer_approved"):
            return {"handled": True, **_approve_pi_payment(payment_id, owner)}
        if txid and not status_obj.get("developer_completed"):
            return {"handled": True, **_complete_pi_payment(payment_id, txid, owner)}
        return {"handled": True, "status": "checked", "payment_id": payment_id}

    @app.get("/api/pi/payments")
    async def list_pi_payments(
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        return {"payments": db.list_pi_orders(owner.owner_id, limit=25), "key_configured": pi_client.configured}

    @app.post("/api/auth/unlock")
    async def unlock(
        body: PinRequest,
        request: Request,
        response: Response,
        owner: OwnerContext = Depends(resolve_owner),
    ):
        if not settings.pin_enabled:
            return {"unlocked": True}
        ip = _client_ip(request)
        if rate_limiter.is_limited("pin_unlock", ip, PIN_MAX_FAILS):
            db.log_audit(owner.owner_id, "user:web", "pin_unlock", "RATE_LIMITED", "Locked out after repeated bad PINs")
            raise HTTPException(
                status_code=429,
                detail="Too many failed PIN attempts. Wait 5 minutes before trying again.",
                headers={"Retry-After": str(RATE_WINDOW_SECONDS)},
            )
        if not hmac.compare_digest(body.pin.strip(), settings.gate_pin):
            fails = rate_limiter.record_failure("pin_unlock", ip)
            db.log_audit(owner.owner_id, "user:web", "pin_unlock", "BLOCKED", f"Incorrect PIN entered ({fails}/{PIN_MAX_FAILS})")
            raise HTTPException(status_code=401, detail="Incorrect PIN.")
        rate_limiter.reset("pin_unlock", ip)
        _set_auth_cookie(response, request, SESSION_COOKIE, _make_session_token(settings))
        db.log_audit(owner.owner_id, "user:web", "pin_unlock", "ALLOWED", "HumanGate unlocked locally")
        return {"unlocked": True}

    @app.post("/api/auth/logout")
    async def logout(response: Response):
        response.delete_cookie(SESSION_COOKIE)
        return {"unlocked": False}

    @app.post("/api/policy")
    async def update_policy(
        body: PolicyUpdateRequest,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        if body.daily_spend_cap is not None:
            db.set_policy_value(owner.owner_id, "daily_spend_cap", str(round(body.daily_spend_cap, 2)))
        if body.approval_threshold is not None:
            db.set_policy_value(owner.owner_id, "approval_threshold", str(round(body.approval_threshold, 2)))
        if body.auto_scrub_secrets is not None:
            db.set_policy_value(owner.owner_id, "auto_scrub_secrets", "true" if body.auto_scrub_secrets else "false")
        if body.master_kill_switch is not None:
            db.set_policy_value(owner.owner_id, "master_kill_switch", "true" if body.master_kill_switch else "false")
            db.log_audit(
                owner.owner_id,
                "user:human",
                "master_kill_switch",
                "KILL_SWITCH_ON" if body.master_kill_switch else "KILL_SWITCH_OFF",
                "All AI agents frozen" if body.master_kill_switch else "AI agent firewall resumed",
            )
        return {"policy": get_live_policy(owner.owner_id), "stats": db.dashboard_stats(owner.owner_id)}

    @app.get("/api/actions")
    async def list_actions(
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        return {
            "actions": db.list_actions(owner.owner_id, limit=30),
            "stats": db.dashboard_stats(owner.owner_id),
            "policy": get_live_policy(owner.owner_id),
        }

    @app.post("/api/firewall/evaluate")
    async def api_evaluate_action(
        body: AgentEvaluateRequest,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        action = evaluate_agent_action(
            owner_id=owner.owner_id,
            agent_name=body.agent_name,
            action_type=body.action_type,
            description=body.description,
            target=body.target,
            amount=body.amount,
            currency=body.currency,
            raw_payload=body.payload,
        )
        return {
            "action": action,
            "stats": db.dashboard_stats(owner.owner_id),
            "audit": db.list_audit(owner.owner_id, limit=25),
        }

    @app.post("/api/firewall/scrub")
    async def api_scrub(
        body: ScrubRequest,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        pol = get_live_policy(owner.owner_id)
        res = scrub_secrets(body.text, enabled=pol["auto_scrub_secrets"])
        db.log_audit(
            owner_id=owner.owner_id,
            actor=f"agent:{body.agent_name}",
            action="outbound_secret_scan",
            decision="SCRUBBED" if res["secrets_scrubbed"] > 0 else "CLEAN",
            detail=(
                f"Scrubbed {res['secrets_scrubbed']} leaked secret(s) before leaving HumanGate"
                if res["secrets_scrubbed"] > 0
                else "Outbound prompt passed secret check cleanly"
            ),
            secrets_blocked=res["secrets_scrubbed"],
        )
        return {
            "result": res,
            "stats": db.dashboard_stats(owner.owner_id),
            "audit": db.list_audit(owner.owner_id, limit=25),
        }

    @app.post("/api/actions/{action_id}/approve")
    async def approve_action(
        action_id: int,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        act = db.get_action(action_id, owner_id=owner.owner_id)
        if not act:
            raise HTTPException(status_code=404, detail="Action not found.")
        if act["status"] != "PENDING_HUMAN_APPROVAL":
            return {"action": act, "stats": db.dashboard_stats(owner.owner_id)}

        label = signer_label(owner)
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
            owner_id=owner.owner_id,
            kind="agent_approval",
            title=f"Approved: {act['agent_name']} ({act['amount']:,.2f} PI)",
            content_text=approval_text,
            seal=seal,
        )
        updated = db.update_action_decision(
            action_id,
            owner_id=owner.owner_id,
            status="HUMAN_APPROVED",
            reason=f"Approved & cryptographically sealed by human ({crypto.key_fingerprint()}).",
            seal_id=saved_seal["id"],
        )
        db.log_audit(
            owner_id=owner.owner_id,
            actor="user:human",
            action="approve_and_seal",
            decision="APPROVED_SEALED",
            detail=f"Approved {act['agent_name']} ({act['amount']:,.2f} PI) with Ed25519 Proof-of-Human seal #{saved_seal['id']}",
        )
        return {"action": updated, "seal_record": saved_seal, "stats": db.dashboard_stats(owner.owner_id)}

    @app.post("/api/actions/{action_id}/block")
    async def block_action(
        action_id: int,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        act = db.get_action(action_id, owner_id=owner.owner_id)
        if not act:
            raise HTTPException(status_code=404, detail="Action not found.")
        if act["status"] != "PENDING_HUMAN_APPROVAL":
            return {"action": act, "stats": db.dashboard_stats(owner.owner_id)}
        updated = db.update_action_decision(
            action_id,
            owner_id=owner.owner_id,
            status="HUMAN_BLOCKED",
            reason=f"Stopped by human Kill-Switch decision — {act['amount']:,.2f} PI saved.",
        )
        db.log_audit(
            owner_id=owner.owner_id,
            actor="user:human",
            action="block_agent_action",
            decision="BLOCKED",
            detail=f"Blocked {act['agent_name']} action ({act['description']}) — saved {act['amount']:,.2f} PI",
            amount_saved=float(act["amount"]),
        )
        return {"action": updated, "stats": db.dashboard_stats(owner.owner_id)}

    @app.get("/api/seals")
    async def list_seals(
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        return {"seals": db.list_seals(owner.owner_id, limit=25), "key_fingerprint": crypto.key_fingerprint()}

    @app.post("/api/seals/sign-text")
    async def sign_text(
        body: SealTextRequest,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        if not body.content.strip():
            raise HTTPException(status_code=400, detail="Content to sign cannot be empty.")
        seal = crypto.sign_content(
            kind=body.kind,
            title=body.title.strip() or "Signed Human Document",
            content_bytes=body.content.encode("utf-8"),
            signer_label=signer_label(owner),
        )
        record = db.save_seal(
            owner_id=owner.owner_id,
            kind=body.kind,
            title=body.title.strip() or "Signed Human Document",
            content_text=body.content,
            seal=seal,
        )
        db.log_audit(
            owner_id=owner.owner_id,
            actor="user:human",
            action="proof_of_human_sign",
            decision="SEALED",
            detail=f"Issued Ed25519 Proof-of-Human seal #{record['id']} for '{record['title']}'",
        )
        return {"seal_record": record, "stats": db.dashboard_stats(owner.owner_id)}

    @app.post("/api/seals/sign-file")
    async def sign_file(
        file: UploadFile = File(...),
        title: str = Form(default=""),
        owner: OwnerContext = Depends(resolve_owner),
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
            signer_label=signer_label(owner),
            metadata={"filename": fname, "bytes": len(raw)},
        )
        preview_txt = raw[:400].decode("utf-8", errors="replace")
        record = db.save_seal(
            owner_id=owner.owner_id,
            kind="file",
            title=label,
            content_text=preview_txt,
            seal=seal,
        )
        db.log_audit(
            owner_id=owner.owner_id,
            actor="user:human",
            action="proof_of_human_sign_file",
            decision="SEALED",
            detail=f"Stamped file '{fname}' ({len(raw)} B) with Ed25519 seal #{record['id']}",
        )
        return {"seal_record": record, "stats": db.dashboard_stats(owner.owner_id)}

    @app.post("/api/seals/verify-text")
    async def verify_text(
        body: VerifyTextRequest,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        verdict = crypto.verify_content(body.content.encode("utf-8"), body.seal)
        db.log_audit(
            owner_id=owner.owner_id,
            actor="user:verifier",
            action="verify_human_seal",
            decision="VERIFIED" if verdict["verified"] else "TAMPER_ALERT",
            detail=verdict["headline"],
        )
        return {"verdict": verdict, "stats": db.dashboard_stats(owner.owner_id)}

    @app.post("/api/seals/verify-file")
    async def verify_file(
        file: UploadFile = File(...),
        seal_json: str = Form(...),
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        raw = await file.read()
        if not raw:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")
        if len(raw) > 15 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="File exceeds 15 MB limit.")
        try:
            seal = json.loads(seal_json)
            if not isinstance(seal, dict):
                raise ValueError("Seal must be a JSON object")
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid Seal JSON.")
        verdict = crypto.verify_content(raw, seal)
        fname = file.filename or "file.bin"
        db.log_audit(
            owner_id=owner.owner_id,
            actor="user:verifier",
            action="verify_human_seal_file",
            decision="VERIFIED" if verdict["verified"] else "TAMPER_ALERT",
            detail=f"File '{fname}' ({len(raw)} B): {verdict['headline']}",
        )
        return {"verdict": verdict, "filename": fname, "bytes": len(raw), "stats": db.dashboard_stats(owner.owner_id)}

    @app.get("/api/public/seals/{public_id}")
    async def get_public_seal(public_id: str):
        rec = db.get_seal_by_public_id(public_id)
        if not rec:
            raise HTTPException(status_code=404, detail="HumanGate certificate not found.")
        seal = rec["seal"]
        meta = seal.get("metadata") or {}
        txid = str(meta.get("pi_txid") or "").strip()
        net = "testnet" if settings.pi_sandbox else "mainnet"
        explorer_url = f"https://blockexplorer.minepi.com/{net}/transactions/{txid}" if txid else ""
        return {
            "public_id": rec["public_id"],
            "title": rec["title"],
            "kind": rec["kind"],
            "created_at": rec["created_at"],
            "content_sha256": rec["content_sha256"],
            "signature_valid": crypto.verify_seal_signature_only(seal),
            "pi_txid": txid,
            "pi_explorer_url": explorer_url,
            "seal": seal,
        }

    @app.post("/api/public/seals/{public_id}/verify-text")
    async def public_verify_seal_text(public_id: str, body: PublicVerifyTextRequest):
        rec = db.get_seal_by_public_id(public_id)
        if not rec:
            raise HTTPException(status_code=404, detail="HumanGate certificate not found.")
        verdict = crypto.verify_content(body.content.encode("utf-8"), rec["seal"])
        return {"verdict": verdict, "public_id": public_id}

    @app.post("/api/public/seals/{public_id}/verify-file")
    async def public_verify_seal_file(public_id: str, file: UploadFile = File(...)):
        rec = db.get_seal_by_public_id(public_id)
        if not rec:
            raise HTTPException(status_code=404, detail="HumanGate certificate not found.")
        raw = await file.read()
        if not raw:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")
        if len(raw) > 15 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="File exceeds 15 MB limit.")
        verdict = crypto.verify_content(raw, rec["seal"])
        return {"verdict": verdict, "public_id": public_id, "filename": file.filename or "file.bin", "bytes": len(raw)}

    @app.get("/api/mcp/token")
    async def get_mcp_token_status(
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        meta = db.get_mcp_token_meta(owner.owner_id)
        return {"configured": bool(meta), **(meta or {"token_prefix": "", "created_at": "", "last_used_at": ""})}

    @app.post("/api/mcp/token/rotate")
    async def rotate_mcp_token(
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        issued = db.rotate_mcp_token(owner.owner_id)
        db.log_audit(
            owner_id=owner.owner_id,
            actor="user:human",
            action="mcp_token_rotated",
            decision="ISSUED",
            detail=f"Issued new private AI Agent MCP key ({issued['token_prefix']})",
        )
        return {
            "token": issued["token"],
            "token_prefix": issued["token_prefix"],
            "created_at": issued["created_at"],
            "header_name": "X-HumanGate-Key",
        }

    @app.get("/api/call-code")
    async def get_call_code(
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        return crypto.get_live_call_code(owner.owner_id)

    @app.post("/api/call-code/verify")
    async def verify_call_code(
        body: CallCodeVerifyRequest,
        request: Request,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        ip = _client_ip(request)
        if rate_limiter.is_limited("call_code", ip, CALL_CODE_MAX_FAILS):
            db.log_audit(owner.owner_id, "user:caller", "anti_deepfake_call_check", "RATE_LIMITED", "Too many failed call-code guesses")
            raise HTTPException(
                status_code=429,
                detail="Too many failed Call Code checks. Wait 5 minutes.",
                headers={"Retry-After": str(RATE_WINDOW_SECONDS)},
            )
        res = crypto.verify_call_code(body.code, owner_id=owner.owner_id)
        if res["verified"]:
            rate_limiter.reset("call_code", ip)
        else:
            rate_limiter.record_failure("call_code", ip)
        db.log_audit(
            owner_id=owner.owner_id,
            actor="user:caller",
            action="anti_deepfake_call_check",
            decision="VERIFIED" if res["verified"] else "BLOCKED",
            detail=res["headline"],
        )
        return {"verdict": res}

    @app.get("/api/audit")
    async def get_audit(
        limit: int = 40,
        owner: OwnerContext = Depends(resolve_owner),
        _: None = Depends(require_unlocked),
    ):
        return {
            "events": db.list_audit(owner.owner_id, limit=min(limit, 100)),
            "stats": db.dashboard_stats(owner.owner_id),
        }

    @app.post("/mcp")
    async def mcp_endpoint(
        request: Request,
        response: Response,
        x_agent_name: str | None = Header(default="solohost-agent"),
        x_humangate_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
        owner: OwnerContext = Depends(resolve_owner),
    ):
        # Support per-user private Agent Key (X-HumanGate-Key or Bearer hgmcp_...)
        raw_mcp_key = (x_humangate_key or "").strip()
        if not raw_mcp_key and authorization and authorization.lower().startswith("bearer hgmcp_"):
            raw_mcp_key = authorization[7:].strip()

        target_owner_id = owner.owner_id
        if raw_mcp_key:
            resolved_oid = db.resolve_mcp_token(raw_mcp_key)
            if not resolved_oid:
                return JSONResponse(
                    status_code=401,
                    content={"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Invalid HumanGate Agent Key."}},
                )
            target_owner_id = resolved_oid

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
            evaluate_action=lambda **kw: evaluate_agent_action(owner_id=target_owner_id, **kw),
            scrub_fn=lambda t: scrub_secrets(t, enabled=get_live_policy(target_owner_id)["auto_scrub_secrets"]),
            verify_call_fn=lambda code: crypto.verify_call_code(code, owner_id=target_owner_id),
        )

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    return app


app = create_app()
