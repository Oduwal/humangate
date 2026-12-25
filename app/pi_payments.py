"""Server-side Pi Platform API v2 client for Pi Identity (/v2/me) and U2A Pi Payments (/v2/payments/*)."""
from __future__ import annotations

from typing import Any

import httpx

PI_PLATFORM_API_BASE = "https://api.minepi.com"
CERTIFIED_SEAL_PRICE_PI = 0.5


class PiPaymentError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class PiPlatformClient:
    """Thin client for https://api.minepi.com/v2/* using server-only PI_NETWORK_API_KEY and user access tokens."""

    def __init__(self, api_key: str, base_url: str = PI_PLATFORM_API_BASE, transport: httpx.BaseTransport | None = None):
        cleaned = api_key.strip().strip('"').strip("'")
        if cleaned.lower().startswith("key "):
            cleaned = cleaned[4:].strip()
        self._api_key = cleaned
        self.base_url = base_url.rstrip("/")
        self._transport = transport

    @property
    def configured(self) -> bool:
        return bool(self._api_key)

    def _headers(self) -> dict[str, str]:
        if not self._api_key:
            raise PiPaymentError(
                "PI_NETWORK_API_KEY is not configured on the server. Set it in your server environment.",
                status_code=503,
            )
        return {
            "Authorization": f"Key {self._api_key}",
            "Content-Type": "application/json",
        }

    def verify_access_token(self, access_token: str) -> dict[str, Any]:
        """Verify a Pi user accessToken directly against GET https://api.minepi.com/v2/me."""
        tok = access_token.strip()
        if not tok:
            raise PiPaymentError("Missing Pi access_token.", status_code=401)
        try:
            with httpx.Client(base_url=self.base_url, timeout=12.0, transport=self._transport) as client:
                resp = client.get(
                    "/v2/me",
                    headers={"Authorization": f"Bearer {tok}"},
                )
        except Exception:
            raise PiPaymentError("Could not reach Pi Platform API to verify Pi identity.", status_code=502)
        if resp.status_code != 200:
            raise PiPaymentError("Invalid or expired Pi access token.", status_code=401)
        data = resp.json()
        uid = str(data.get("uid") or "").strip()
        username = str(data.get("username") or "").strip().lstrip("@")
        if not uid or not username:
            raise PiPaymentError("Pi /v2/me response missing uid or username.", status_code=401)
        return {"uid": uid, "username": username}

    def _log_pi_error(self, op: str, payment_id: str, resp: httpx.Response) -> str:
        snippet = (resp.text or "").strip().replace("\n", " ")[:300]
        print(f"[PI_PLATFORM_ERROR] op={op} payment={payment_id} http={resp.status_code} body={snippet}", flush=True)
        return snippet

    def get_payment(self, payment_id: str) -> dict[str, Any]:
        with httpx.Client(base_url=self.base_url, timeout=15.0, transport=self._transport) as client:
            resp = client.get(f"/v2/payments/{payment_id}", headers=self._headers())
            if resp.status_code >= 400:
                snippet = self._log_pi_error("GET", payment_id, resp)
                raise PiPaymentError(f"Pi Platform GET payment failed (HTTP {resp.status_code}): {snippet[:140]}", status_code=502)
            return resp.json()

    def approve_payment(self, payment_id: str) -> dict[str, Any]:
        with httpx.Client(base_url=self.base_url, timeout=15.0, transport=self._transport) as client:
            resp = client.post(f"/v2/payments/{payment_id}/approve", headers=self._headers())
            if resp.status_code >= 400:
                snippet = self._log_pi_error("APPROVE", payment_id, resp)
                raise PiPaymentError(f"Pi Platform approve failed (HTTP {resp.status_code}): {snippet[:140]}", status_code=502)
            return resp.json()

    def complete_payment(self, payment_id: str, txid: str) -> dict[str, Any]:
        with httpx.Client(base_url=self.base_url, timeout=15.0, transport=self._transport) as client:
            resp = client.post(
                f"/v2/payments/{payment_id}/complete",
                headers=self._headers(),
                json={"txid": txid},
            )
            if resp.status_code >= 400:
                snippet = self._log_pi_error("COMPLETE", payment_id, resp)
                raise PiPaymentError(f"Pi Platform complete failed (HTTP {resp.status_code}): {snippet[:140]}", status_code=502)
            return resp.json()


def validate_u2a_payment_against_order(
    pi_payment: dict[str, Any],
    order: dict[str, Any],
    require_txid: str | None = None,
) -> None:
    """Validate Pi Platform payment payload against authoritative server-owned order state."""
    direction = str(pi_payment.get("direction") or "user_to_app").lower()
    if direction != "user_to_app":
        raise PiPaymentError(f"Unexpected payment direction '{direction}'; expected user_to_app.", status_code=400)

    try:
        paid_amount = round(float(pi_payment.get("amount")), 6)
    except (TypeError, ValueError):
        raise PiPaymentError("Pi payment payload missing valid amount.", status_code=400)

    expected_amount = round(float(order["expected_amount"]), 6)
    if abs(paid_amount - expected_amount) > 1e-6:
        raise PiPaymentError(
            f"Amount mismatch: expected {expected_amount} PI, Pi Platform reported {paid_amount} PI.",
            status_code=400,
        )

    expected_uid = str(order.get("pi_uid") or "").strip()
    reported_uid = str(pi_payment.get("user_uid") or "").strip()
    if expected_uid and reported_uid and reported_uid != expected_uid:
        raise PiPaymentError("Payment user_uid does not match the Pioneer who created this order.", status_code=403)

    meta = pi_payment.get("metadata") or {}
    if str(meta.get("order_id") or "") != str(order["order_id"]):
        raise PiPaymentError("Payment metadata order_id does not match server order.", status_code=400)
    if str(meta.get("product_code") or "") != str(order["product_code"]):
        raise PiPaymentError("Payment metadata product_code does not match server order.", status_code=400)

    if require_txid is not None:
        tx_obj = pi_payment.get("transaction") or {}
        chain_txid = str(tx_obj.get("txid") or "").strip()
        if chain_txid and chain_txid != require_txid.strip():
            raise PiPaymentError("Submitted txid does not match Pi Platform transaction record.", status_code=400)
