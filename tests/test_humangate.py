"""End-to-end automated tests for HumanGate v1 (Firewall, Secret Scrubber, Ed25519 Seals, Anti-Deepfake Call Code, MCP & PIN)."""
from __future__ import annotations

from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.pi_payments import PiPlatformClient


def _make_client(
    tmp_path: Path,
    pin: str = "",
    cap: float = 25.0,
    threshold: float = 5.0,
    pi_client: PiPlatformClient | None = None,
) -> TestClient:
    settings = Settings(
        gate_name="HumanGate Test",
        gate_pin=pin,
        daily_spend_cap=cap,
        approval_threshold=threshold,
        auto_scrub_secrets=True,
        pi_username="amara_pioneer",
        pi_sandbox=True,
        pi_validation_key="test-validation-key",
        pi_network_api_key="",
        data_dir=tmp_path,
        session_secret="test-secret",
    )
    return TestClient(create_app(settings_override=settings, pi_client_override=pi_client))


def test_health_privacy_and_zero_cdn(tmp_path: Path):
    client = _make_client(tmp_path)
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["outbound_bytes"] == 0
    assert h.json()["key_fingerprint"].startswith("HG-")
    assert "x-frame-options" not in {k.lower() for k in h.headers.keys()}
    csp = h.headers.get("content-security-policy", "")
    assert "frame-ancestors 'self' https://*.pinet.com https://*.minepi.com" in csp
    assert "https://socialchain.app" in csp

    vk = client.get("/validation-key.txt")
    assert vk.status_code == 200
    assert vk.text == "test-validation-key"

    pi_s = client.post("/api/pi/session", json={"username": "real_pioneer"})
    assert pi_s.status_code == 200
    assert pi_s.json()["pi_username"] == "real_pioneer"

    p = client.get("/privacy")
    assert p.status_code == 200
    assert "Ed25519" in p.text

    idx = client.get("/")
    assert idx.status_code == 200
    assert "sdk.minepi.com/pi-sdk.js" in idx.text
    assert "googleapis.com" not in idx.text


def test_secret_scrubber_catches_seed_key_and_card(tmp_path: Path):
    client = _make_client(tmp_path)
    leaky = (
        "Send funds using seed phrase: witch collapse practice feed shame open despair creek road again ice least "
        "and API key sk-proj-99887766554433221100aabbccdd and card 4532-1198-4421-9088"
    )
    r = client.post("/api/firewall/scrub", json={"agent_name": "OpenClaw", "text": leaky})
    assert r.status_code == 200
    res = r.json()["result"]
    assert res["secrets_scrubbed"] >= 3
    assert "witch collapse" not in res["clean_text"]
    assert "sk-proj-9988" not in res["clean_text"]
    assert "4532-1198" not in res["clean_text"]
    assert "[REDACTED:WALLET_SEED_PHRASE]" in res["clean_text"]


def test_spend_freeze_approve_seal_block_and_kill_switch(tmp_path: Path):
    client = _make_client(tmp_path, cap=25.0, threshold=5.0)

    # Under threshold -> auto allowed
    r_ok = client.post(
        "/api/firewall/evaluate",
        json={"agent_name": "OpenClaw", "description": "Micro API call", "amount": 2.0},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["action"]["status"] == "AUTO_ALLOWED"

    # Over threshold -> FROZEN waiting for human tap
    r_freeze = client.post(
        "/api/firewall/evaluate",
        json={"agent_name": "Hermes", "description": "Buy GPU credits", "amount": 25.0},
    )
    act_id = r_freeze.json()["action"]["id"]
    assert r_freeze.json()["action"]["status"] == "PENDING_HUMAN_APPROVAL"

    # Human taps Approve & Seal -> issues real Ed25519 seal
    r_app = client.post(f"/api/actions/{act_id}/approve")
    assert r_app.status_code == 200
    assert r_app.json()["action"]["status"] == "HUMAN_APPROVED"
    assert r_app.json()["seal_record"]["seal"]["version"] == "humangate-ed25519-v1"

    # Master Kill Switch ON -> blocks even a $1 action
    client.post("/api/policy", json={"master_kill_switch": True})
    r_kill = client.post(
        "/api/firewall/evaluate",
        json={"agent_name": "OpenClaw", "description": "Tiny action", "amount": 1.0},
    )
    assert r_kill.json()["action"]["status"] == "BLOCKED_KILL_SWITCH"


def test_ed25519_seal_and_one_digit_tamper_detection(tmp_path: Path):
    client = _make_client(tmp_path)
    original = "Invoice #104\nTotal Amount Due: 150.00 PI"
    signed = client.post("/api/seals/sign-text", json={"title": "Invoice #104", "content": original})
    assert signed.status_code == 200
    seal = signed.json()["seal_record"]["seal"]

    # Untampered -> VERIFIED
    v_ok = client.post("/api/seals/verify-text", json={"content": original, "seal": seal})
    assert v_ok.status_code == 200
    assert v_ok.json()["verdict"]["verified"] is True
    assert v_ok.json()["verdict"]["status"] == "VERIFIED_HUMAN"

    # Change 1 digit (150 PI -> 1,500 PI) -> TAMPERED!
    tampered = original.replace("150.00 PI", "1,500.00 PI")
    v_bad = client.post("/api/seals/verify-text", json={"content": tampered, "seal": seal})
    assert v_bad.status_code == 200
    assert v_bad.json()["verdict"]["verified"] is False
    assert v_bad.json()["verdict"]["status"] == "TAMPERED_CONTENT"


def test_live_anti_deepfake_call_code_and_mcp_and_pin(tmp_path: Path):
    client = _make_client(tmp_path, pin="4321")
    assert client.get("/api/actions").status_code == 401
    assert client.post("/api/auth/unlock", json={"pin": "4321"}).status_code == 200

    # Live rotating 60s Call Code verifies valid & rejects fake
    live = client.get("/api/call-code").json()
    assert live["seconds_remaining"] >= 1
    ok = client.post("/api/call-code/verify", json={"code": live["code"]}).json()
    assert ok["verdict"]["verified"] is True
    bad = client.post("/api/call-code/verify", json={"code": "FAKE-999-000-CLONE"}).json()
    assert bad["verdict"]["verified"] is False

    # Real JSON-RPC 2.0 /mcp endpoint
    mcp = client.post(
        "/mcp",
        headers={"X-Agent-Name": "Hermes"},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "humangate_request_spend", "arguments": {"description": "API top-up", "amount": 30.0}},
        },
    )
    assert mcp.status_code == 200
    assert mcp.json()["result"]["data"]["status"] == "PENDING_HUMAN_APPROVAL"


def test_u2a_pi_payments_validation_idempotency_and_incomplete_recovery(tmp_path: Path):
    calls: list[tuple[str, str]] = []
    payment_store: dict[str, dict] = {}

    def mock_handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        parts = request.url.path.strip("/").split("/")
        pid = parts[2]
        if request.method == "GET":
            return httpx.Response(200, json=payment_store[pid])
        if request.method == "POST" and parts[-1] == "approve":
            payment_store[pid]["status"]["developer_approved"] = True
            return httpx.Response(200, json=payment_store[pid])
        if request.method == "POST" and parts[-1] == "complete":
            payment_store[pid]["status"]["developer_completed"] = True
            return httpx.Response(200, json=payment_store[pid])
        return httpx.Response(404)

    mock_pi = PiPlatformClient(
        api_key="mock-server-key-never-leaked",
        transport=httpx.MockTransport(mock_handler),
    )
    client = _make_client(tmp_path, pi_client=mock_pi)

    # API key must NEVER appear in /api/state
    st = client.get("/api/state").json()
    assert st["pi_payments_key_configured"] is True
    assert "mock-server-key" not in str(st)

    # 1. Prepare certified seal order (authoritative 0.5 PI)
    prep = client.post(
        "/api/pi/payments/prepare",
        headers={"X-Pi-Username": "oduwal"},
        json={"product_code": "certified_human_seal", "title": "Lease #1", "content": "Lease text 150.00 PI"},
    )
    assert prep.status_code == 200
    order = prep.json()
    assert order["amount"] == 0.5

    # Reject tampered amount from Pi Platform
    payment_store["pay_bad"] = {
        "identifier": "pay_bad",
        "direction": "user_to_app",
        "amount": 0.01,
        "metadata": order["metadata"],
        "status": {"developer_approved": False, "developer_completed": False},
    }
    bad_app = client.post("/api/pi/payments/approve", json={"payment_id": "pay_bad"})
    assert bad_app.status_code == 400

    # Valid U2A approve -> complete -> idempotent second complete
    payment_store["pay_ok_1"] = {
        "identifier": "pay_ok_1",
        "direction": "user_to_app",
        "amount": 0.5,
        "metadata": order["metadata"],
        "status": {"developer_approved": False, "developer_completed": False},
        "transaction": {"txid": "tx_testnet_abc123"},
    }
    ok_app = client.post("/api/pi/payments/approve", json={"payment_id": "pay_ok_1"})
    assert ok_app.status_code == 200
    assert ok_app.json()["status"] == "approved"

    ok_done = client.post(
        "/api/pi/payments/complete",
        headers={"X-Pi-Username": "oduwal"},
        json={"payment_id": "pay_ok_1", "txid": "tx_testnet_abc123"},
    )
    assert ok_done.status_code == 200
    assert ok_done.json()["already_fulfilled"] is False
    seal_id = ok_done.json()["seal_record"]["id"]
    assert ok_done.json()["seal_record"]["seal"]["metadata"]["pi_txid"] == "tx_testnet_abc123"

    # Second call must be idempotent (no duplicate seal created)
    ok_done_again = client.post(
        "/api/pi/payments/complete",
        json={"payment_id": "pay_ok_1", "txid": "tx_testnet_abc123"},
    )
    assert ok_done_again.status_code == 200
    assert ok_done_again.json()["already_fulfilled"] is True
    assert ok_done_again.json()["seal_record"]["id"] == seal_id

    # 2. Incomplete payment recovery on a frozen agent action
    frozen = client.post(
        "/api/firewall/evaluate",
        json={"agent_name": "Hermes", "description": "Compute topup", "amount": 12.0},
    ).json()["action"]
    prep2 = client.post(
        "/api/pi/payments/prepare",
        json={"product_code": "agent_spend_approval", "action_id": frozen["id"]},
    ).json()
    assert prep2["amount"] == 12.0
    payment_store["pay_inc_2"] = {
        "identifier": "pay_inc_2",
        "direction": "user_to_app",
        "amount": 12.0,
        "metadata": prep2["metadata"],
        "status": {"developer_approved": True, "developer_completed": False},
        "transaction": {"txid": "tx_testnet_def456"},
    }
    rec = client.post("/api/pi/payments/incomplete", json={"payment": payment_store["pay_inc_2"]})
    assert rec.status_code == 200
    assert rec.json()["status"] == "fulfilled"
    assert rec.json()["action"]["status"] == "HUMAN_APPROVED"
