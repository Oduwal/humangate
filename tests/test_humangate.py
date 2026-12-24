"""End-to-end automated tests for HumanGate v1 (Firewall, Secret Scrubber, Ed25519 Seals, Anti-Deepfake Call Code, MCP & PIN)."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def _make_client(tmp_path: Path, pin: str = "", cap: float = 25.0, threshold: float = 5.0) -> TestClient:
    settings = Settings(
        gate_name="HumanGate Test",
        gate_pin=pin,
        daily_spend_cap=cap,
        approval_threshold=threshold,
        auto_scrub_secrets=True,
        pi_username="amara_pioneer",
        pi_sandbox=True,
        pi_validation_key="test-validation-key",
        data_dir=tmp_path,
        session_secret="test-secret",
    )
    return TestClient(create_app(settings_override=settings))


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
