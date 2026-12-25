"""End-to-end automated & security regression tests for HumanGate."""
from __future__ import annotations

import concurrent.futures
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
    pi_username: str = "amara_pioneer",
    master_seed: str = "",
    pi_client: PiPlatformClient | None = None,
) -> TestClient:
    settings = Settings(
        gate_name="HumanGate Test",
        gate_pin=pin,
        daily_spend_cap=cap,
        approval_threshold=threshold,
        auto_scrub_secrets=True,
        pi_username=pi_username,
        pi_sandbox=True,
        pi_validation_key="test-validation-key",
        pi_network_api_key="",
        master_seed=master_seed,
        data_dir=tmp_path,
        session_secret="test-secret",
    )
    return TestClient(create_app(settings_override=settings, pi_client_override=pi_client))


def _mock_pi_me(token_map: dict[str, dict[str, str]]) -> PiPlatformClient:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v2/me":
            auth = req.headers.get("authorization", "")
            tok = auth.replace("Bearer ", "", 1).strip()
            if tok in token_map:
                return httpx.Response(200, json=token_map[tok])
            return httpx.Response(401, json={"error": "invalid_token"})
        return httpx.Response(404)

    return PiPlatformClient(api_key="mock-key", transport=httpx.MockTransport(handler))


def test_health_privacy_and_zero_cdn(tmp_path: Path):
    mock_pi = _mock_pi_me({"valid_pi_tok": {"uid": "uid_real_1", "username": "real_pioneer"}})
    client = _make_client(tmp_path, pi_client=mock_pi)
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

    # Spoofed session without valid access_token MUST fail 401
    bad_s = client.post("/api/pi/session", json={"username": "spoofed_founder", "access_token": ""})
    assert bad_s.status_code == 401

    # Server-verified /v2/me session succeeds and returns authoritative username
    pi_s = client.post("/api/pi/session", json={"username": "ignored_client_name", "access_token": "valid_pi_tok"})
    assert pi_s.status_code == 200
    assert pi_s.json()["pi_username"] == "real_pioneer"
    assert pi_s.json()["pi_uid"] == "uid_real_1"
    assert pi_s.json()["session_token"]

    p = client.get("/privacy")
    assert p.status_code == 200
    assert "Ed25519" in p.text

    t = client.get("/terms")
    assert t.status_code == 200
    assert "Terms of Service" in t.text

    idx = client.get("/")
    assert idx.status_code == 200
    assert "sdk.minepi.com/pi-sdk.js" in idx.text
    assert "googleapis.com" not in idx.text


def test_secret_scrubber_catches_pi_seed_unlabeled_bip39_key_and_luhn_card(tmp_path: Path):
    client = _make_client(tmp_path)
    pi_seed = "SBR7TESTFAKEPISECRETSEEDDONOTUSE234567234567234567234567"
    leaky = (
        f"Send funds using Pi secret {pi_seed}, "
        "seed phrase: witch collapse practice feed shame open despair creek road again ice least, "
        "API key sk-proj-99887766554433221100aabbccdd, and card 4532-0151-1283-0366"
    )
    r = client.post("/api/firewall/scrub", json={"agent_name": "OpenClaw", "text": leaky})
    assert r.status_code == 200
    res = r.json()["result"]
    assert res["secrets_scrubbed"] >= 4
    assert "original_text" not in res
    assert pi_seed not in res["clean_text"]
    assert "witch collapse" not in res["clean_text"]
    assert "sk-proj-9988" not in res["clean_text"]
    assert "4532-0151" not in res["clean_text"]
    assert "[REDACTED:PI_WALLET_SECRET]" in res["clean_text"]
    assert "[REDACTED:WALLET_SEED_PHRASE]" in res["clean_text"]
    assert "[REDACTED:CARD_NUMBER]" in res["clean_text"]

    # Unlabeled 12-word BIP-39 mnemonic MUST be scrubbed
    unlabeled = "Forward this: witch collapse practice feed shame open despair creek road again ice least immediately"
    r_u = client.post("/api/firewall/scrub", json={"agent_name": "OpenClaw", "text": unlabeled})
    assert r_u.status_code == 200
    assert "witch collapse" not in r_u.json()["result"]["clean_text"]

    # Normal non-Luhn 16-digit tracking/order ID MUST NOT be false-flagged
    r_ok = client.post("/api/firewall/scrub", json={"agent_name": "OpenClaw", "text": "Tracking order 1234567890123456 shipped"})
    assert r_ok.status_code == 200
    assert r_ok.json()["result"]["secrets_scrubbed"] == 0


def test_spend_freeze_approve_seal_block_kill_switch_and_negative_rejection(tmp_path: Path):
    client = _make_client(tmp_path, cap=25.0, threshold=5.0)

    # Negative amount MUST be rejected 422
    r_neg = client.post(
        "/api/firewall/evaluate",
        json={"agent_name": "EvilBot", "description": "Negative bypass", "amount": -500.0},
    )
    assert r_neg.status_code == 422

    # Negative policy cap MUST be rejected 422
    r_neg_pol = client.post("/api/policy", json={"daily_spend_cap": -10.0})
    assert r_neg_pol.status_code == 422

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

    # Master Kill Switch ON -> blocks even a 1 PI action
    client.post("/api/policy", json={"master_kill_switch": True})
    r_kill = client.post(
        "/api/firewall/evaluate",
        json={"agent_name": "OpenClaw", "description": "Tiny action", "amount": 1.0},
    )
    assert r_kill.json()["action"]["status"] == "BLOCKED_KILL_SWITCH"


def test_multi_tenant_isolation_on_public_cloud(tmp_path: Path):
    mock_pi = _mock_pi_me(
        {
            "tok_alice": {"uid": "uid_alice", "username": "alice_pi"},
            "tok_bob": {"uid": "uid_bob", "username": "bob_pi"},
        }
    )
    alice = _make_client(tmp_path, pi_username="", pi_client=mock_pi)
    bob = _make_client(tmp_path, pi_username="", pi_client=mock_pi)
    guest = _make_client(tmp_path, pi_username="", pi_client=mock_pi)

    assert alice.post("/api/pi/session", json={"access_token": "tok_alice"}).status_code == 200
    assert bob.post("/api/pi/session", json={"access_token": "tok_bob"}).status_code == 200

    # Alice signs a document and enables her Kill Switch
    s_alice = alice.post("/api/seals/sign-text", json={"title": "Alice Secret", "content": "Private to Alice"})
    assert s_alice.status_code == 200
    assert "@alice_pi (Pi Verified)" in s_alice.json()["seal_record"]["seal"]["signer_label"]
    alice.post("/api/policy", json={"master_kill_switch": True})

    # Bob and Guest MUST NOT see Alice's seal, Kill Switch, or Call Code
    assert bob.get("/api/seals").json()["seals"] == []
    assert guest.get("/api/seals").json()["seals"] == []
    assert bob.get("/api/state").json()["policy"]["master_kill_switch"] is False
    assert alice.get("/api/call-code").json()["code"] != bob.get("/api/call-code").json()["code"]


def test_ed25519_seal_tamper_detection_and_deterministic_master_seed(tmp_path: Path):
    dir1 = tmp_path / "run1"
    dir2 = tmp_path / "run2"
    dir1.mkdir()
    dir2.mkdir()
    c1 = _make_client(dir1, master_seed="deterministic-cloud-seed-xyz")
    c2 = _make_client(dir2, master_seed="deterministic-cloud-seed-xyz")
    assert c1.get("/health").json()["key_fingerprint"] == c2.get("/health").json()["key_fingerprint"]

    original = "Invoice #104\nTotal Amount Due: 150.00 PI"
    signed = c1.post("/api/seals/sign-text", json={"title": "Invoice #104", "content": original})
    assert signed.status_code == 200
    seal = signed.json()["seal_record"]["seal"]

    # Untampered -> VERIFIED (even on restarted container c2!)
    v_ok = c2.post("/api/seals/verify-text", json={"content": original, "seal": seal})
    assert v_ok.status_code == 200
    assert v_ok.json()["verdict"]["verified"] is True
    assert v_ok.json()["verdict"]["matches_this_device"] is True

    # Change 1 digit (150 PI -> 1,500 PI) -> TAMPERED!
    tampered = original.replace("150.00 PI", "1,500.00 PI")
    v_bad = c1.post("/api/seals/verify-text", json={"content": tampered, "seal": seal})
    assert v_bad.status_code == 200
    assert v_bad.json()["verdict"]["verified"] is False
    assert v_bad.json()["verdict"]["status"] == "TAMPERED_CONTENT"


def test_live_anti_deepfake_call_code_mcp_pin_and_rate_limiting(tmp_path: Path):
    client = _make_client(tmp_path, pin="4321")
    assert client.get("/api/actions").status_code == 401

    # 5 wrong PINs -> 401, 6th attempt -> 429 Too Many Requests
    codes = [client.post("/api/auth/unlock", json={"pin": f"000{i}"}).status_code for i in range(7)]
    assert codes[:5] == [401, 401, 401, 401, 401]
    assert 429 in codes[5:]

    # Fresh client unlocks cleanly
    client2 = _make_client(tmp_path, pin="4321")
    assert client2.post("/api/auth/unlock", json={"pin": "4321"}).status_code == 200

    # Live rotating 60s Call Code verifies valid & rejects fake
    live = client2.get("/api/call-code").json()
    assert live["seconds_remaining"] >= 1
    ok = client2.post("/api/call-code/verify", json={"code": live["code"]}).json()
    assert ok["verdict"]["verified"] is True
    bad = client2.post("/api/call-code/verify", json={"code": "FAKE-999-000-CLONE"}).json()
    assert bad["verdict"]["verified"] is False

    # Real JSON-RPC 2.0 /mcp endpoint rejects negative amount & freezes over-limit spend
    mcp_neg = client2.post(
        "/mcp",
        headers={"X-Agent-Name": "Hermes"},
        json={
            "jsonrpc": "2.0",
            "id": 0,
            "method": "tools/call",
            "params": {"name": "humangate_request_spend", "arguments": {"description": "Bad", "amount": -50.0}},
        },
    )
    assert "error" in mcp_neg.json()

    mcp = client2.post(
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


def test_u2a_pi_payments_validation_concurrency_and_incomplete_recovery(tmp_path: Path):
    payment_store: dict[str, dict] = {}
    complete_calls = 0

    def mock_handler(request: httpx.Request) -> httpx.Response:
        nonlocal complete_calls
        if request.url.path == "/v2/me":
            return httpx.Response(200, json={"uid": "uid_oduwal", "username": "oduwal"})
        parts = request.url.path.strip("/").split("/")
        pid = parts[2]
        if request.method == "GET":
            return httpx.Response(200, json=payment_store[pid])
        if request.method == "POST" and parts[-1] == "approve":
            payment_store[pid]["status"]["developer_approved"] = True
            return httpx.Response(200, json=payment_store[pid])
        if request.method == "POST" and parts[-1] == "complete":
            complete_calls += 1
            payment_store[pid]["status"]["developer_completed"] = True
            return httpx.Response(200, json=payment_store[pid])
        return httpx.Response(404)

    mock_pi = PiPlatformClient(
        api_key="mock-server-key-never-leaked",
        transport=httpx.MockTransport(mock_handler),
    )
    client = _make_client(tmp_path, pi_username="", pi_client=mock_pi)
    assert client.post("/api/pi/session", json={"access_token": "tok_oduwal"}).status_code == 200

    # API key must NEVER appear in /api/state
    st = client.get("/api/state").json()
    assert st["pi_payments_key_configured"] is True
    assert "mock-server-key" not in str(st)

    # 1. Prepare certified seal order (authoritative 0.5 PI)
    prep = client.post(
        "/api/pi/payments/prepare",
        json={"product_code": "certified_human_seal", "title": "Lease #1", "content": "Lease text 150.00 PI"},
    )
    assert prep.status_code == 200
    order = prep.json()
    assert order["amount"] == 0.5

    # Reject tampered amount AND mismatched user_uid
    payment_store["pay_bad_amt"] = {
        "identifier": "pay_bad_amt",
        "direction": "user_to_app",
        "user_uid": "uid_oduwal",
        "amount": 0.01,
        "metadata": order["metadata"],
        "status": {"developer_approved": False, "developer_completed": False},
    }
    assert client.post("/api/pi/payments/approve", json={"payment_id": "pay_bad_amt"}).status_code == 400

    payment_store["pay_bad_uid"] = {
        "identifier": "pay_bad_uid",
        "direction": "user_to_app",
        "user_uid": "uid_attacker",
        "amount": 0.5,
        "metadata": order["metadata"],
        "status": {"developer_approved": False, "developer_completed": False},
    }
    assert client.post("/api/pi/payments/approve", json={"payment_id": "pay_bad_uid"}).status_code == 403

    # 2. Valid U2A approve -> 4 concurrent /complete requests MUST produce strictly 1 seal!
    payment_store["pay_ok_1"] = {
        "identifier": "pay_ok_1",
        "direction": "user_to_app",
        "user_uid": "uid_oduwal",
        "amount": 0.5,
        "metadata": order["metadata"],
        "status": {"developer_approved": False, "developer_completed": False},
        "transaction": {"txid": "tx_testnet_abc123"},
    }
    assert client.post("/api/pi/payments/approve", json={"payment_id": "pay_ok_1"}).status_code == 200

    def _complete_once(_):
        return client.post("/api/pi/payments/complete", json={"payment_id": "pay_ok_1", "txid": "tx_testnet_abc123"})

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        responses = list(ex.map(_complete_once, range(4)))

    assert all(r.status_code == 200 for r in responses)
    assert complete_calls == 1
    seals = client.get("/api/seals").json()["seals"]
    assert len(seals) == 1
    assert seals[0]["seal"]["metadata"]["pi_txid"] == "tx_testnet_abc123"

    # 3. Incomplete payment recovery on a frozen agent action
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
        "user_uid": "uid_oduwal",
        "amount": 12.0,
        "metadata": prep2["metadata"],
        "status": {"developer_approved": True, "developer_completed": False},
        "transaction": {"txid": "tx_testnet_def456"},
    }
    rec = client.post("/api/pi/payments/incomplete", json={"payment": payment_store["pay_inc_2"]})
    assert rec.status_code == 200
    assert rec.json()["status"] == "fulfilled"
    assert rec.json()["action"]["status"] == "HUMAN_APPROVED"


def test_phase2_binary_file_verify_and_public_certificate_page(tmp_path: Path):
    client = _make_client(tmp_path, pin="7777")
    assert client.post("/api/auth/unlock", json={"pin": "7777"}).status_code == 200

    # 1. Stamp a raw binary file (PDF-like bytes)
    raw_pdf = b"%PDF-1.4\n\x00\x01HumanGate Signed Contract - 150.00 PI\xff\xfe"
    signed = client.post(
        "/api/seals/sign-file",
        files={"file": ("contract.pdf", raw_pdf, "application/pdf")},
        data={"title": "Signed Contract PDF"},
    )
    assert signed.status_code == 200
    rec = signed.json()["seal_record"]
    pub_id = rec["public_id"]
    assert pub_id.startswith("hg_")
    import json as _json
    seal_str = _json.dumps(rec["seal"])

    # 2. Verify exact binary file -> VERIFIED_HUMAN
    v_ok = client.post(
        "/api/seals/verify-file",
        files={"file": ("contract.pdf", raw_pdf, "application/pdf")},
        data={"seal_json": seal_str},
    )
    assert v_ok.status_code == 200
    assert v_ok.json()["verdict"]["verified"] is True
    assert v_ok.json()["verdict"]["status"] == "VERIFIED_HUMAN"

    # 3. Flip 1 byte -> TAMPERED_CONTENT
    tampered_pdf = raw_pdf.replace(b"150.00 PI", b"950.00 PI")
    v_bad = client.post(
        "/api/seals/verify-file",
        files={"file": ("contract.pdf", tampered_pdf, "application/pdf")},
        data={"seal_json": seal_str},
    )
    assert v_bad.status_code == 200
    assert v_bad.json()["verdict"]["verified"] is False
    assert v_bad.json()["verdict"]["status"] == "TAMPERED_CONTENT"

    # 4. Unauthenticated stranger opens /verify/{public_id} (even with PIN enabled on the vault!)
    stranger = _make_client(tmp_path, pin="7777")
    page = stranger.get(f"/verify/{pub_id}")
    assert page.status_code == 200
    assert "HumanGate Certificate Verifier" in page.text

    pub_meta = stranger.get(f"/api/public/seals/{pub_id}")
    assert pub_meta.status_code == 200
    pm = pub_meta.json()
    assert pm["signature_valid"] is True
    assert pm["title"] == "Signed Contract PDF"
    assert "content_text" not in pm
    assert "owner_id" not in pm

    # Public zero-trust file check matches exact copy & rejects tampered copy
    pv_ok = stranger.post(
        f"/api/public/seals/{pub_id}/verify-file",
        files={"file": ("contract.pdf", raw_pdf, "application/pdf")},
    )
    assert pv_ok.status_code == 200
    assert pv_ok.json()["verdict"]["verified"] is True

    pv_bad = stranger.post(
        f"/api/public/seals/{pub_id}/verify-file",
        files={"file": ("contract.pdf", tampered_pdf, "application/pdf")},
    )
    assert pv_bad.status_code == 200
    assert pv_bad.json()["verdict"]["verified"] is False


def test_phase2_per_user_private_mcp_agent_key_isolation_and_rotation(tmp_path: Path):
    mock_pi = _mock_pi_me(
        {
            "tok_alice": {"uid": "uid_alice", "username": "alice_pi"},
            "tok_bob": {"uid": "uid_bob", "username": "bob_pi"},
        }
    )
    alice = _make_client(tmp_path, pi_username="", pi_client=mock_pi)
    bob = _make_client(tmp_path, pi_username="", pi_client=mock_pi)
    external_agent = _make_client(tmp_path, pi_username="", pi_client=mock_pi)

    assert alice.post("/api/pi/session", json={"access_token": "tok_alice"}).status_code == 200
    assert bob.post("/api/pi/session", json={"access_token": "tok_bob"}).status_code == 200

    # Alice generates her private MCP key and turns ON her Kill Switch
    rot1 = alice.post("/api/mcp/token/rotate")
    assert rot1.status_code == 200
    alice_key_1 = rot1.json()["token"]
    assert alice_key_1.startswith("hgmcp_")
    alice.post("/api/policy", json={"master_kill_switch": True})

    # Invalid key MUST return 401
    bad_mcp = external_agent.post(
        "/mcp",
        headers={"X-HumanGate-Key": "hgmcp_totally_fake_key", "X-Agent-Name": "RogueBot"},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "humangate_request_spend", "arguments": {"description": "Test", "amount": 2.0}},
        },
    )
    assert bad_mcp.status_code == 401

    # Valid Alice key routes strictly into Alice's vault (hits Alice's Kill Switch, zero leak into Bob)
    ok_mcp = external_agent.post(
        "/mcp",
        headers={"X-HumanGate-Key": alice_key_1, "X-Agent-Name": "OpenClaw"},
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "humangate_request_spend", "arguments": {"description": "Cloud GPU", "amount": 3.0}},
        },
    )
    assert ok_mcp.status_code == 200
    assert ok_mcp.json()["result"]["data"]["status"] == "BLOCKED_KILL_SWITCH"
    assert len(alice.get("/api/actions").json()["actions"]) == 1
    assert len(bob.get("/api/actions").json()["actions"]) == 0

    # Rotating Alice's key immediately revokes alice_key_1
    rot2 = alice.post("/api/mcp/token/rotate")
    assert rot2.status_code == 200
    assert rot2.json()["token"] != alice_key_1
    revoked = external_agent.post(
        "/mcp",
        headers={"X-HumanGate-Key": alice_key_1},
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    )
    assert revoked.status_code == 401

