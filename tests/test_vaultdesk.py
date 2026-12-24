"""End-to-end automated tests for VaultDesk v1."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def _make_client(tmp_path: Path, pin: str = "", mcp_mode: str = "summaries_only") -> TestClient:
    settings = Settings(
        vault_title="VaultDesk Test",
        vault_pin=pin,
        mcp_mode=mcp_mode,
        local_llm_url="",
        local_llm_model="",
        pi_username="amara_pioneer",
        data_dir=tmp_path,
        session_secret="test-secret-key",
    )
    return TestClient(create_app(settings_override=settings))


def test_health_privacy_and_zero_outbound(tmp_path: Path):
    client = _make_client(tmp_path)
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["outbound_bytes"] == 0

    p = client.get("/privacy")
    assert p.status_code == 200
    assert "Zero Outbound Telemetry" in p.text

    idx = client.get("/")
    assert idx.status_code == 200
    assert "VaultDesk" in idx.text
    # Ensure zero external CDN dependencies
    assert "googleapis.com" not in idx.text
    assert "cdn.jsdelivr" not in idx.text


def test_sample_pack_insights_and_cited_qa(tmp_path: Path):
    client = _make_client(tmp_path)
    load = client.post("/api/documents/sample-pack")
    assert load.status_code == 200
    assert load.json()["added"] == 6

    # Software spend = Figma ($15) + Vercel ($20) + GitHub ($14) = $49.00
    qa = client.post(
        "/api/query",
        json={"question": "When does my apartment lease auto-renew, and how much did I spend on software?"},
    )
    assert qa.status_code == 200
    data = qa.json()
    assert data["outbound_bytes"] == 0
    assert "2027-01-01" in data["answer"]
    assert "$49.00" in data["answer"]
    assert len(data["citations"]) >= 1
    assert data["citations"][0]["page_num"] == 1


def test_upload_note_and_delete(tmp_path: Path):
    client = _make_client(tmp_path)
    up = client.post(
        "/api/documents/upload",
        files={"file": ("water-bill.txt", b"Metro Water Utility\nDate: 2026-12-20\nDue: 2027-01-10\nTotal Due: $64.50\n")},
    )
    assert up.status_code == 200
    doc = up.json()["document"]
    assert doc["category"] == "Utilities & Bills"
    assert doc["amount"] == 64.5
    assert doc["due_date"] == "2027-01-10"

    del_res = client.delete(f"/api/documents/{doc['id']}")
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] is True


def test_guarded_mcp_policy_and_audit(tmp_path: Path):
    client = _make_client(tmp_path, mcp_mode="summaries_only")
    client.post("/api/documents/sample-pack")

    # 1. Deadlines summary ALLOWED in summaries_only
    r_dl = client.post(
        "/mcp",
        headers={"X-Agent-Name": "OpenClaw"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "vault_list_deadlines", "arguments": {}}},
    )
    assert r_dl.status_code == 200
    assert "result" in r_dl.json()
    assert len(r_dl.json()["result"]["data"]["deadlines"]) >= 3

    # 2. Snippet search BLOCKED in summaries_only
    r_snip = client.post(
        "/mcp",
        headers={"X-Agent-Name": "OpenClaw"},
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "vault_search_citations", "arguments": {"query": "lease"}}},
    )
    assert "error" in r_snip.json()
    assert "BLOCKED" in r_snip.json()["error"]["message"]

    # 3. Switch to read_only_citations -> snippet search ALLOWED, raw export STILL BLOCKED
    client.post("/api/mcp/settings", json={"mcp_mode": "read_only_citations"})
    r_snip2 = client.post(
        "/mcp",
        headers={"X-Agent-Name": "OpenClaw"},
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "vault_search_citations", "arguments": {"query": "lease"}}},
    )
    assert "result" in r_snip2.json()
    assert len(r_snip2.json()["result"]["data"]["citations"]) >= 1

    r_raw = client.post(
        "/mcp",
        headers={"X-Agent-Name": "Hermes"},
        json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "vault_export_raw_document", "arguments": {"document_id": 1}}},
    )
    assert "error" in r_raw.json()
    assert "BLOCKED" in r_raw.json()["error"]["message"]

    aud = client.get("/api/audit").json()
    assert aud["sovereignty"]["blocked_requests"] >= 2
    assert aud["sovereignty"]["outbound_bytes"] == 0


def test_pin_lock_enforcement(tmp_path: Path):
    client = _make_client(tmp_path, pin="2468")
    assert client.get("/api/documents").status_code == 401
    assert client.post("/api/auth/unlock", json={"pin": "0000"}).status_code == 401
    assert client.post("/api/auth/unlock", json={"pin": "2468"}).status_code == 200
    assert client.get("/api/documents").status_code == 200
