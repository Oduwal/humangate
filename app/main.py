"""VaultDesk FastAPI application — UI, REST API, Privacy Policy, and Guarded Local MCP."""
from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Any

from fastapi import Cookie, Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .config import VALID_MCP_MODES, Settings, load_settings
from .database import VaultDB
from .extractor import analyze_document
from .mcp_server import get_active_mcp_mode, handle_mcp_rpc
from .qa_engine import answer_question
from .sample_data import SAMPLE_DOCUMENTS

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

SESSION_COOKIE = "vaultdesk_session"


class PinRequest(BaseModel):
    pin: str


class NoteCreateRequest(BaseModel):
    title: str
    content: str


class QueryRequest(BaseModel):
    question: str


class McpModeRequest(BaseModel):
    mcp_mode: str


class McpSimulateRequest(BaseModel):
    agent_name: str = "OpenClaw"
    tool_name: str
    arguments: dict[str, Any] = {}


def _make_session_token(settings: Settings) -> str:
    return hmac.new(
        settings.session_secret.encode("utf-8"),
        settings.vault_pin.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def create_app(settings_override: Settings | None = None) -> FastAPI:
    settings = settings_override or load_settings()
    db = VaultDB(settings.db_path)

    app = FastAPI(
        title=settings.vault_title,
        version="0.1.0",
        docs_url="/api/docs",
        redoc_url=None,
    )

    # Embedding-safe headers for Pi Desktop App Tab & mobile Pi Browser (SoloHost Remote)
    @app.middleware("http")
    async def solo_host_headers(request: Request, call_next):
        response = await call_next(request)
        # Allow Pi Desktop WebView / SoloHost Remote loopback framing cleanly
        response.headers["X-VaultDesk-Local-Only"] = "true"
        response.headers["X-VaultDesk-Outbound-Bytes"] = "0"
        response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api") else "public, max-age=60"
        return response

    def require_unlocked(vaultdesk_session: str | None = Cookie(default=None)) -> None:
        if not settings.pin_enabled:
            return
        expected = _make_session_token(settings)
        if not vaultdesk_session or not hmac.compare_digest(vaultdesk_session, expected):
            raise HTTPException(status_code=401, detail="Vault is locked. Enter your PIN to unlock.")

    @app.get("/", response_class=HTMLResponse)
    async def serve_index():
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/privacy", response_class=HTMLResponse)
    async def serve_privacy():
        return FileResponse(STATIC_DIR / "privacy.html")

    @app.get("/health")
    async def health():
        stats = db.sovereignty_stats()
        return {
            "status": "ok",
            "app": settings.vault_title,
            "documents": stats["document_count"],
            "outbound_bytes": stats["outbound_bytes"],
            "mcp_mode": get_active_mcp_mode(db, settings),
        }

    @app.get("/api/config")
    async def get_config(vaultdesk_session: str | None = Cookie(default=None)):
        unlocked = True
        if settings.pin_enabled:
            unlocked = bool(
                vaultdesk_session
                and hmac.compare_digest(vaultdesk_session, _make_session_token(settings))
            )
        return {
            "vault_title": settings.vault_title,
            "pi_username": settings.pi_username,
            "pin_enabled": settings.pin_enabled,
            "unlocked": unlocked,
            "mcp_mode": get_active_mcp_mode(db, settings),
            "local_llm_configured": bool(settings.local_llm_url),
            "local_llm_model": settings.local_llm_model or None,
            "sovereignty": db.sovereignty_stats(),
        }

    @app.post("/api/auth/unlock")
    async def unlock(body: PinRequest, response: Response):
        if not settings.pin_enabled:
            return {"unlocked": True}
        if not hmac.compare_digest(body.pin.strip(), settings.vault_pin):
            db.log_event("user:web", "auth_unlock", "vault_pin", "BLOCKED", "Incorrect PIN attempt", 0)
            raise HTTPException(status_code=401, detail="Incorrect PIN.")
        token = _make_session_token(settings)
        response.set_cookie(
            key=SESSION_COOKIE,
            value=token,
            httponly=True,
            samesite="lax",
            max_age=60 * 60 * 24 * 7,
        )
        db.log_event("user:web", "auth_unlock", "vault_pin", "ALLOWED", "Vault unlocked locally", 0)
        return {"unlocked": True}

    @app.post("/api/auth/logout")
    async def logout(response: Response):
        response.delete_cookie(SESSION_COOKIE)
        return {"unlocked": False}

    @app.get("/api/documents")
    async def list_documents(
        category: str = "all",
        search: str = "",
        _: None = Depends(require_unlocked),
    ):
        return {"documents": db.list_documents(category=category, search=search)}

    @app.get("/api/documents/{doc_id}")
    async def get_document(doc_id: int, _: None = Depends(require_unlocked)):
        doc = db.get_document(doc_id)
        if not doc:
            raise HTTPException(status_code=404, detail="Document not found.")
        return {"document": doc}

    @app.delete("/api/documents/{doc_id}")
    async def delete_document(doc_id: int, _: None = Depends(require_unlocked)):
        ok = db.delete_document(doc_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Document not found.")
        db.log_event("user:web", "document_delete", f"doc:{doc_id}", "ALLOWED", "Deleted local document", 0)
        return {"deleted": True, "sovereignty": db.sovereignty_stats()}

    @app.post("/api/documents/upload")
    async def upload_document(
        file: UploadFile = File(...),
        title: str = Form(default=""),
        _: None = Depends(require_unlocked),
    ):
        raw_bytes = await file.read()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")
        if len(raw_bytes) > 15 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="File exceeds 15 MB local limit.")
        filename = file.filename or "document.txt"
        parsed = analyze_document(filename, raw_bytes, custom_title=title)
        doc = db.insert_document(**parsed)
        db.log_event(
            actor="user:web",
            action="document_ingest",
            target=doc["title"],
            decision="ALLOWED",
            detail=f"Parsed locally ({doc['doc_type']}, {doc['page_count']}p, {len(doc['chunks'])} chunks)",
            outbound_bytes=0,
        )
        return {"document": doc, "insights": db.get_insights(), "sovereignty": db.sovereignty_stats()}

    @app.post("/api/documents/note")
    async def create_note(body: NoteCreateRequest, _: None = Depends(require_unlocked)):
        if not body.content.strip():
            raise HTTPException(status_code=400, detail="Note content cannot be empty.")
        safe_name = (body.title.strip() or "quick-note").lower().replace(" ", "-")[:40] + ".md"
        parsed = analyze_document(safe_name, body.content.encode("utf-8"), custom_title=body.title)
        doc = db.insert_document(**parsed)
        db.log_event(
            actor="user:web",
            action="note_ingest",
            target=doc["title"],
            decision="ALLOWED",
            detail=f"Indexed locally ({len(doc['chunks'])} chunks)",
            outbound_bytes=0,
        )
        return {"document": doc, "insights": db.get_insights(), "sovereignty": db.sovereignty_stats()}

    @app.post("/api/documents/sample-pack")
    async def load_sample_pack(_: None = Depends(require_unlocked)):
        added = 0
        for item in SAMPLE_DOCUMENTS:
            raw = item["content"].encode("utf-8")
            sha = hashlib.sha256(raw).hexdigest()
            if db.document_exists_by_sha(sha):
                continue
            parsed = analyze_document(item["filename"], raw, custom_title=item["title"])
            db.insert_document(**parsed)
            added += 1
        db.log_event(
            actor="user:web",
            action="sample_pack_load",
            target=f"{added} sample document(s)",
            decision="ALLOWED",
            detail="Loaded Amara's demo lease, receipts, invoice & warranty locally",
            outbound_bytes=0,
        )
        return {
            "added": added,
            "documents": db.list_documents(),
            "insights": db.get_insights(),
            "sovereignty": db.sovereignty_stats(),
        }

    @app.post("/api/query")
    async def query_vault(body: QueryRequest, _: None = Depends(require_unlocked)):
        if not body.question.strip():
            raise HTTPException(status_code=400, detail="Please enter a question.")
        result = answer_question(db, settings, body.question)
        result["sovereignty"] = db.sovereignty_stats()
        return result

    @app.get("/api/insights")
    async def get_insights(_: None = Depends(require_unlocked)):
        return {"insights": db.get_insights(), "sovereignty": db.sovereignty_stats()}

    @app.get("/api/audit")
    async def get_audit(limit: int = 40, _: None = Depends(require_unlocked)):
        return {
            "events": db.list_audit(limit=min(limit, 100)),
            "mcp_mode": get_active_mcp_mode(db, settings),
            "sovereignty": db.sovereignty_stats(),
        }

    @app.post("/api/mcp/settings")
    async def update_mcp_mode(body: McpModeRequest, _: None = Depends(require_unlocked)):
        mode = body.mcp_mode.strip().lower()
        if mode not in VALID_MCP_MODES:
            raise HTTPException(status_code=400, detail=f"Invalid MCP mode: {mode}")
        db.set_state("mcp_mode", mode)
        db.log_event(
            actor="user:web",
            action="mcp_policy_change",
            target=f"mode={mode}",
            decision="ALLOWED",
            detail=f"Updated guarded local MCP policy to {mode}",
            outbound_bytes=0,
        )
        return {"mcp_mode": mode, "sovereignty": db.sovereignty_stats()}

    @app.post("/api/mcp/simulate")
    async def simulate_mcp_call(body: McpSimulateRequest, _: None = Depends(require_unlocked)):
        rpc_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": body.tool_name, "arguments": body.arguments},
        }
        rpc_res = handle_mcp_rpc(db, settings, rpc_req, agent_name=body.agent_name)
        return {
            "request": rpc_req,
            "response": rpc_res,
            "audit": db.list_audit(limit=12),
            "sovereignty": db.sovereignty_stats(),
        }

    @app.post("/mcp")
    async def mcp_endpoint(
        request: Request,
        x_agent_name: str | None = Header(default="solohost-agent"),
    ):
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON"}},
            )
        return handle_mcp_rpc(db, settings, payload, agent_name=x_agent_name or "solohost-agent")

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    return app


app = create_app()
