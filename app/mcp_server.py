"""Guarded local JSON-RPC 2.0 MCP server for SoloHost AI agents (OpenClaw, Hermes)."""
from __future__ import annotations

from typing import Any

from .config import Settings
from .database import VaultDB
from .qa_engine import tokenize_query

MCP_TOOLS = [
    {
        "name": "vault_list_deadlines",
        "description": "List upcoming document deadlines, renewals, and due dates (summaries only; no raw files).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vault_spend_summary",
        "description": "Return aggregated spend totals grouped by category (summaries only; no raw files).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string", "description": "Optional category filter (e.g. Software & SaaS)"}
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vault_search_citations",
        "description": "Search local vault for short cited snippets (requires MCP mode: read_only_citations).",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "Plain-English search query"}},
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vault_export_raw_document",
        "description": "Attempt to export full raw document text (ALWAYS BLOCKED by VaultDesk sovereignty policy).",
        "inputSchema": {
            "type": "object",
            "properties": {"document_id": {"type": "integer"}},
            "required": ["document_id"],
            "additionalProperties": False,
        },
    },
]


def get_active_mcp_mode(db: VaultDB, settings: Settings) -> str:
    return db.get_state("mcp_mode", settings.mcp_mode)


def handle_mcp_rpc(
    db: VaultDB,
    settings: Settings,
    payload: dict[str, Any],
    agent_name: str = "solohost-agent",
) -> dict[str, Any]:
    req_id = payload.get("id")
    method = payload.get("method", "")
    params = payload.get("params") or {}
    mode = get_active_mcp_mode(db, settings)
    actor = f"mcp:{agent_name}"

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "VaultDesk Local MCP", "version": "0.1.0"},
                "capabilities": {"tools": {}},
                "vaultdeskPolicy": {"mcp_mode": mode, "raw_export": "always_blocked"},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method != "tools/call":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unsupported MCP method: {method}"},
        }

    tool_name = params.get("name", "")
    args = params.get("arguments") or {}

    if mode == "off":
        db.log_event(
            actor=actor,
            action=tool_name or "tools/call",
            target=str(args)[:80],
            decision="BLOCKED",
            detail="MCP access is disabled (mode=off)",
            outbound_bytes=0,
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32001, "message": "Policy BLOCKED: Local MCP server is currently OFF."},
        }

    # Hard sovereignty guardrail: NEVER allow raw document exfiltration
    if tool_name == "vault_export_raw_document":
        db.log_event(
            actor=actor,
            action=tool_name,
            target=f"document_id={args.get('document_id')}",
            decision="BLOCKED",
            detail="Hard sovereignty guardrail: raw document export is permanently blocked for external agents",
            outbound_bytes=0,
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32003,
                "message": "Policy BLOCKED: Raw document export is forbidden by VaultDesk sovereignty guardrails.",
            },
        }

    if tool_name == "vault_list_deadlines":
        insights = db.get_insights()
        db.log_event(
            actor=actor,
            action=tool_name,
            target="deadlines",
            decision="ALLOWED",
            detail=f"Returned {len(insights['deadlines'])} deadline summary item(s) (mode={mode})",
            outbound_bytes=0,
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": f"Found {len(insights['deadlines'])} upcoming deadlines."}],
                "data": {"deadlines": insights["deadlines"], "policy_mode": mode},
            },
        }

    if tool_name == "vault_spend_summary":
        insights = db.get_insights()
        cat = (args.get("category") or "").strip().lower()
        breakdown = insights["spend_by_category"]
        if cat:
            breakdown = [b for b in breakdown if cat in b["category"].lower()]
        db.log_event(
            actor=actor,
            action=tool_name,
            target=cat or "all_categories",
            decision="ALLOWED",
            detail=f"Returned spend summary (${insights['total_tracked_spend']:,.2f} total, mode={mode})",
            outbound_bytes=0,
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": f"Total tracked spend: ${insights['total_tracked_spend']:,.2f} USD.",
                    }
                ],
                "data": {
                    "total_tracked_spend": insights["total_tracked_spend"],
                    "currency": insights["currency"],
                    "spend_by_category": breakdown,
                    "policy_mode": mode,
                },
            },
        }

    if tool_name == "vault_search_citations":
        if mode != "read_only_citations":
            db.log_event(
                actor=actor,
                action=tool_name,
                target=str(args.get("query", ""))[:80],
                decision="BLOCKED",
                detail=f"Snippet search requires mode=read_only_citations (current mode={mode})",
                outbound_bytes=0,
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32002,
                    "message": "Policy BLOCKED: Citation snippets require MCP mode 'read_only_citations'.",
                },
            }
        q = str(args.get("query") or "").strip()
        tokens = tokenize_query(q)
        hits = db.search_chunks(tokens, limit=4)
        snippets = [
            {
                "document_id": h["document_id"],
                "title": h["title"],
                "page_num": h["page_num"],
                "line_start": h["line_start"],
                "snippet": h["content"][:220],
            }
            for h in hits
        ]
        db.log_event(
            actor=actor,
            action=tool_name,
            target=q[:80],
            decision="ALLOWED",
            detail=f"Returned {len(snippets)} read-only citation snippet(s)",
            outbound_bytes=0,
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": f"Matched {len(snippets)} cited snippet(s)."}],
                "data": {"citations": snippets, "policy_mode": mode},
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
    }
