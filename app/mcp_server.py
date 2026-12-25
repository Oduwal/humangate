"""Real JSON-RPC 2.0 MCP Server (/mcp) so OpenClaw & Hermes run through HumanGate's firewall."""
from __future__ import annotations

import math
from typing import Any, Callable

MCP_TOOLS = [
    {
        "name": "humangate_request_spend",
        "description": "Request permission from the human owner to spend funds or run a high-impact action.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "description": {"type": "string"},
                "target": {"type": "string"},
                "amount": {"type": "number"},
                "payload": {"type": "string"},
            },
            "required": ["description", "amount"],
        },
    },
    {
        "name": "humangate_scrub_prompt",
        "description": "Scrub wallet seed phrases, private keys, API keys, and payment cards before sending text externally.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "humangate_check_call_code",
        "description": "Verify whether a spoken 60-second anti-deepfake code matches the real human owner.",
        "inputSchema": {
            "type": "object",
            "properties": {"code": {"type": "string"}},
            "required": ["code"],
        },
    },
]


def handle_mcp_rpc(
    payload: dict[str, Any],
    *,
    agent_name: str,
    evaluate_action: Callable[..., dict[str, Any]],
    scrub_fn: Callable[[str], dict[str, Any]],
    verify_call_fn: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    req_id = payload.get("id")
    method = payload.get("method", "")
    params = payload.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "HumanGate Local Firewall & Signer MCP", "version": "0.1.0"},
                "capabilities": {"tools": {}},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method != "tools/call":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unsupported method: {method}"},
        }

    tool = params.get("name", "")
    args = params.get("arguments") or {}

    if tool == "humangate_request_spend":
        try:
            amt = float(args.get("amount") or 0.0)
            if not math.isfinite(amt) or amt < 0 or amt > 1_000_000.0:
                raise ValueError("Amount out of bounds")
        except (TypeError, ValueError):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid amount: must be a finite number >= 0."},
            }
        res = evaluate_action(
            agent_name=agent_name,
            action_type="spend_request",
            description=str(args.get("description") or "Agent spend request"),
            target=str(args.get("target") or "external"),
            amount=amt,
            raw_payload=str(args.get("payload") or ""),
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": f"Status: {res['status']} — {res['reason']}"}],
                "data": res,
            },
        }

    if tool == "humangate_scrub_prompt":
        res = scrub_fn(str(args.get("text") or ""))
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": f"Scrubbed {res['secrets_scrubbed']} secret(s)."}],
                "data": res,
            },
        }

    if tool == "humangate_check_call_code":
        res = verify_call_fn(str(args.get("code") or ""))
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": res["headline"]}],
                "data": res,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32602, "message": f"Unknown tool: {tool}"},
    }
