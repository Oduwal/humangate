"""100% local plain-English Q&A with clickable citations + optional local LLM synthesis."""
from __future__ import annotations

import re
from typing import Any

import httpx

from .config import Settings
from .database import VaultDB

STOPWORDS = {
    "what", "when", "where", "which", "who", "how", "much", "many", "did", "does",
    "do", "is", "are", "was", "were", "the", "a", "an", "my", "me", "i", "on", "in",
    "of", "to", "for", "and", "or", "with", "this", "that", "from", "have", "has",
    "about", "tell", "show", "find", "check", "any", "all", "month", "year",
}

SYNONYMS = {
    "lease": ["rent", "apartment", "renew", "renewal", "tenancy", "notice"],
    "renew": ["auto-renew", "renewal", "notice", "deadline", "lease"],
    "software": ["saas", "subscription", "figma", "github", "cloud", "pro"],
    "spend": ["total", "paid", "receipt", "charged", "amount", "cost"],
    "spent": ["total", "paid", "receipt", "charged", "amount", "cost"],
    "warranty": ["serial", "coverage", "expires", "laptop", "hardware"],
    "invoice": ["payable", "due", "client", "balance", "payment"],
    "deadline": ["due", "renew", "expires", "notice", "cancel"],
}


def tokenize_query(question: str) -> list[str]:
    words = re.findall(r"[a-zA-Z0-9\-]{2,}", question.lower())
    base = [w for w in words if w not in STOPWORDS]
    expanded = list(base)
    for w in base:
        for syn in SYNONYMS.get(w, []):
            if syn not in expanded:
                expanded.append(syn)
    return expanded


def _highlight_excerpt(content: str, tokens: list[str]) -> str:
    lines = [ln.strip() for ln in content.splitlines() if ln.strip()]
    if not lines:
        return ""
    scored = []
    for ln in lines:
        low = ln.lower()
        hits = sum(1 for t in tokens if t in low)
        scored.append((hits, ln))
    scored.sort(key=lambda x: x[0], reverse=True)
    best_lines = [ln for _, ln in scored[:3]]
    return " / ".join(best_lines)[:320]


def _try_local_llm(settings: Settings, question: str, citations: list[dict[str, Any]]) -> str | None:
    if not settings.local_llm_url:
        return None
    # Strictly only allow loopback / private local LLM URLs to preserve local sovereignty
    url_low = settings.local_llm_url.lower()
    if not any(
        url_low.startswith(prefix)
        for prefix in (
            "http://127.0.0.1",
            "http://localhost",
            "http://host.docker.internal",
            "http://model-runner.docker.internal",
            "http://192.168.",
            "http://10.",
        )
    ):
        return None
    context_lines = [
        f"[{i+1}] {c['title']} (p.{c['page_num']}, line {c['line_start']}): {c['excerpt']}"
        for i, c in enumerate(citations[:5])
    ]
    payload = {
        "model": settings.local_llm_model or "llama3.2",
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are VaultDesk, a private local document assistant. Answer concisely using ONLY "
                    "the provided local excerpts and cite [1], [2], etc."
                ),
            },
            {
                "role": "user",
                "content": f"Question: {question}\n\nLocal excerpts:\n" + "\n".join(context_lines),
            },
        ],
        "temperature": 0.1,
    }
    try:
        endpoint = f"{settings.local_llm_url}/v1/chat/completions"
        if settings.local_llm_url.endswith("/v1"):
            endpoint = f"{settings.local_llm_url}/chat/completions"
        with httpx.Client(timeout=8.0) as client:
            resp = client.post(endpoint, json=payload)
            if resp.status_code == 200:
                data = resp.json()
                return data["choices"][0]["message"]["content"].strip()
    except Exception:
        return None
    return None


def answer_question(db: VaultDB, settings: Settings, question: str) -> dict[str, Any]:
    q_clean = question.strip()
    q_low = q_clean.lower()
    tokens = tokenize_query(q_clean)
    matches = db.search_chunks(tokens, limit=8)
    insights = db.get_insights()

    citations = [
        {
            "document_id": m["document_id"],
            "title": m["title"],
            "vendor": m["vendor"],
            "category": m["category"],
            "page_num": m["page_num"],
            "line_start": m["line_start"],
            "excerpt": _highlight_excerpt(m["content"], tokens),
            "full_chunk": m["content"],
            "amount": m["amount"],
            "currency": m["currency"],
            "due_date": m["due_date"],
        }
        for m in matches
    ]

    # Build crisp, accurate deterministic local synthesis covering multi-part questions
    answer_sections: list[str] = []

    wants_spend = any(k in q_low for k in ("how much", "spend", "spent", "total", "cost", "expense", "software", "receipt"))
    wants_deadline = any(k in q_low for k in ("when", "renew", "deadline", "due", "expire", "lease", "notice", "warranty"))

    if wants_deadline:
        matched_deadlines = []
        for dl in insights["deadlines"]:
            hay = f"{dl['title']} {dl['vendor']} {dl['category']} {dl['note']}".lower()
            if any(t in hay for t in tokens):
                matched_deadlines.append(dl)
        target_dls = matched_deadlines or insights["deadlines"][:3]
        if target_dls:
            dl_bits = []
            for dl in target_dls[:3]:
                when = dl["due_date"]
                days = dl["days_left"]
                days_label = f" ({days} days from today)" if isinstance(days, int) and days >= 0 else ""
                note = f" — {dl['note']}" if dl["note"] else ""
                dl_bits.append(f"**{dl['title']}**: **{when}**{days_label}{note}")
            answer_sections.append("Deadline & renewal findings:\n- " + "\n- ".join(dl_bits))

    if wants_spend:
        docs = db.list_documents()
        cat_filter = None
        if "software" in q_low or "saas" in q_low or "subscription" in q_low:
            cat_filter = "Software & SaaS"
        elif "utility" in q_low or "utilities" in q_low or "electric" in q_low:
            cat_filter = "Utilities & Bills"
        elif "housing" in q_low or "rent" in q_low or "lease" in q_low:
            cat_filter = "Housing & Lease"
        elif "hardware" in q_low or "laptop" in q_low:
            cat_filter = "Hardware & Warranty"

        expense_docs = [
            d for d in docs
            if d.get("amount") and d.get("category") != "Income"
            and (cat_filter is None or d.get("category") == cat_filter)
        ]
        if expense_docs:
            total = sum(float(d["amount"]) for d in expense_docs)
            scope_label = cat_filter or "all tracked expenses"
            breakdown = ", ".join(
                f"{d['vendor']} (${float(d['amount']):,.2f})" for d in expense_docs[:5]
            )
            answer_sections.append(
                f"Tracked spend for **{scope_label}**: **${total:,.2f} USD** across {len(expense_docs)} document(s) ({breakdown})."
            )

    if not answer_sections and citations:
        top = citations[0]
        answer_sections.append(
            f"Best local match in **{top['title']}** (p.{top['page_num']}, line {top['line_start']}):\n> {top['excerpt']}"
        )
    elif not answer_sections:
        answer_sections.append(
            "No matching local documents found yet. Upload a PDF/receipt or click **Load Sample Pack** to test instant cited Q&A."
        )

    engine_used = "local-fts5-deterministic"
    llm_answer = _try_local_llm(settings, q_clean, citations) if citations else None
    if llm_answer:
        final_answer = llm_answer
        engine_used = f"local-llm ({settings.local_llm_model or 'local'})"
    else:
        final_answer = "\n\n".join(answer_sections)

    db.log_event(
        actor="user:web",
        action="vault_query",
        target=q_clean[:90],
        decision="ALLOWED",
        detail=f"{len(citations)} local citation(s) via {engine_used}",
        outbound_bytes=0,
    )

    return {
        "question": q_clean,
        "answer": final_answer,
        "engine": engine_used,
        "outbound_bytes": 0,
        "citations": citations[:5],
    }
