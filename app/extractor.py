"""100% local document parsing, structured field extraction, and chunking."""
from __future__ import annotations

import hashlib
import io
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from pypdf import PdfReader

MONTH_MAP = {
    "jan": 1, "january": 1,
    "feb": 2, "february": 2,
    "mar": 3, "march": 3,
    "apr": 4, "april": 4,
    "may": 5,
    "jun": 6, "june": 6,
    "jul": 7, "july": 7,
    "aug": 8, "august": 8,
    "sep": 9, "sept": 9, "september": 9,
    "oct": 10, "october": 10,
    "nov": 11, "november": 11,
    "dec": 12, "december": 12,
}

CATEGORY_KEYWORDS = {
    "Housing & Lease": ["lease", "landlord", "apartment", "rent", "tenant", "auto-renew", "tenancy", "security deposit"],
    "Software & SaaS": ["saas", "subscription", "figma", "github", "notion", "adobe", "vercel", "cloud", "software", "pro plan", "license"],
    "Utilities & Bills": ["electric", "electricity", "water bill", "internet", "fiber", "utility", "broadband", "power"],
    "Hardware & Warranty": ["warranty", "serial number", "macbook", "laptop", "hardware", "device", "replacement", "coverage"],
    "Income": ["client invoice", "payable to", "bill to", "freelance", "design retainer", "milestone payment"],
    "Receipts & Retail": ["receipt", "subtotal", "tax", "paid", "pos", "order #", "store"],
}


def extract_pages_from_bytes(filename: str, raw_bytes: bytes) -> tuple[list[str], str]:
    ext = Path(filename).suffix.lower()
    if ext == ".pdf":
        reader = PdfReader(io.BytesIO(raw_bytes))
        pages = []
        for idx, page in enumerate(reader.pages):
            txt = (page.extract_text() or "").strip()
            pages.append(txt if txt else f"[Page {idx + 1} contained no selectable text]")
        return (pages or [""]), "pdf"

    text = raw_bytes.decode("utf-8", errors="replace")
    if ext == ".json":
        try:
            parsed = json.loads(text)
            text = json.dumps(parsed, indent=2)
        except json.JSONDecodeError:
            pass
    doc_type = ext.lstrip(".") or "txt"
    return [text.strip()], doc_type


def _normalize_date(raw: str) -> str:
    raw = raw.strip()
    iso_m = re.match(r"^(\d{4})-(\d{1,2})-(\d{1,2})$", raw)
    if iso_m:
        y, m, d = int(iso_m.group(1)), int(iso_m.group(2)), int(iso_m.group(3))
        if 1 <= m <= 12 and 1 <= d <= 31:
            return f"{y:04d}-{m:02d}-{d:02d}"
    named_m = re.match(r"^([A-Za-z]{3,9})\.?\s+(\d{1,2}),?\s+(\d{4})$", raw)
    if named_m:
        m = MONTH_MAP.get(named_m.group(1).lower())
        d, y = int(named_m.group(2)), int(named_m.group(3))
        if m and 1 <= d <= 31:
            return f"{y:04d}-{m:02d}-{d:02d}"
    dmy_m = re.match(r"^(\d{1,2})\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})$", raw)
    if dmy_m:
        d, y = int(dmy_m.group(1)), int(dmy_m.group(3))
        m = MONTH_MAP.get(dmy_m.group(2).lower())
        if m and 1 <= d <= 31:
            return f"{y:04d}-{m:02d}-{d:02d}"
    slash_m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})$", raw)
    if slash_m:
        m, d, y = int(slash_m.group(1)), int(slash_m.group(2)), int(slash_m.group(3))
        if 1 <= m <= 12 and 1 <= d <= 31:
            return f"{y:04d}-{m:02d}-{d:02d}"
    return ""


DATE_PATTERN = re.compile(
    r"\b(?:\d{4}-\d{1,2}-\d{1,2}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t|tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+\d{1,2},?\s+\d{4}|"
    r"\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|"
    r"Sep(?:t|tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?,?\s+\d{4}|\d{1,2}/\d{1,2}/\d{4})\b",
    re.IGNORECASE,
)


def _extract_amount(text: str) -> tuple[float | None, str]:
    currency = "USD"
    if "€" in text or "EUR" in text:
        currency = "EUR"
    elif "£" in text or "GBP" in text:
        currency = "GBP"
    elif "PI " in text or "π" in text:
        currency = "PI"

    # Prefer labeled totals first
    labeled = re.findall(
        r"(?:total(?:\s+due|\s+paid|\s+amount)?|amount\s+due|grand\s+total|monthly\s+rent|balance\s+due|charged)"
        r"[\s:]*([$€£]|USD\s*|EUR\s*|GBP\s*)?([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{2})|[0-9]+(?:\.[0-9]{2})?)",
        text,
        re.IGNORECASE,
    )
    if labeled:
        sym, val = labeled[-1]
        if sym and "€" in sym:
            currency = "EUR"
        elif sym and "£" in sym:
            currency = "GBP"
        elif sym and "$" in sym:
            currency = "USD"
        try:
            return float(val.replace(",", "")), currency
        except ValueError:
            pass

    generic = re.findall(
        r"([$€£])\s*([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{2})|[0-9]+(?:\.[0-9]{2})?)",
        text,
    )
    if generic:
        amounts = []
        for sym, val in generic:
            try:
                amounts.append((float(val.replace(",", "")), sym))
            except ValueError:
                continue
        if amounts:
            best_val, sym = max(amounts, key=lambda x: x[0])
            if sym == "$":
                currency = "USD"
            elif sym == "€":
                currency = "EUR"
            elif sym == "£":
                currency = "GBP"
            return best_val, currency

    return None, currency


def _extract_dates(text: str) -> tuple[str, str, str]:
    doc_date = ""
    due_date = ""
    deadline_note = ""

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    deadline_hints = (
        "due", "deadline", "auto-renew", "renewal", "expires", "expiry",
        "notice", "cancel by", "must notify", "valid until", "ends on",
    )
    doc_date_hints = ("date:", "issued", "invoice date", "receipt date", "purchase date", "billed on")

    for line in lines:
        low = line.lower()
        found = [_normalize_date(m.group(0)) for m in DATE_PATTERN.finditer(line)]
        found = [d for d in found if d]
        if not found:
            continue
        if any(h in low for h in deadline_hints) and not due_date:
            due_date = found[-1]
            deadline_note = line[:140]
        elif any(h in low for h in doc_date_hints) and not doc_date:
            doc_date = found[0]

    if not doc_date:
        all_dates = [_normalize_date(m.group(0)) for m in DATE_PATTERN.finditer(text)]
        all_dates = [d for d in all_dates if d]
        if all_dates:
            doc_date = all_dates[0]

    return doc_date, due_date, deadline_note


def _extract_vendor(text: str, filename: str) -> str:
    for pat in (
        r"(?:vendor|merchant|from|company|landlord|provider|billed by|issuer)\s*:\s*([^\n]{2,60})",
    ):
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            return m.group(1).strip().strip("-–—")

    for line in text.splitlines():
        clean = line.strip().lstrip("#").strip()
        if 3 <= len(clean) <= 55 and not clean.lower().startswith(("date", "invoice #", "receipt #")):
            return clean
    return Path(filename).stem.replace("_", " ").replace("-", " ").title()


def _classify_category(text: str, filename: str) -> str:
    haystack = f"{filename}\n{text}".lower()
    best_cat = "General"
    best_score = 0
    for cat, kws in CATEGORY_KEYWORDS.items():
        score = sum(1 for kw in kws if kw in haystack)
        if score > best_score:
            best_score = score
            best_cat = cat
    return best_cat


def _build_chunks(pages: list[str], chunk_chars: int = 520) -> list[dict[str, Any]]:
    chunks: list[dict[str, Any]] = []
    for p_idx, page_text in enumerate(pages, start=1):
        lines = page_text.splitlines()
        buf: list[str] = []
        buf_len = 0
        line_start = 1
        for l_idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                if buf and buf_len >= 180:
                    chunks.append({"page_num": p_idx, "line_start": line_start, "content": "\n".join(buf)})
                    buf, buf_len = [], 0
                continue
            if not buf:
                line_start = l_idx
            buf.append(stripped)
            buf_len += len(stripped) + 1
            if buf_len >= chunk_chars:
                chunks.append({"page_num": p_idx, "line_start": line_start, "content": "\n".join(buf)})
                buf, buf_len = [], 0
        if buf:
            chunks.append({"page_num": p_idx, "line_start": line_start, "content": "\n".join(buf)})
    return chunks or [{"page_num": 1, "line_start": 1, "content": ""}]


def analyze_document(filename: str, raw_bytes: bytes, custom_title: str = "") -> dict[str, Any]:
    pages, doc_type = extract_pages_from_bytes(filename, raw_bytes)
    full_text = "\n\n".join(pages).strip()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    amount, currency = _extract_amount(full_text)
    doc_date, due_date, deadline_note = _extract_dates(full_text)
    vendor = _extract_vendor(full_text, filename)
    category = _classify_category(full_text, filename)

    title = custom_title.strip()
    if not title:
        first_line = next((ln.strip().lstrip("#").strip() for ln in full_text.splitlines() if ln.strip()), "")
        title = first_line[:80] if 3 <= len(first_line) <= 80 else Path(filename).stem.replace("_", " ").replace("-", " ").title()

    summary_parts = [f"{category}"]
    if vendor:
        summary_parts.append(f"Vendor: {vendor}")
    if amount is not None:
        summary_parts.append(f"Amount: {currency} {amount:,.2f}")
    if due_date:
        summary_parts.append(f"Key date: {due_date}")
    summary = " · ".join(summary_parts)

    return {
        "title": title,
        "filename": filename,
        "doc_type": doc_type,
        "category": category,
        "vendor": vendor,
        "amount": amount,
        "currency": currency,
        "doc_date": doc_date,
        "due_date": due_date,
        "deadline_note": deadline_note,
        "summary": summary,
        "raw_text": full_text,
        "page_count": len(pages),
        "size_bytes": len(raw_bytes),
        "sha256": sha256,
        "chunks": _build_chunks(pages),
    }
