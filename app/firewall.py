"""Real-time Secret/PII Scrubber & Spend-Cap Policy Firewall for SoloHost AI Agents."""
from __future__ import annotations

import re
from typing import Any

# Patterns ordered from highest severity to standard PII
SECRET_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "Wallet Seed Phrase",
        "CRITICAL",
        re.compile(
            r"(?i:seed\s*phrase|recovery\s*phrase|mnemonic|passphrase)\s*[:=\-]\s*([a-z]{3,10}(?:\s+[a-z]{3,10}){11}(?:(?:\s+[a-z]{3,10}){12})?)"
        ),
        "[REDACTED:WALLET_SEED_PHRASE]",
    ),
    (
        "Hex Private Key",
        "CRITICAL",
        re.compile(r"\b0x[a-fA-F0-9]{64}\b"),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        "API Key / Bearer Token",
        "HIGH",
        re.compile(r"\b(?:sk-[a-zA-Z0-9_\-]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|pk_live_[a-zA-Z0-9]{16,})\b"),
        "[REDACTED:API_KEY]",
    ),
    (
        "Payment Card Number",
        "HIGH",
        re.compile(r"\b(?:\d[ -]*?){15,16}\b"),
        "[REDACTED:CARD_NUMBER]",
    ),
    (
        "Tax / National ID",
        "MEDIUM",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED:GOV_ID]",
    ),
    (
        "Personal Email",
        "LOW",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
]


def _mask_preview(raw: str) -> str:
    clean = raw.strip()
    if len(clean) <= 8:
        return clean[:2] + "****"
    return f"{clean[:4]}...{clean[-4:]}"


def scrub_secrets(text: str, enabled: bool = True) -> dict[str, Any]:
    if not text:
        return {"original_text": text, "clean_text": text, "findings": [], "secrets_scrubbed": 0}
    if not enabled:
        return {"original_text": text, "clean_text": text, "findings": [], "secrets_scrubbed": 0}

    cleaned = text
    findings: list[dict[str, Any]] = []

    for label, severity, pattern, replacement in SECRET_RULES:
        matches = list(pattern.finditer(cleaned))
        if not matches:
            continue
        for m in matches:
            sample = m.group(1) if m.lastindex else m.group(0)
            findings.append(
                {
                    "type": label,
                    "severity": severity,
                    "masked_sample": _mask_preview(sample),
                    "replacement": replacement,
                }
            )
        if label == "Wallet Seed Phrase":
            cleaned = pattern.sub(lambda m: m.group(0).replace(m.group(1), replacement), cleaned)
        else:
            cleaned = pattern.sub(replacement, cleaned)

    return {
        "original_text": text,
        "clean_text": cleaned,
        "findings": findings,
        "secrets_scrubbed": len(findings),
    }
