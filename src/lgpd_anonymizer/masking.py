"""Masking, pseudonymization, and free-text PII redaction helpers."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Dict, Tuple

from .patterns import CPF_FORMATTED_RE, EMAIL_RE, PHONE_BR_RE


def mask_cpf(value: str) -> str:
    """Mask a CPF keeping only the middle digits visible."""
    digits = re.sub(r"\D", "", value)
    if len(digits) != 11:
        return "***"
    return f"***.{digits[3:6]}.{digits[6:9]}-**"


def mask_email(value: str) -> str:
    """Mask an email address keeping the first two characters and domain."""
    cleaned = value.strip()
    if "@" not in cleaned:
        return "***"
    local, domain = cleaned.split("@", 1)
    visible = local[:2] if len(local) > 2 else local[:1]
    return f"{visible}***@{domain}"


def mask_phone(value: str) -> str:
    """Mask a phone number keeping area code (when present) and last 4 digits."""
    digits = re.sub(r"\D", "", value)
    if len(digits) < 8:
        return "***"
    if digits.startswith("55") and len(digits) >= 12:
        digits = digits[2:]
    if len(digits) >= 10:
        ddd = digits[:2]
        last4 = digits[-4:]
        prefix_mask = "*" * (len(digits) - 6)
        return f"({ddd}) {prefix_mask}-{last4}"
    return f"{'*' * (len(digits) - 4)}-{digits[-4:]}"


def mask_name(value: str) -> str:
    """Mask each word of a personal name keeping only the first letter."""
    tokens = value.strip().split()
    if not tokens:
        return ""
    masked_tokens = [
        f"{token[0]}{'*' * max(len(token) - 1, 2)}" for token in tokens
    ]
    return " ".join(masked_tokens)


def pseudonymize_value(value: str, salt: str) -> str:
    """Create a deterministic HMAC-SHA256 pseudonym token for analytics."""
    normalized = value.strip()
    if not normalized:
        return ""
    digest = hmac.new(
        key=salt.encode("utf-8"),
        msg=normalized.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).hexdigest()
    return f"PID-{digest[:12]}"


def redact_free_text(text: str) -> Tuple[str, Dict[str, int]]:
    """Redact CPFs, emails, and phone numbers found inside free-text notes."""
    if not text:
        return text, {}

    counts: Dict[str, int] = {}
    rules = (
        ("cpf_em_texto", CPF_FORMATTED_RE, lambda m: mask_cpf(m.group(0))),
        ("email_em_texto", EMAIL_RE, lambda m: mask_email(m.group(0))),
        ("telefone_em_texto", PHONE_BR_RE, lambda m: mask_phone(m.group(0))),
    )

    updated = text
    for label, pattern, replacer in rules:
        updated, hits = pattern.subn(replacer, updated)
        if hits:
            counts[label] = counts.get(label, 0) + hits

    return updated, counts
