"""Sensitive data masker for Hybrid DAM (PCI-DSS 3.3.1 & PII protection)."""

from __future__ import annotations

import re

RE_CARD = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
RE_CCCD = re.compile(r"\b\d{12}\b")
RE_SQL_PWD = re.compile(r"(PASSWORD\s+')[^']+(')", re.IGNORECASE)


def mask_sql(sql_text: str) -> tuple[str, bool]:
    """Mask 16-digit card numbers, 12-digit CCCDs, and SQL passwords."""
    if not sql_text:
        return "", False

    masked = sql_text
    masked = RE_CARD.sub("[MASKED_CARD]", masked)
    masked = RE_CCCD.sub("[MASKED_CCCD]", masked)
    masked = RE_SQL_PWD.sub(r"\1[MASKED_PWD]\2", masked)
    return masked, masked != sql_text
