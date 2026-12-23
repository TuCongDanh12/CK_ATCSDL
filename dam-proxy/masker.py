"""Sensitive data masker for Hybrid DAM (PCI-DSS 3.3.1 & PII protection)."""

from __future__ import annotations

import re

# 1. Payment card numbers (16 digits with optional '-' or spaces)
RE_CARD = re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")

# 2. Vietnamese Citizen ID (CCCD - standalone 12 digits)
RE_CCCD = re.compile(r"\b\d{12}\b")

# 3. Passwords in SQL role/user management commands
RE_SQL_PWD = re.compile(r"(PASSWORD\s+')[^']+(')", re.IGNORECASE)


def mask_sql(sql_text: str) -> tuple[str, bool]:
    """Mask sensitive CCCD, payment card numbers, and SQL passwords.

    Returns (masked_sql, masking_applied).
    """
    if not sql_text:
        return "", False

    masked = sql_text
    masked = RE_CARD.sub("[MASKED_CARD]", masked)
    masked = RE_CCCD.sub("[MASKED_CCCD]", masked)
    masked = RE_SQL_PWD.sub(r"\1[MASKED_PWD]\2", masked)
    return masked, masked != sql_text
