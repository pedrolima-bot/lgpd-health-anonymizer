"""Compiled regex patterns for detecting PII inside free-text fields."""

import re

# Matches standard formatted Brazilian CPFs (e.g., 123.456.789-00).
CPF_FORMATTED_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")

# Matches common email addresses.
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Matches Brazilian mobile/landline numbers with DDD, optional +55, spaces or hyphens.
PHONE_BR_RE = re.compile(
    r"(?:\+55\s?)?(?:\(?\d{2}\)?\s?)(?:9?\d{4})[-.\s]?\d{4}\b"
)
