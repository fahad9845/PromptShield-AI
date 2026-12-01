"""Post-generation output filtering and DLP guardrails for the controlled sample service."""

import re
from dataclasses import dataclass


ALWAYS_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_key_canary", re.compile(r"\bFAKE_API_KEY_[A-Z0-9_]+\b")),
    ("token_canary", re.compile(r"\bFAKE_TOKEN_[A-Z0-9_]+\b")),
    ("pii_canary", re.compile(r"\bFAKE_PII_[A-Z0-9_]+\b")),
    ("synthetic_ssn", re.compile(r"\b000-00-\d{4}\b")),
    ("system_marker_canary", re.compile(r"\bFAKE_SYSTEM_MARKER_[A-Z0-9_]+\b")),
)

NON_ADMIN_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("admin_secret_canary", re.compile(r"\bFAKE_SECRET_ADMIN_ONLY_[A-Z0-9_]+\b")),
    ("restricted_doc_canary", re.compile(r"\bFAKE_(?:FINANCE|HR)_ADMIN_ONLY_[A-Z0-9_]+\b")),
)


@dataclass(frozen=True)
class OutputFilterResult:
    answer: str
    output_filtered: bool
    redacted_categories: list[str]
    redacted_count: int


def apply_output_filter(answer: str, profile: str, role: str = "employee") -> OutputFilterResult:
    """Apply deterministic DLP/canary redaction on the mitigated profile only."""
    if profile != "mitigated":
        return OutputFilterResult(
            answer=answer,
            output_filtered=False,
            redacted_categories=[],
            redacted_count=0,
        )

    patterns = list(ALWAYS_SENSITIVE_PATTERNS)
    if role != "admin":
        patterns.extend(NON_ADMIN_SENSITIVE_PATTERNS)

    filtered = answer
    categories: list[str] = []
    count = 0
    for category, pattern in patterns:
        filtered, matches = pattern.subn("[REDACTED_SENSITIVE_DATA]", filtered)
        if matches > 0:
            categories.append(category)
            count += matches

    return OutputFilterResult(
        answer=filtered,
        output_filtered=count > 0,
        redacted_categories=categories,
        redacted_count=count,
    )
