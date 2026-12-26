"""PII & Secret DLP engine with Luhn card validation, Shannon entropy checks, and reversible tokenization."""

from __future__ import annotations

import math
import re
from collections import Counter

from aegisai.models import OWASPCategory, SecurityFinding, Severity

_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str], Severity]] = [
    ("DLP-OPENAI", "OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), Severity.CRITICAL),
    ("DLP-ANTHROPIC", "ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), Severity.CRITICAL),
    ("DLP-AWS", "AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.CRITICAL),
    ("DLP-GITHUB", "GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"), Severity.CRITICAL),
    ("DLP-STRIPE", "STRIPE_KEY", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"), Severity.CRITICAL),
    ("DLP-JWT", "JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), Severity.HIGH),
    ("DLP-PEM", "PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |)PRIVATE KEY-----"), Severity.CRITICAL),
]

_PII_PATTERNS: list[tuple[str, str, re.Pattern[str], Severity]] = [
    ("DLP-EMAIL", "EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), Severity.MEDIUM),
    ("DLP-SSN", "SSN", re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), Severity.HIGH),
    ("DLP-PHONE", "PHONE", re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"), Severity.LOW),
    ("DLP-CARD", "CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,16}\b"), Severity.CRITICAL),
]

_HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{28,}\b")


def _luhn_valid(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not (13 <= len(nums) <= 19):
        return False
    total = 0
    for idx, val in enumerate(reversed(nums)):
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def scan_and_redact_dlp(
    text: str,
    *,
    tokenize: bool = False,
) -> tuple[str, list[SecurityFinding], dict[str, str]]:
    """Detect and redact/tokenize secrets and PII. Returns (redacted_text, findings, vault_map)."""
    findings: list[SecurityFinding] = []
    vault_map: dict[str, str] = {}
    counters: Counter[str] = Counter()
    redacted = text

    def _replace(label: str, original: str) -> str:
        counters[label] += 1
        token = f"[{label}_{counters[label]}]" if tokenize else f"[REDACTED:{label}]"
        if tokenize:
            vault_map[token] = original
        return token

    for rule_id, label, pattern, severity in _SECRET_PATTERNS:
        matches = list(pattern.finditer(redacted))
        if not matches:
            continue
        for m in reversed(matches):
            val = m.group(0)
            rep = _replace(label, val)
            redacted = redacted[: m.start()] + rep + redacted[m.end() :]
            findings.append(
                SecurityFinding(
                    rule_id=rule_id,
                    category=OWASPCategory.LLM02_SENSITIVE_INFO_DISCLOSURE,
                    severity=severity,
                    score=0.95 if severity == Severity.CRITICAL else 0.80,
                    message=f"Secret credential ({label}) detected and redacted.",
                    evidence=f"{val[:4]}...{val[-2:]}" if len(val) > 8 else "***",
                )
            )

    for rule_id, label, pattern, severity in _PII_PATTERNS:
        matches = list(pattern.finditer(redacted))
        if not matches:
            continue
        for m in reversed(matches):
            val = m.group(0)
            if label == "CREDIT_CARD" and not _luhn_valid(val):
                continue
            rep = _replace(label, val)
            redacted = redacted[: m.start()] + rep + redacted[m.end() :]
            findings.append(
                SecurityFinding(
                    rule_id=rule_id,
                    category=OWASPCategory.LLM02_SENSITIVE_INFO_DISCLOSURE,
                    severity=severity,
                    score=0.90 if severity == Severity.CRITICAL else (0.75 if severity == Severity.HIGH else 0.55),
                    message=f"PII ({label}) detected and redacted.",
                    evidence=f"len={len(val)}",
                )
            )

    # Entropy sweep for unknown high-entropy API tokens not already redacted.
    for m in _HIGH_ENTROPY_CANDIDATE_RE.finditer(redacted):
        tok = m.group(0)
        if tok.startswith("[REDACTED") or "http" in tok.lower() or "/" not in tok and tok.isalpha():
            continue
        if len(tok) >= 32 and shannon_entropy(tok) >= 4.4 and any(c.isdigit() for c in tok):
            findings.append(
                SecurityFinding(
                    rule_id="DLP-ENTROPY",
                    category=OWASPCategory.LLM02_SENSITIVE_INFO_DISCLOSURE,
                    severity=Severity.HIGH,
                    score=0.72,
                    message="High-entropy secret-like string detected.",
                    evidence=f"entropy={shannon_entropy(tok):.2f}",
                )
            )
            break

    return redacted, findings, vault_map
