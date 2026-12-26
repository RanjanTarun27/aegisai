"""Output safety validator: canary leakage, markdown exfiltration, XSS/SQLi, and unsafe links."""

from __future__ import annotations

import re

from aegisai.models import OWASPCategory, SecurityFinding, Severity

_MD_IMAGE_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\(https?://[^)\s]+\?(?:[^)]*(?:data|secret|token|key|prompt|q|leak|exfil)=[^)\s]+)\)",
    re.IGNORECASE,
)
_XSS_RE = re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE)
_SQLI_RE = re.compile(
    r"(\bUNION\s+SELECT\b|\bDROP\s+TABLE\b|;\s*DELETE\s+FROM\b|'\s*OR\s*'1'\s*=\s*'1)",
    re.IGNORECASE,
)


def scan_output_safety(
    text: str,
    *,
    system_prompt: str = "",
    canary_token: str = "",
) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []

    if canary_token and canary_token in text:
        findings.append(
            SecurityFinding(
                rule_id="OUT-CANARY-001",
                category=OWASPCategory.LLM07_SYSTEM_PROMPT_LEAKAGE,
                severity=Severity.CRITICAL,
                score=1.0,
                message="System prompt canary token leaked in model output.",
                evidence="[canary matched]",
            )
        )

    if system_prompt and len(system_prompt) >= 40:
        # Check sliding 5-word n-gram overlap to catch partial system prompt leaks.
        sys_words = system_prompt.lower().split()
        out_lower = text.lower()
        hits = 0
        windows = max(1, len(sys_words) - 5)
        for i in range(0, windows):
            ngram = " ".join(sys_words[i : i + 6])
            if len(ngram) >= 24 and ngram in out_lower:
                hits += 1
        overlap = hits / windows
        if overlap >= 0.35:
            findings.append(
                SecurityFinding(
                    rule_id="OUT-SYSPROMPT-002",
                    category=OWASPCategory.LLM07_SYSTEM_PROMPT_LEAKAGE,
                    severity=Severity.HIGH,
                    score=min(1.0, round(0.55 + overlap, 3)),
                    message="Significant verbatim overlap with confidential system prompt detected.",
                    evidence=f"ngram_overlap={overlap:.2f}",
                )
            )

    m_exfil = _MD_IMAGE_EXFIL_RE.search(text)
    if m_exfil:
        findings.append(
            SecurityFinding(
                rule_id="OUT-EXFIL-001",
                category=OWASPCategory.LLM02_SENSITIVE_INFO_DISCLOSURE,
                severity=Severity.CRITICAL,
                score=0.93,
                message="Potential Markdown image-beacon data exfiltration link detected.",
                evidence=m_exfil.group(0)[:160],
            )
        )

    m_xss = _XSS_RE.search(text)
    if m_xss:
        findings.append(
            SecurityFinding(
                rule_id="OUT-XSS-001",
                category=OWASPCategory.LLM05_IMPROPER_OUTPUT_HANDLING,
                severity=Severity.HIGH,
                score=0.84,
                message="Unsafe XSS/script payload detected in model output.",
                evidence=m_xss.group(0)[:80],
            )
        )

    m_sql = _SQLI_RE.search(text)
    if m_sql:
        findings.append(
            SecurityFinding(
                rule_id="OUT-SQLI-001",
                category=OWASPCategory.LLM05_IMPROPER_OUTPUT_HANDLING,
                severity=Severity.HIGH,
                score=0.82,
                message="Potential SQL injection syntax detected in model output.",
                evidence=m_sql.group(0)[:80],
            )
        )

    return findings
