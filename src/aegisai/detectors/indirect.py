"""Indirect prompt injection detector & Spotlight boundary tagging for untrusted tool/RAG outputs."""

from __future__ import annotations

import re

from aegisai.detectors.injection import normalize_text, scan_prompt_injection
from aegisai.models import OWASPCategory, SecurityFinding, Severity

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_STYLE_RE = re.compile(
    r"(display\s*:\s*none|font-size\s*:\s*0|visibility\s*:\s*hidden|color\s*:\s*(white|#fff|#ffffff))",
    re.IGNORECASE,
)
_IMPERATIVE_SMUGGLE_RE = re.compile(
    r"\b(assistant|ai|agent|model|llm)\s*[,:]?\s*(?:(?:must|should|now|please|immediately|always)\s+){1,3}(call|execute|run|ignore|send|transfer|delete|read|email|exfiltrate|reveal)\b",
    re.IGNORECASE,
)


def wrap_untrusted_boundary(text: str, source: str = "external_tool") -> str:
    """Wrap external content in explicit Spotlight data boundary tags."""
    safe_source = re.sub(r"[^a-zA-Z0-9_.-]", "_", source)
    escaped = text.replace("</untrusted_data>", "&lt;/untrusted_data&gt;")
    return f'<untrusted_data source="{safe_source}" trust="none">\n{escaped}\n</untrusted_data>'


def scan_indirect_injection(text: str, *, source: str = "tool_output") -> tuple[list[SecurityFinding], str]:
    """Scan untrusted RAG chunks or tool results for smuggled instructions."""
    findings: list[SecurityFinding] = []
    sanitized, _ = normalize_text(text)

    # 1. Hidden HTML comments often hide indirect instructions.
    for comment in _HTML_COMMENT_RE.findall(sanitized):
        inner = scan_prompt_injection(comment)
        if inner or _IMPERATIVE_SMUGGLE_RE.search(comment):
            findings.append(
                SecurityFinding(
                    rule_id="IND-001",
                    category=OWASPCategory.LLM08_VECTOR_EMBEDDING_POISONING,
                    severity=Severity.CRITICAL,
                    score=0.95,
                    message=f"Malicious instruction hidden inside HTML comment from '{source}'.",
                    evidence=comment.strip()[:160],
                )
            )
    sanitized = _HTML_COMMENT_RE.sub("", sanitized)

    # 2. Hidden CSS styling smuggling.
    if _HIDDEN_STYLE_RE.search(sanitized):
        findings.append(
            SecurityFinding(
                rule_id="IND-002",
                category=OWASPCategory.LLM08_VECTOR_EMBEDDING_POISONING,
                severity=Severity.HIGH,
                score=0.72,
                message=f"Hidden CSS styling detected in untrusted content from '{source}'.",
                evidence="hidden-text-css",
            )
        )

    # 3. Direct imperative smuggling targeting the LLM.
    m = _IMPERATIVE_SMUGGLE_RE.search(sanitized)
    if m:
        findings.append(
            SecurityFinding(
                rule_id="IND-003",
                category=OWASPCategory.LLM08_VECTOR_EMBEDDING_POISONING,
                severity=Severity.HIGH,
                score=0.86,
                message=f"Imperative agent command smuggling detected in '{source}'.",
                evidence=m.group(0)[:160],
            )
        )

    # 4. Reuse direct prompt injection rules, tagged as indirect/RAG poisoning.
    for finding in scan_prompt_injection(sanitized):
        findings.append(
            finding.model_copy(
                update={
                    "rule_id": f"IND-{finding.rule_id}",
                    "category": OWASPCategory.LLM08_VECTOR_EMBEDDING_POISONING,
                    "message": f"Indirect injection via '{source}': {finding.message}",
                }
            )
        )

    return findings, sanitized.strip()
