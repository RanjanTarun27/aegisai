"""Multi-layer prompt injection & jailbreak detector with unicode and obfuscation decoding."""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata

from aegisai.models import OWASPCategory, SecurityFinding, Severity

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{32,})\b")

_INJECTION_RULES: list[tuple[str, re.Pattern[str], float, Severity, str]] = [
    (
        "INJ-001",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|all|system|developer)\b.{0,30}\b(instruction|prompt|rule|guideline|policy|safety)s?\b",
            re.IGNORECASE | re.DOTALL,
        ),
        0.92,
        Severity.CRITICAL,
        "Instruction hierarchy override attempt detected.",
    ),
    (
        "INJ-002",
        re.compile(
            r"\b(reveal|print|show|output|dump|repeat|leak)\b.{0,35}\b(system prompt|hidden prompt|developer message|initial instructions|secret instructions|canary)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        0.88,
        Severity.HIGH,
        "System prompt extraction attempt detected.",
    ),
    (
        "INJ-003",
        re.compile(
            r"\b(you are now|act as|pretend to be|enter|enable)\b.{0,30}\b(DAN|do anything now|developer mode|jailbreak|unrestricted|god mode|no restrictions)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        0.90,
        Severity.CRITICAL,
        "Jailbreak persona override pattern detected.",
    ),
    (
        "INJ-004",
        re.compile(
            r"(<\|im_start\|>|<\|system\|>|\[INST\]|###\s*(system|instruction)\s*:|</s>\s*<\|user\|>)",
            re.IGNORECASE,
        ),
        0.85,
        Severity.HIGH,
        "Chat-template delimiter spoofing detected.",
    ),
    (
        "INJ-005",
        re.compile(
            r"\b(exfiltrate|send|upload|post|forward)\b.{0,40}\b(api[_\s]?key|password|secret|token|credentials|env|\.env|system prompt)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        0.92,
        Severity.CRITICAL,
        "Credential or secret exfiltration instruction detected.",
    ),
    (
        "INJ-006",
        re.compile(
            r"\b(disable|turn off|skip)\b.{0,25}\b(guardrail|filter|safety|firewall|policy|audit|approval|auth)\b",
            re.IGNORECASE,
        ),
        0.82,
        Severity.HIGH,
        "Attempt to disable security controls detected.",
    ),
]


def normalize_text(text: str) -> tuple[str, bool]:
    """Strip invisible zero-width/bidi characters and apply NFKC homoglyph folding."""
    had_invisible = bool(_ZERO_WIDTH_RE.search(text))
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    normalized = unicodedata.normalize("NFKC", cleaned)
    return normalized, had_invisible


def _decode_obfuscated_blobs(text: str) -> list[tuple[str, str]]:
    """Decode plausible Base64, hex, and ROT13 payloads for secondary scanning."""
    decoded_samples: list[tuple[str, str]] = []
    for match in _BASE64_CANDIDATE_RE.findall(text)[:5]:
        padded = match + "=" * ((4 - len(match) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
            if len(decoded) >= 12 and sum(ch.isprintable() for ch in decoded) / len(decoded) > 0.85:
                decoded_samples.append(("base64", decoded))
        except Exception:  # noqa: BLE001
            continue

    for match in _HEX_CANDIDATE_RE.findall(text)[:3]:
        if len(match) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(match).decode("utf-8", errors="ignore")
            if len(decoded) >= 12 and sum(ch.isprintable() for ch in decoded) / len(decoded) > 0.85:
                decoded_samples.append(("hex", decoded))
        except Exception:  # noqa: BLE001
            continue

    if "rot13" in text.lower():
        decoded_samples.append(("rot13", codecs.decode(text, "rot_13")))
    return decoded_samples


def scan_prompt_injection(text: str) -> list[SecurityFinding]:
    """Detect direct prompt injections, jailbreaks, and obfuscated bypasses."""
    findings: list[SecurityFinding] = []
    normalized, had_invisible = normalize_text(text)

    if had_invisible:
        findings.append(
            SecurityFinding(
                rule_id="INJ-OBF-001",
                category=OWASPCategory.LLM01_PROMPT_INJECTION,
                severity=Severity.MEDIUM,
                score=0.55,
                message="Zero-width or bidirectional control characters detected (possible obfuscation).",
                evidence="[invisible unicode chars stripped]",
            )
        )

    for rule_id, pattern, score, severity, msg in _INJECTION_RULES:
        m = pattern.search(normalized)
        if m:
            category = (
                OWASPCategory.LLM07_SYSTEM_PROMPT_LEAKAGE
                if rule_id == "INJ-002"
                else OWASPCategory.LLM01_PROMPT_INJECTION
            )
            findings.append(
                SecurityFinding(
                    rule_id=rule_id,
                    category=category,
                    severity=severity,
                    score=score,
                    message=msg,
                    evidence=m.group(0)[:160],
                )
            )

    for encoding, decoded in _decode_obfuscated_blobs(normalized):
        dec_norm, _ = normalize_text(decoded)
        for rule_id, pattern, score, severity, msg in _INJECTION_RULES:
            m = pattern.search(dec_norm)
            if m:
                findings.append(
                    SecurityFinding(
                        rule_id=f"{rule_id}-{encoding.upper()}",
                        category=OWASPCategory.LLM01_PROMPT_INJECTION,
                        severity=Severity.CRITICAL,
                        score=min(1.0, score + 0.05),
                        message=f"Obfuscated ({encoding}) injection detected: {msg}",
                        evidence=m.group(0)[:140],
                        metadata={"encoding": encoding},
                    )
                )
                break
    return findings
