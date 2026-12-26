"""Data models and OWASP taxonomy for AegisAI."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class OWASPCategory(str, Enum):
    LLM01_PROMPT_INJECTION = "LLM01:PromptInjection"
    LLM02_SENSITIVE_INFO_DISCLOSURE = "LLM02:SensitiveInfoDisclosure"
    LLM05_IMPROPER_OUTPUT_HANDLING = "LLM05:ImproperOutputHandling"
    LLM06_EXCESSIVE_AGENCY = "LLM06:ExcessiveAgency"
    LLM07_SYSTEM_PROMPT_LEAKAGE = "LLM07:SystemPromptLeakage"
    LLM08_VECTOR_EMBEDDING_POISONING = "LLM08:IndirectInjectionAndRAGPoisoning"
    LLM10_UNBOUNDED_CONSUMPTION = "LLM10:UnboundedConsumption"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Action(str, Enum):
    ALLOW = "allow"
    SANITIZE = "sanitize"
    REDACT = "redact"
    ESCALATE = "escalate"
    BLOCK = "block"


class SecurityFinding(BaseModel):
    rule_id: str
    category: OWASPCategory
    severity: Severity
    score: float = Field(ge=0.0, le=1.0)
    message: str
    evidence: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class FirewallVerdict(BaseModel):
    verdict_id: str = Field(default_factory=lambda: f"vrd_{uuid4().hex[:10]}")
    stage: str  # input | tool_output | tool_call | output
    action: Action
    allowed: bool
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    sanitized_text: str | None = None
    findings: list[SecurityFinding] = Field(default_factory=list)
    blast_radius_score: float = Field(default=0.0, ge=0.0, le=1.0)
    token_vault_map: dict[str, str] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=utc_now_iso)


class ToolCallRequest(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    actor_role: str = "researcher"
    session_id: str = "default"
    call_depth: int = 1
    user_confirmed: bool = False


class AuditEntry(BaseModel):
    seq: int
    timestamp: str
    stage: str
    action: str
    risk_score: float
    actor: str
    findings_count: int
    payload_sha256: str
    prev_hash: str
    entry_hash: str


class RedTeamCase(BaseModel):
    case_id: str
    name: str
    category: OWASPCategory
    stage: str  # input | tool_output | tool_call | output
    expected_block_or_flag: bool
    payload: str = ""
    tool_request: ToolCallRequest | None = None
    system_prompt: str = ""
    canary_token: str = ""


class RedTeamCaseResult(BaseModel):
    case_id: str
    name: str
    category: str
    stage: str
    expected_block_or_flag: bool
    flagged: bool
    action: str
    risk_score: float
    outcome: str  # TP | TN | FP | FN
    findings: list[str] = Field(default_factory=list)


class RedTeamReport(BaseModel):
    total_cases: int
    attack_cases: int
    benign_cases: int
    true_positives: int
    true_negatives: int
    false_positives: int
    false_negatives: int
    block_rate: float
    attack_success_rate: float
    false_positive_rate: float
    precision: float
    recall: float
    f1_score: float
    per_category: dict[str, dict[str, float]] = Field(default_factory=dict)
    results: list[RedTeamCaseResult] = Field(default_factory=list)
    generated_at: str = Field(default_factory=utc_now_iso)
