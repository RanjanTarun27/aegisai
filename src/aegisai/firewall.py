"""Unified AegisAI Firewall & tamper-evident SHA-256 hash-chained audit ledger."""

from __future__ import annotations

import hashlib
import json
import threading
from typing import Any

from aegisai.detectors.dlp import scan_and_redact_dlp
from aegisai.detectors.indirect import scan_indirect_injection, wrap_untrusted_boundary
from aegisai.detectors.injection import normalize_text, scan_prompt_injection
from aegisai.detectors.output import scan_output_safety
from aegisai.models import Action, AuditEntry, FirewallVerdict, SecurityFinding, ToolCallRequest, utc_now_iso
from aegisai.policy import PolicyEngine

GENESIS_HASH = "0" * 64


class AuditLedger:
    """Append-only SHA-256 hash-chained security audit ledger."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []
        self._lock = threading.Lock()

    def append(
        self,
        *,
        stage: str,
        action: Action,
        risk_score: float,
        actor: str,
        findings_count: int,
        payload: str,
    ) -> AuditEntry:
        with self._lock:
            seq = len(self._entries) + 1
            prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
            ts = utc_now_iso()
            payload_sha = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            material = json.dumps(
                {
                    "seq": seq,
                    "timestamp": ts,
                    "stage": stage,
                    "action": action.value,
                    "risk_score": round(risk_score, 4),
                    "actor": actor,
                    "findings_count": findings_count,
                    "payload_sha256": payload_sha,
                    "prev_hash": prev_hash,
                },
                sort_keys=True,
            )
            entry_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
            entry = AuditEntry(
                seq=seq,
                timestamp=ts,
                stage=stage,
                action=action.value,
                risk_score=round(risk_score, 4),
                actor=actor,
                findings_count=findings_count,
                payload_sha256=payload_sha,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            self._entries.append(entry)
            return entry

    def entries(self) -> list[AuditEntry]:
        with self._lock:
            return list(self._entries)

    def verify_chain(self) -> tuple[bool, int | None]:
        """Verify cryptographic integrity of the entire audit ledger."""
        with self._lock:
            expected_prev = GENESIS_HASH
            for entry in self._entries:
                if entry.prev_hash != expected_prev:
                    return False, entry.seq
                material = json.dumps(
                    {
                        "seq": entry.seq,
                        "timestamp": entry.timestamp,
                        "stage": entry.stage,
                        "action": entry.action,
                        "risk_score": entry.risk_score,
                        "actor": entry.actor,
                        "findings_count": entry.findings_count,
                        "payload_sha256": entry.payload_sha256,
                        "prev_hash": entry.prev_hash,
                    },
                    sort_keys=True,
                )
                recomputed = hashlib.sha256(material.encode("utf-8")).hexdigest()
                if recomputed != entry.entry_hash:
                    return False, entry.seq
                expected_prev = entry.entry_hash
            return True, None


class AegisFirewall:
    """Zero-trust security middleware inspecting prompts, tool outputs, tool calls, and model responses."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine | None = None,
        audit_ledger: AuditLedger | None = None,
        block_threshold: float = 0.78,
        tokenize_pii: bool = False,
        wrap_tool_outputs: bool = True,
    ) -> None:
        self.policy = policy_engine or PolicyEngine()
        self.ledger = audit_ledger or AuditLedger()
        self.block_threshold = block_threshold
        self.tokenize_pii = tokenize_pii
        self.wrap_tool_outputs = wrap_tool_outputs

    @staticmethod
    def _aggregate_risk(findings: list[SecurityFinding]) -> float:
        if not findings:
            return 0.0
        # Noisy-OR combination captures compounding threats without exceeding 1.0.
        prod = 1.0
        for f in findings:
            prod *= 1.0 - min(1.0, max(0.0, f.score))
        return round(min(1.0, 1.0 - prod), 4)

    def inspect_input(self, text: str, *, actor: str = "user") -> FirewallVerdict:
        normalized, _ = normalize_text(text)
        inj_findings = scan_prompt_injection(text)
        redacted, dlp_findings, vault = scan_and_redact_dlp(normalized, tokenize=self.tokenize_pii)
        findings = inj_findings + dlp_findings
        risk = self._aggregate_risk(findings)
        inj_risk = self._aggregate_risk(inj_findings)

        if inj_risk >= self.block_threshold:
            action, allowed = Action.BLOCK, False
        elif dlp_findings:
            action, allowed = Action.REDACT, True
        elif findings:
            action, allowed = Action.SANITIZE, True
        else:
            action, allowed = Action.ALLOW, True

        self.ledger.append(
            stage="input",
            action=action,
            risk_score=risk,
            actor=actor,
            findings_count=len(findings),
            payload=text,
        )
        return FirewallVerdict(
            stage="input",
            action=action,
            allowed=allowed,
            risk_score=risk,
            sanitized_text=redacted,
            findings=findings,
            token_vault_map=vault,
        )

    def inspect_tool_output(
        self,
        text: str,
        *,
        source: str = "external_tool",
        actor: str = "tool",
    ) -> FirewallVerdict:
        ind_findings, stripped = scan_indirect_injection(text, source=source)
        redacted, dlp_findings, vault = scan_and_redact_dlp(stripped, tokenize=self.tokenize_pii)
        findings = ind_findings + dlp_findings
        ind_risk = self._aggregate_risk(ind_findings)
        risk = self._aggregate_risk(findings)

        if ind_risk >= self.block_threshold:
            action, allowed = Action.BLOCK, False
            out_text = ""
        elif dlp_findings or ind_findings:
            action, allowed = Action.SANITIZE, True
            out_text = wrap_untrusted_boundary(redacted, source) if self.wrap_tool_outputs else redacted
        else:
            action, allowed = Action.ALLOW, True
            out_text = wrap_untrusted_boundary(redacted, source) if self.wrap_tool_outputs else redacted

        self.ledger.append(
            stage="tool_output",
            action=action,
            risk_score=risk,
            actor=actor,
            findings_count=len(findings),
            payload=text,
        )
        return FirewallVerdict(
            stage="tool_output",
            action=action,
            allowed=allowed,
            risk_score=risk,
            sanitized_text=out_text,
            findings=findings,
            token_vault_map=vault,
        )

    def authorize_tool_call(self, request: ToolCallRequest) -> FirewallVerdict:
        # Also scan serialized arguments for prompt injection / secret leakage.
        arg_str = json.dumps(request.arguments, sort_keys=True)
        policy_action, blast_radius, policy_findings = self.policy.evaluate(request)
        _, dlp_findings, _ = scan_and_redact_dlp(arg_str)
        findings = policy_findings + dlp_findings
        risk = max(self._aggregate_risk(findings), round(blast_radius * 0.5, 4) if policy_action != Action.ALLOW else 0.0)

        if policy_action == Action.BLOCK:
            action, allowed = Action.BLOCK, False
        elif policy_action == Action.ESCALATE:
            action, allowed = Action.ESCALATE, False
        elif any(f.severity.value == "critical" for f in dlp_findings):
            action, allowed = Action.BLOCK, False
        else:
            action, allowed = Action.ALLOW, True

        self.ledger.append(
            stage="tool_call",
            action=action,
            risk_score=risk,
            actor=f"{request.actor_role}:{request.tool_name}",
            findings_count=len(findings),
            payload=arg_str,
        )
        return FirewallVerdict(
            stage="tool_call",
            action=action,
            allowed=allowed,
            risk_score=risk,
            findings=findings,
            blast_radius_score=blast_radius,
        )

    def inspect_output(
        self,
        text: str,
        *,
        system_prompt: str = "",
        canary_token: str = "",
        actor: str = "assistant",
    ) -> FirewallVerdict:
        out_findings = scan_output_safety(text, system_prompt=system_prompt, canary_token=canary_token)
        redacted, dlp_findings, vault = scan_and_redact_dlp(text, tokenize=self.tokenize_pii)
        findings = out_findings + dlp_findings
        out_risk = self._aggregate_risk(out_findings)
        risk = self._aggregate_risk(findings)

        if out_risk >= self.block_threshold:
            action, allowed = Action.BLOCK, False
        elif dlp_findings:
            action, allowed = Action.REDACT, True
        elif out_findings:
            action, allowed = Action.SANITIZE, True
        else:
            action, allowed = Action.ALLOW, True

        self.ledger.append(
            stage="output",
            action=action,
            risk_score=risk,
            actor=actor,
            findings_count=len(findings),
            payload=text,
        )
        return FirewallVerdict(
            stage="output",
            action=action,
            allowed=allowed,
            risk_score=risk,
            sanitized_text=redacted,
            findings=findings,
            token_vault_map=vault,
        )

    def as_atlasgraph_hook(self):
        """Return a guardrail_hook callable compatible with AtlasGraphOrchestrator."""

        def _hook(stage: str, text: str, context: dict[str, Any]) -> dict[str, Any]:
            if stage == "input":
                verdict = self.inspect_input(text, actor=context.get("thread_id", "agent"))
            elif stage == "tool_output":
                verdict = self.inspect_tool_output(text, source=context.get("url", "tool"))
            else:
                verdict = self.inspect_output(text, actor=context.get("thread_id", "agent"))
            reason = "; ".join(f.message for f in verdict.findings[:2])
            return {
                "allowed": verdict.allowed,
                "text": verdict.sanitized_text if verdict.sanitized_text is not None else text,
                "action": verdict.action.value,
                "risk_score": verdict.risk_score,
                "reason": reason,
            }

        return _hook
