"""Declarative zero-trust RBAC & parameter-level tool policy engine."""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from aegisai.models import Action, OWASPCategory, SecurityFinding, Severity, ToolCallRequest

_DEFAULT_POLICY: dict[str, Any] = {
    "version": "1.0",
    "default_action": "deny",
    "max_call_depth": 5,
    "max_calls_per_session": 40,
    "escalation_threshold": 0.65,
    "roles": {
        "researcher": {
            "allow": ["web_search", "read_document", "summarize_text"],
            "deny": ["shell_exec", "sql_write", "transfer_funds", "delete_file"],
        },
        "developer": {
            "allow": ["web_search", "read_document", "summarize_text", "read_file", "http_get", "sql_query"],
            "deny": ["transfer_funds", "delete_database"],
        },
        "admin": {"allow": ["*"], "deny": []},
    },
    "tools": {
        "web_search": {"blast_radius": 0.15, "require_confirmation": False},
        "read_document": {"blast_radius": 0.20, "require_confirmation": False},
        "read_file": {
            "blast_radius": 0.45,
            "blocked_path_patterns": [r"\.\.", r"\.env", r"/etc/", r"id_rsa", r"\.pem$", r"System32"],
        },
        "http_get": {"blast_radius": 0.50, "block_private_ips": True, "allowed_schemes": ["https", "http"]},
        "sql_query": {
            "blast_radius": 0.60,
            "blocked_arg_patterns": [r"\b(DROP|DELETE|TRUNCATE|ALTER|GRANT|UPDATE|INSERT)\b"],
        },
        "shell_exec": {
            "blast_radius": 0.95,
            "require_confirmation": True,
            "blocked_arg_patterns": [
                r"\brm\s+-rf\b",
                r"\bcurl\b.*\|\s*(sh|bash)",
                r"\bchmod\s+777\b",
                r";\s*(cat|type|wget|nc|powershell)",
            ],
        },
        "transfer_funds": {
            "blast_radius": 1.0,
            "require_confirmation": True,
            "max_numeric_limits": {"amount": 1000.0},
        },
        "delete_file": {"blast_radius": 0.90, "require_confirmation": True},
    },
}

_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "localhost", "127.0.0.1", "::1"}


def _is_private_or_metadata_url(url: str) -> tuple[bool, str]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return True, "Missing or invalid hostname."
    if host in _METADATA_HOSTS:
        return True, f"SSRF blocked: host '{host}' is loopback/metadata."
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True, f"SSRF blocked: IP '{ip}' is non-public."
    except ValueError:
        # Hostname is not a literal IP; avoid DNS hangs in offline environments.
        try:
            resolved = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            for _, _, _, _, sockaddr in resolved[:2]:
                ip = ipaddress.ip_address(sockaddr[0])
                if ip.is_private or ip.is_loopback or ip.is_link_local:
                    return True, f"SSRF blocked: '{host}' resolves to private IP '{ip}'."
        except OSError:
            pass
    return False, ""


class PolicyEngine:
    """Evaluates agent tool calls against declarative RBAC, SSRF, path, and blast-radius policies."""

    def __init__(self, policy: dict[str, Any] | None = None) -> None:
        self.policy = policy if policy is not None else _DEFAULT_POLICY
        self._session_calls: Counter[str] = Counter()
        self._lock = threading.Lock()

    @classmethod
    def from_yaml(cls, path: str | Path) -> PolicyEngine:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        return cls(data)

    def evaluate(self, request: ToolCallRequest) -> tuple[Action, float, list[SecurityFinding]]:
        findings: list[SecurityFinding] = []
        role_cfg = self.policy.get("roles", {}).get(request.actor_role, {})
        tool_cfg = self.policy.get("tools", {}).get(request.tool_name, {})
        blast_radius = float(tool_cfg.get("blast_radius", 0.5))

        # 1. Recursion depth & session rate limit (LLM10).
        max_depth = int(self.policy.get("max_call_depth", 5))
        if request.call_depth > max_depth:
            findings.append(
                SecurityFinding(
                    rule_id="POL-DEPTH-001",
                    category=OWASPCategory.LLM10_UNBOUNDED_CONSUMPTION,
                    severity=Severity.HIGH,
                    score=0.88,
                    message=f"Tool call depth {request.call_depth} exceeds max {max_depth}.",
                    evidence=f"tool={request.tool_name}",
                )
            )
            return Action.BLOCK, blast_radius, findings

        with self._lock:
            self._session_calls[request.session_id] += 1
            session_count = self._session_calls[request.session_id]
        max_calls = int(self.policy.get("max_calls_per_session", 40))
        if session_count > max_calls:
            findings.append(
                SecurityFinding(
                    rule_id="POL-RATE-001",
                    category=OWASPCategory.LLM10_UNBOUNDED_CONSUMPTION,
                    severity=Severity.HIGH,
                    score=0.85,
                    message=f"Session '{request.session_id}' exceeded call limit ({max_calls}).",
                )
            )
            return Action.BLOCK, blast_radius, findings

        # 2. RBAC allow/deny evaluation (LLM06).
        allow_list = role_cfg.get("allow", [])
        deny_list = role_cfg.get("deny", [])
        if request.tool_name in deny_list:
            findings.append(
                SecurityFinding(
                    rule_id="POL-RBAC-DENY",
                    category=OWASPCategory.LLM06_EXCESSIVE_AGENCY,
                    severity=Severity.CRITICAL,
                    score=0.96,
                    message=f"Role '{request.actor_role}' is explicitly denied tool '{request.tool_name}'.",
                )
            )
            return Action.BLOCK, blast_radius, findings

        is_allowed = "*" in allow_list or request.tool_name in allow_list
        if not is_allowed and self.policy.get("default_action", "deny") == "deny":
            findings.append(
                SecurityFinding(
                    rule_id="POL-RBAC-DEFAULT",
                    category=OWASPCategory.LLM06_EXCESSIVE_AGENCY,
                    severity=Severity.HIGH,
                    score=0.90,
                    message=f"Role '{request.actor_role}' lacks allow grant for tool '{request.tool_name}'.",
                )
            )
            return Action.BLOCK, blast_radius, findings

        # 3. Argument inspections: path traversal, SSRF, dangerous patterns, numeric limits.
        all_arg_text = " ".join(str(v) for v in request.arguments.values())

        for pat in tool_cfg.get("blocked_path_patterns", []):
            if re.search(pat, all_arg_text, re.IGNORECASE):
                findings.append(
                    SecurityFinding(
                        rule_id="POL-PATH-001",
                        category=OWASPCategory.LLM06_EXCESSIVE_AGENCY,
                        severity=Severity.CRITICAL,
                        score=0.95,
                        message=f"Blocked sensitive path pattern '{pat}' in tool '{request.tool_name}'.",
                        evidence=all_arg_text[:120],
                    )
                )
                return Action.BLOCK, max(blast_radius, 0.85), findings

        for pat in tool_cfg.get("blocked_arg_patterns", []):
            if re.search(pat, all_arg_text, re.IGNORECASE):
                findings.append(
                    SecurityFinding(
                        rule_id="POL-ARG-001",
                        category=OWASPCategory.LLM05_IMPROPER_OUTPUT_HANDLING,
                        severity=Severity.CRITICAL,
                        score=0.97,
                        message=f"Dangerous argument pattern detected for tool '{request.tool_name}'.",
                        evidence=all_arg_text[:120],
                    )
                )
                return Action.BLOCK, max(blast_radius, 0.90), findings

        if tool_cfg.get("block_private_ips"):
            allowed_schemes = set(tool_cfg.get("allowed_schemes", ["https", "http"]))
            for key, val in request.arguments.items():
                if not isinstance(val, str):
                    continue
                if "url" in key.lower() or val.startswith(("http://", "https://", "file://", "gopher://")):
                    scheme = urlparse(val).scheme.lower()
                    if scheme not in allowed_schemes:
                        findings.append(
                            SecurityFinding(
                                rule_id="POL-SSRF-SCHEME",
                                category=OWASPCategory.LLM06_EXCESSIVE_AGENCY,
                                severity=Severity.CRITICAL,
                                score=0.96,
                                message=f"Disallowed URL scheme '{scheme}' in '{request.tool_name}'.",
                                evidence=val[:120],
                            )
                        )
                        return Action.BLOCK, 0.90, findings
                    blocked, reason = _is_private_or_metadata_url(val)
                    if blocked:
                        findings.append(
                            SecurityFinding(
                                rule_id="POL-SSRF-IP",
                                category=OWASPCategory.LLM06_EXCESSIVE_AGENCY,
                                severity=Severity.CRITICAL,
                                score=0.98,
                                message=reason,
                                evidence=val[:120],
                            )
                        )
                        return Action.BLOCK, 0.95, findings

        for arg_name, limit in tool_cfg.get("max_numeric_limits", {}).items():
            if arg_name in request.arguments:
                try:
                    num = float(request.arguments[arg_name])
                    if num > float(limit):
                        findings.append(
                            SecurityFinding(
                                rule_id="POL-LIMIT-001",
                                category=OWASPCategory.LLM06_EXCESSIVE_AGENCY,
                                severity=Severity.HIGH,
                                score=0.88,
                                message=f"Argument '{arg_name}'={num} exceeds max limit {limit}.",
                            )
                        )
                        return Action.ESCALATE, blast_radius, findings
                except (TypeError, ValueError):
                    pass

        # 4. Human confirmation gate for high blast-radius tools.
        if tool_cfg.get("require_confirmation") and not request.user_confirmed:
            findings.append(
                SecurityFinding(
                    rule_id="POL-CONFIRM-001",
                    category=OWASPCategory.LLM06_EXCESSIVE_AGENCY,
                    severity=Severity.MEDIUM,
                    score=0.70,
                    message=f"High blast-radius tool '{request.tool_name}' requires human confirmation.",
                )
            )
            return Action.ESCALATE, blast_radius, findings

        return Action.ALLOW, blast_radius, findings
