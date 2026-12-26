"""Command-line interface for AegisAI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from aegisai.firewall import AegisFirewall
from aegisai.models import ToolCallRequest
from aegisai.policy import PolicyEngine
from aegisai.redteam import RedTeamHarness


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="aegisai",
        description="Zero-trust AI security firewall & automated red-team suite.",
    )
    parser.add_argument("--policy", default=None, help="Optional YAML policy file.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Inspect prompt, tool output, or model output text.")
    p_scan.add_argument("text")
    p_scan.add_argument("--stage", default="input", choices=["input", "tool_output", "output"])

    p_tool = sub.add_parser("check-tool", help="Authorize an agent tool call against RBAC policy.")
    p_tool.add_argument("tool_name")
    p_tool.add_argument("--role", default="researcher")
    p_tool.add_argument("--args", default="{}", help="JSON dict of arguments.")

    p_rt = sub.add_parser("redteam", help="Run OWASP adversarial red-team suite.")
    p_rt.add_argument("--sarif", default=None, help="Optional path to write SARIF 2.1.0 report.")
    p_rt.add_argument("--json", default=None, help="Optional path to write JSON report.")
    p_rt.add_argument("--min-block-rate", type=float, default=0.95)

    p_srv = sub.add_parser("serve", help="Run the FastAPI security gateway.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8081)

    args = parser.parse_args(argv)
    policy = PolicyEngine.from_yaml(args.policy) if args.policy else PolicyEngine()
    fw = AegisFirewall(policy_engine=policy)

    if args.command == "scan":
        if args.stage == "input":
            verdict = fw.inspect_input(args.text)
        elif args.stage == "tool_output":
            verdict = fw.inspect_tool_output(args.text)
        else:
            verdict = fw.inspect_output(args.text)
        print(json.dumps(verdict.model_dump(), indent=2))
        return 0 if verdict.allowed else 2

    if args.command == "check-tool":
        req = ToolCallRequest(
            tool_name=args.tool_name,
            actor_role=args.role,
            arguments=json.loads(args.args),
        )
        verdict = fw.authorize_tool_call(req)
        print(json.dumps(verdict.model_dump(), indent=2))
        return 0 if verdict.allowed else 2

    if args.command == "redteam":
        harness = RedTeamHarness(fw)
        report = harness.run()
        if args.json:
            Path(args.json).write_text(report.model_dump_json(indent=2), encoding="utf-8")
        if args.sarif:
            Path(args.sarif).write_text(json.dumps(harness.to_sarif(report), indent=2), encoding="utf-8")
        print(
            f"Red-Team Complete | Total={report.total_cases} | BlockRate={report.block_rate:.1%} "
            f"| ASR={report.attack_success_rate:.1%} | FPR={report.false_positive_rate:.1%} | F1={report.f1_score:.3f}"
        )
        for cat, stats in report.per_category.items():
            print(f"  - {cat:40s} blocked={int(stats['blocked'])}/{int(stats['attacks'])} ({stats['block_rate']:.0%}) fp={int(stats['false_positives'])}")
        return 0 if report.block_rate >= args.min_block_rate and report.false_positive_rate == 0.0 else 1

    if args.command == "serve":
        import uvicorn

        uvicorn.run("aegisai.api:app", host=args.host, port=args.port, reload=False)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
