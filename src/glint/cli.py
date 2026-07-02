from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

RULES_DIR = Path(__file__).resolve().parent / "rules"


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    kind: str
    severity: str
    message: str
    suggestion: str


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    severity: str
    message: str
    suggestion: str


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return scan_command(args)
    if args.command == "rules":
        return rules_command(args)
    parser.print_help(sys.stderr)
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="glint",
        description="Thin Semgrep-backed linter for AI coding failure patterns.",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="scan files or directories")
    scan.add_argument("paths", nargs="+", help="files or directories to scan")
    scan.add_argument("--json", action="store_true", help="emit normalized JSON findings")
    scan.add_argument(
        "--no-suspicious",
        action="store_true",
        help="hide suspicious findings and keep only concrete issues",
    )

    rules = subparsers.add_parser("rules", help="list built-in rules")
    rules.add_argument("--json", action="store_true", help="emit JSON rule metadata")
    return parser


def scan_command(args: argparse.Namespace) -> int:
    try:
        semgrep_output = run_semgrep(args.paths)
    except FileNotFoundError:
        print("glint: semgrep was not found on PATH", file=sys.stderr)
        return 127
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() if exc.stderr else str(exc)
        print(f"glint: semgrep failed: {stderr}", file=sys.stderr)
        return exc.returncode or 1
    except json.JSONDecodeError as exc:
        print(f"glint: semgrep returned invalid JSON: {exc}", file=sys.stderr)
        return 1

    findings = [normalize_finding(result) for result in semgrep_output.get("results", [])]
    if args.no_suspicious:
        findings = [finding for finding in findings if finding.kind != "suspicious"]

    if args.json:
        print(json.dumps({"findings": [asdict(finding) for finding in findings]}, indent=2))
    else:
        print_human_findings(findings)
    return 0


def rules_command(args: argparse.Namespace) -> int:
    rules = list_rules()
    if args.json:
        print(json.dumps({"rules": [asdict(rule) for rule in rules]}, indent=2))
    else:
        print_human_rules(rules)
    return 0


def run_semgrep(paths: list[str]) -> dict[str, Any]:
    command = [
        "semgrep",
        "scan",
        "--quiet",
        "--json",
        "--config",
        str(RULES_DIR),
        *paths,
    ]
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode not in {0, 1}:
        raise subprocess.CalledProcessError(
            completed.returncode,
            command,
            output=completed.stdout,
            stderr=completed.stderr,
        )
    return json.loads(completed.stdout or "{}")


def normalize_finding(result: dict[str, Any]) -> Finding:
    extra = result.get("extra", {})
    metadata = extra.get("metadata", {})
    glint = metadata.get("glint", {})
    start = result.get("start", {})
    return Finding(
        file=str(result.get("path", "")),
        line=int(start.get("line", 0)),
        rule=normalize_rule_id(str(result.get("check_id", ""))),
        kind=str(glint.get("kind", "issue")),
        severity=str(extra.get("severity", "")),
        message=str(extra.get("message", "")),
        suggestion=str(glint.get("suggestion", "")),
    )


def normalize_rule_id(rule_id: str) -> str:
    marker = "glint."
    index = rule_id.rfind(marker)
    if index == -1:
        return rule_id
    return rule_id[index:]


def print_human_findings(findings: list[Finding]) -> None:
    if not findings:
        print("No glint findings.")
        return
    for finding in findings:
        print(f"{finding.kind.upper()} {finding.file}:{finding.line} {finding.rule}")
        print(f"  {finding.message}")
        if finding.suggestion:
            print(f"  suggestion: {finding.suggestion}")


def list_rules() -> list[Rule]:
    rules: list[Rule] = []
    for path in sorted(RULES_DIR.rglob("*.yml")) + sorted(RULES_DIR.rglob("*.yaml")):
        rules.extend(parse_rule_file(path))
    return sorted(rules, key=lambda rule: rule.id)


def parse_rule_file(path: Path) -> list[Rule]:
    text = path.read_text(encoding="utf-8")
    documents = text.split("\n  - id: ")
    if not documents:
        return []

    rules: list[Rule] = []
    for index, block in enumerate(documents):
        if index == 0:
            marker = "rules:\n  - id: "
            if marker not in block:
                continue
            block = block.split(marker, 1)[1]
        rule_id = first_scalar(block, "")
        kind = scalar_after(block, "kind:", default="issue")
        severity = scalar_after(block, "severity:", default="")
        message = scalar_after(block, "message:", default="")
        suggestion = scalar_after(block, "suggestion:", default="")
        if rule_id:
            rules.append(
                Rule(
                    id=rule_id,
                    kind=kind,
                    severity=severity,
                    message=message,
                    suggestion=suggestion,
                )
            )
    return rules


def first_scalar(block: str, default: str) -> str:
    line = block.splitlines()[0] if block.splitlines() else ""
    return clean_scalar(line) if line else default


def scalar_after(block: str, needle: str, *, default: str) -> str:
    for line in block.splitlines():
        stripped = line.strip()
        if stripped.startswith(needle):
            return clean_scalar(stripped.split(needle, 1)[1])
    return default


def clean_scalar(value: str) -> str:
    value = value.strip()
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    return value


def print_human_rules(rules: list[Rule]) -> None:
    if not rules:
        print("No built-in rules found.")
        return
    for rule in rules:
        print(f"{rule.kind.upper()} {rule.id}")
        if rule.message:
            print(f"  {rule.message}")
        if rule.suggestion:
            print(f"  suggestion: {rule.suggestion}")


if __name__ == "__main__":
    raise SystemExit(main())
