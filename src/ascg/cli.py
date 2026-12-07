from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ascg.analysis import SEVERITIES, analyze, file_kinds
from ascg.inventory import Artifact, discover
from ascg.reporting import render


def default_agent_targets(home: Path | None = None) -> list[tuple[str, Path]]:
    base = home if home is not None else Path.home()
    candidates = (
        ("kimi-skills", base / ".kimi-code" / "skills"),
        ("agent-skills", base / ".agents" / "skills"),
        ("claude-skills", base / ".claude" / "skills"),
        ("cursor-extensions", base / ".cursor" / "extensions"),
        ("vscode-extensions", base / ".vscode" / "extensions"),
    )
    return [(label, path) for label, path in candidates if path.is_dir()]


def add_output_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument("--format", choices=("terminal", "json", "html", "sarif"), default="terminal")
    subparser.add_argument("--output", type=Path)
    subparser.add_argument("--fail-on", choices=tuple(SEVERITIES), default="CRITICAL")


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="ascg", description="Audit AI agent assets without executing them.")
    sub = result.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("path")
    add_output_args(scan)
    audit = sub.add_parser("audit-agents")
    audit.add_argument("--home", type=Path)
    audit.add_argument("--extra-path", action="append", default=[])
    add_output_args(audit)
    sub.add_parser("mcp", help="Run read-only stdio MCP server (JSON-RPC 2.0).")
    return result


def collect_agent_artifacts(home: Path | None, extra_paths: list[str]) -> list[Artifact]:
    targets = default_agent_targets(home)
    for index, raw in enumerate(extra_paths, 1):
        targets.append((f"extra-{index}", Path(raw)))
    artifacts: list[Artifact] = []
    for label, target in targets:
        for artifact in discover(target):
            rel = f"{label}/{artifact.path}" if artifact.path else label
            artifacts.append(Artifact(rel, artifact.kind, artifact.text, artifact.diagnostics))
    return artifacts


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "mcp":
        from ascg.mcp_server import run_stdio_server

        try:
            return run_stdio_server()
        except KeyboardInterrupt:
            return 130
    try:
        if args.command == "audit-agents":
            artifacts = collect_agent_artifacts(args.home, args.extra_path)
        else:
            artifacts = discover(args.path)
        result = analyze(artifacts)
        output = render(result, args.format)
        if args.format == "json":
            report = json.loads(output)
            report["summary"] = result.summary_dict(file_kinds(artifacts))
            output = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            try:
                sys.stdout.write(output)
            except UnicodeEncodeError:
                if args.format in {"json", "sarif"}:
                    ascii_output = json.dumps(json.loads(output), ensure_ascii=True, indent=2) + "\n"
                    sys.stdout.write(ascii_output)
                else:
                    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
                    sys.stdout.write(output.encode(enc, errors="backslashreplace").decode(enc))
    except KeyboardInterrupt:
        print("ascg: interrupted", file=sys.stderr)
        return 130
    except (ValueError, OSError) as error:
        print(f"ascg: {error}", file=sys.stderr)
        return 2
    threshold = SEVERITIES[args.fail_on]
    return int(any(SEVERITIES[f.severity] >= threshold for f in result.findings))


if __name__ == "__main__":
    raise SystemExit(main())
