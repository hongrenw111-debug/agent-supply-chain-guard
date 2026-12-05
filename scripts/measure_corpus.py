import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ascg.analysis import analyze, file_kinds
from ascg.inventory import discover


def safe_label(target: Path, cwd: Path) -> str:
    resolved = target.resolve()
    try:
        rel = resolved.relative_to(cwd.resolve())
        return f"{cwd.resolve().name}/{rel.as_posix()}" if rel.parts else cwd.resolve().name
    except ValueError:
        return resolved.name


def measure(target: Path, label: str | None = None) -> dict[str, object]:
    artifacts = discover(target)
    result = analyze(artifacts)
    summary = result.summary_dict(file_kinds(artifacts))
    return {
        "target": label or target.name,
        "files": summary["files"],
        "flagged_files": summary["flagged_files"],
        "clean_files": summary["clean_files"],
        "foreign_rule_hits": summary["foreign_rule_hits"],
        "severity": dict(sorted(Counter(f.severity for f in result.findings).items())),
        "rules": dict(sorted(Counter(f.rule_id for f in result.findings).items())),
        "diagnostic_count": len(result.diagnostics),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure per-file attribution over a local corpus.")
    parser.add_argument("targets", nargs="+", type=Path)
    parser.add_argument("--markdown", type=Path, help="Write a reproducible report table")
    args = parser.parse_args()
    cwd = Path.cwd()
    rows = []
    for target in args.targets:
        if not target.is_dir():
            print(f"skip {target}: not a directory", file=sys.stderr)
            continue
        rows.append(measure(target.resolve(), label=safe_label(target, cwd)))
    text = json.dumps(rows, ensure_ascii=False, indent=2)
    print(text)
    if args.markdown:
        lines = [
            "| Corpus | Files | Flagged | Clean | Severity | Rules | Diagnostics |",
            "|---|---|---|---|---|---|---|",
        ]
        for row in rows:
            lines.append(
                f"| `{row['target']}` | {row['files']} | {row['flagged_files']} | {row['clean_files']} "
                f"| {row['severity']} | {row['rules']} | {row['diagnostic_count']} |"
            )
        args.markdown.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
