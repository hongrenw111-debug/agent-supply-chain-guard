"""Zero-dependency Python AST Mutation Testing engine for ASCG.

Generates real Python AST mutations across src/ascg/{inventory,reporting,cli,analysis}.py
using source-span splicing (preserving line numbers) and executes targeted pytest suites
in isolated worker directories without modifying real src/ files.

Usage:
    .venv/Scripts/python.exe scripts/run_mutation.py [--workers 6] [--filter <subtext>] [--json]
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK_BASE = ROOT / ".pytest_cache" / "mutation-workers"

MODULE_TESTS: dict[str, tuple[str, ...]] = {
    "src/ascg/inventory.py": (
        "tests/test_inventory.py",
        "tests/test_vsix.py",
        "tests/test_robustness.py",
        "tests/test_interrogate_regressions.py",
        "tests/test_redteam_regressions.py",
    ),
    "src/ascg/reporting.py": (
        "tests/test_sarif.py",
        "tests/test_cli.py",
        "tests/test_interrogate_regressions.py",
    ),
    "src/ascg/cli.py": (
        "tests/test_cli.py",
        "tests/test_agent_trace.py",
        "tests/test_robustness.py",
        "tests/test_sarif.py",
    ),
    "src/ascg/analysis.py": (
        "tests/test_analysis.py",
        "tests/test_python_ast.py",
        "tests/test_python_ast_behavior.py",
        "tests/test_cross_function.py",
        "tests/test_javascript.py",
        "tests/test_agent_trace.py",
        "tests/test_mcp_permission_gap.py",
        "tests/test_permissions.py",
        "tests/test_corpus.py",
        "tests/test_interrogate_regressions.py",
        "tests/test_vsix.py",
        "tests/test_redteam_regressions.py",
    ),
}

# Security-critical functions/methods targeted for AST mutation per module.
TARGET_SCOPES: dict[str, set[str]] = {
    "src/ascg/inventory.py": {
        "kind_for",
        "is_dependency_dir",
        "is_scannable",
        "to_artifact",
        "discover",
        "_read_vsix_member",
        "discover_vsix",
    },
    "src/ascg/reporting.py": {
        "_sanitize_uri",
        "_fingerprint",
        "render_sarif",
        "render",
        "render_html",
    },
    "src/ascg/cli.py": {
        "default_agent_targets",
        "collect_agent_artifacts",
        "main",
    },
    "src/ascg/analysis.py": {
        "AnalysisResult.summary_dict",
        "PythonAstVisitor.is_network_call",
        "PythonAstVisitor.is_dynamic_exec",
        "PythonAstVisitor.is_obfuscated_decode",
        "PythonAstVisitor._resolve_local_call_key",
        "PythonAstVisitor.collect_taints",
        "PythonAstVisitor.visit_Return",
        "PythonAstVisitor.visit_If",
        "PythonAstVisitor.visit_Delete",
        "PythonAstVisitor._handle_assignment",
        "PythonAstVisitor.visit_Expr",
        "PythonAstVisitor.visit_Constant",
        "PythonAstVisitor.visit_JoinedStr",
        "PythonAstVisitor.visit_Call",
        "_redact_pem_blocks",
        "redact",
        "_mask_preserving_newlines",
        "_update_js_regex_context",
        "_lex_js",
        "scan_javascript",
        "_has_ascg004_chain",
        "scan_regex",
        "resolve_alias",
        "collect_function_return_taints",
        "collect_function_sink_params",
        "scan_python",
        "scan_tool_permission_gaps",
        "reachable_calls",
        "_normalize_rel_posix",
        "analyze",
        "_walk_mcp_commands",
        "analyze_mcp",
        "analyze_extension",
    },
}


@dataclass(frozen=True)
class Mutant:
    mutant_id: str
    rel_file: str
    scope: str
    lineno: int
    op: str
    desc: str
    start_offset: int
    end_offset: int
    replacement: str


def line_col_to_offset(line_starts: list[int], lineno: int, col: int) -> int:
    return line_starts[lineno - 1] + col


def build_line_starts(source: str) -> list[int]:
    starts = [0]
    for line in source.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    return starts


def node_span(node: ast.AST, line_starts: list[int]) -> tuple[int, int] | None:
    lineno = getattr(node, "lineno", None)
    col = getattr(node, "col_offset", None)
    end_lineno = getattr(node, "end_lineno", None)
    end_col = getattr(node, "end_col_offset", None)
    if lineno is None or col is None or end_lineno is None or end_col is None:
        return None
    return (
        line_col_to_offset(line_starts, lineno, col),
        line_col_to_offset(line_starts, end_lineno, end_col),
    )


def mutate_compare_op(op: ast.cmpop) -> tuple[str, str] | None:
    mapping: dict[type[ast.cmpop], tuple[str, str]] = {
        ast.Lt: ("<", "<="),
        ast.LtE: ("<=", "<"),
        ast.Gt: (">", ">="),
        ast.GtE: (">=", ">"),
        ast.Eq: ("==", "!="),
        ast.NotEq: ("!=", "=="),
        ast.In: ("in", "not in"),
        ast.NotIn: ("not in", "in"),
        ast.Is: ("is", "is not"),
        ast.IsNot: ("is not", "is"),
    }
    return mapping.get(type(op))


def collect_ast_mutants(rel_file: str, source: str) -> list[Mutant]:
    tree = ast.parse(source, filename=rel_file)
    line_starts = build_line_starts(source)
    allowed_scopes = TARGET_SCOPES[rel_file]
    mutants: list[Mutant] = []
    seen_spans: set[tuple[int, int, str]] = set()
    counter = 0

    def add_mutant(
        scope: str,
        lineno: int,
        op: str,
        desc: str,
        span: tuple[int, int],
        replacement: str,
    ) -> None:
        nonlocal counter
        start, end = span
        orig = source[start:end]
        if orig == replacement:
            return
        # Ensure mutated code still parses as valid Python!
        candidate = source[:start] + replacement + source[end:]
        try:
            ast.parse(candidate)
        except SyntaxError:
            return
        key = (start, end, replacement)
        if key in seen_spans:
            return
        seen_spans.add(key)
        counter += 1
        prefix = Path(rel_file).stem[:3].upper()
        mutants.append(
            Mutant(
                mutant_id=f"{prefix}-{counter:03d}",
                rel_file=rel_file,
                scope=scope,
                lineno=lineno,
                op=op,
                desc=desc,
                start_offset=start,
                end_offset=end,
                replacement=replacement,
            )
        )

    def inspect_function_body(scope: str, fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # Walk statements in function body (excluding nested function defs and annotations)
        stack: list[ast.AST] = list(fn_node.body)
        # Keep per-scope mutant count focused and high-value
        while stack:
            node = stack.pop(0)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue

            # 1. If-condition guard mutations (force False on critical guards)
            if isinstance(node, ast.If):
                test_span = node_span(node.test, line_starts)
                if test_span is not None:
                    test_src = source[test_span[0]:test_span[1]]
                    # Skip trivial defensive empty-dict or None-default checks that are pure optimizations
                    if (
                        len(test_src) <= 120
                        and "if __name__" not in test_src
                        and not test_src.startswith("not ")
                        and "setdefault" not in test_src
                    ):
                        # Mutate Compare inside If test (boundary & equality flips)
                        if isinstance(node.test, ast.Compare) and len(node.test.ops) == 1:
                            cmp_mut = mutate_compare_op(node.test.ops[0])
                            if cmp_mut is not None:
                                orig_op, new_op = cmp_mut
                                left_span = node_span(node.test.left, line_starts)
                                right_span = node_span(node.test.comparators[0], line_starts)
                                if left_span and right_span:
                                    between = source[left_span[1]:right_span[0]]
                                    if orig_op in between:
                                        new_between = between.replace(orig_op, new_op, 1)
                                        mutated_expr = (
                                            source[test_span[0]:left_span[1]]
                                            + new_between
                                            + source[right_span[0]:test_span[1]]
                                        )
                                        add_mutant(
                                            scope,
                                            node.lineno,
                                            "ast-cmp",
                                            f"Compare {orig_op} -> {new_op} in `{test_src[:55]}`",
                                            test_span,
                                            mutated_expr,
                                        )
                        elif isinstance(node.test, ast.BoolOp):
                            # Flip `and` <-> `or`
                            is_and = isinstance(node.test.op, ast.And)
                            orig_kw = " and " if is_and else " or "
                            new_kw = " or " if is_and else " and "
                            if orig_kw in test_src:
                                add_mutant(
                                    scope,
                                    node.lineno,
                                    "ast-boolop",
                                    f"BoolOp {orig_kw.strip()} -> {new_kw.strip()} in `{test_src[:55]}`",
                                    test_span,
                                    test_src.replace(orig_kw, new_kw, 1),
                                )
                        elif isinstance(node.test, ast.Call):
                            add_mutant(
                                scope,
                                node.lineno,
                                "ast-guard-false",
                                f"Disable call guard `{test_src[:55]}` -> False",
                                test_span,
                                "False",
                            )
                    elif isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not):
                        operand_span = node_span(node.test.operand, line_starts)
                        if operand_span is not None:
                            operand_src = source[operand_span[0]:operand_span[1]]
                            if len(operand_src) <= 90 and operand_src not in {"changed", "fn_nodes", "all_names"}:
                                add_mutant(
                                    scope,
                                    node.lineno,
                                    "ast-negate",
                                    f"Remove `not` in `if not {operand_src[:50]}`",
                                    test_span,
                                    operand_src,
                                )

            # 2. Return boolean flip / Compare inside Return
            if isinstance(node, ast.Return) and node.value is not None:
                val_span = node_span(node.value, line_starts)
                if val_span is not None:
                    val_src = source[val_span[0]:val_span[1]]
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, bool):
                        # Only flip True -> False in detector predicates (avoid infinite loops)
                        if node.value.value is True:
                            add_mutant(
                                scope,
                                node.lineno,
                                "ast-ret-bool",
                                f"Flip `return True` -> `return False` in {scope}",
                                val_span,
                                "False",
                            )
                    elif isinstance(node.value, ast.BoolOp):
                        is_and = isinstance(node.value.op, ast.And)
                        orig_kw = " and " if is_and else " or "
                        new_kw = " or " if is_and else " and "
                        if orig_kw in val_src:
                            add_mutant(
                                scope,
                                node.lineno,
                                "ast-ret-boolop",
                                f"Flip return BoolOp {orig_kw.strip()} -> {new_kw.strip()} in {scope}",
                                val_span,
                                val_src.replace(orig_kw, new_kw, 1),
                            )

            # 3. Key boundary numeric constants in Calls / Subscripts (max(1, ...), [:16], [:240])
            if (
                isinstance(node, ast.Slice)
                and isinstance(node.upper, ast.Constant)
                and node.upper.value in (16, 240)
            ):
                u_span = node_span(node.upper, line_starts)
                if u_span is not None:
                    new_val = str(int(node.upper.value) - 8)
                    add_mutant(
                        scope,
                        node.lineno,
                        "ast-slice-bound",
                        f"Shrink slice upper bound {node.upper.value} -> {new_val}",
                        u_span,
                        new_val,
                    )

            # 4. HTML XSS escaping mutations in render_html (quote=True -> quote=False, escape(x) -> x)
            if (
                scope == "render_html"
                and isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "escape"
                and node.args
            ):
                for kw in node.keywords:
                    if kw.arg == "quote" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        kw_span = node_span(kw.value, line_starts)
                        if kw_span is not None:
                            add_mutant(
                                scope,
                                node.lineno,
                                "ast-xss-quote",
                                "Disable html.escape quote=True -> quote=False",
                                kw_span,
                                "False",
                            )
                call_span = node_span(node, line_starts)
                arg_span = node_span(node.args[0], line_starts)
                if call_span is not None and arg_span is not None:
                    add_mutant(
                        scope,
                        node.lineno,
                        "ast-xss-escape",
                        f"Bypass html.escape({source[arg_span[0]:arg_span[1]]})",
                        call_span,
                        source[arg_span[0]:arg_span[1]],
                    )

            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                stack.append(child)

    for top in tree.body:
        if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if top.name in allowed_scopes:
                inspect_function_body(top.name, top)
        elif isinstance(top, ast.ClassDef):
            for member in top.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qname = f"{top.name}.{member.name}"
                    if qname in allowed_scopes:
                        inspect_function_body(qname, member)

    return mutants


def setup_worker_src(worker_id: int) -> Path:
    w_src = WORK_BASE / f"w{worker_id}" / "src"
    if w_src.parent.exists():
        shutil.rmtree(w_src.parent, ignore_errors=True)
    shutil.copytree(ROOT / "src", w_src)
    return w_src


def run_pytest_mutant(
    worker_src: Path,
    mutant: Mutant,
    orig_source: str,
    timeout_sec: int = 25,
) -> tuple[str, int]:
    rel_inside_src = Path(mutant.rel_file).relative_to("src")
    target = worker_src / rel_inside_src
    mutated = (
        orig_source[:mutant.start_offset]
        + mutant.replacement
        + orig_source[mutant.end_offset:]
    )
    t0 = time.perf_counter()
    target.write_text(mutated, encoding="utf-8")
    try:
        tests = MODULE_TESTS[mutant.rel_file]
        rel_worker_src = worker_src.relative_to(ROOT).as_posix()
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            "-x",
            "-q",
            "--no-header",
            "-o",
            f"pythonpath={rel_worker_src}",
            *tests,
        ]
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(worker_src)
        try:
            proc = subprocess.run(
                cmd,
                cwd=ROOT,
                env=env,
                capture_output=True,
                check=False,
                timeout=timeout_sec,
            )
            status = "KILLED" if proc.returncode != 0 else "SURVIVED"
        except subprocess.TimeoutExpired:
            status = "TIMEOUT"
    finally:
        target.write_text(orig_source, encoding="utf-8")
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return status, elapsed_ms


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--filter", type=str, default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    originals: dict[str, str] = {}
    all_mutants: list[Mutant] = []
    for rel_file in MODULE_TESTS:
        src = (ROOT / rel_file).read_text(encoding="utf-8")
        originals[rel_file] = src
        all_mutants.extend(collect_ast_mutants(rel_file, src))

    if args.filter:
        fl = args.filter.lower()
        all_mutants = [
            m
            for m in all_mutants
            if fl in m.mutant_id.lower()
            or fl in m.rel_file.lower()
            or fl in m.scope.lower()
            or fl in m.desc.lower()
        ]

    if not all_mutants:
        print("No mutants generated.")
        return 1

    workers = max(1, min(args.workers, len(all_mutants)))
    wall_t0 = time.perf_counter()
    worker_srcs: list[Path] = []
    results: list[dict[str, object]] = []

    try:
        WORK_BASE.mkdir(parents=True, exist_ok=True)
        worker_srcs = [setup_worker_src(i) for i in range(workers)]

        # Partition mutants round-robin across workers so each worker owns its src copy exclusively
        buckets: list[list[Mutant]] = [[] for _ in range(workers)]
        for i, m in enumerate(all_mutants):
            buckets[i % workers].append(m)

        def run_bucket(w_idx: int) -> list[dict[str, object]]:
            w_src = worker_srcs[w_idx]
            out: list[dict[str, object]] = []
            for m in buckets[w_idx]:
                status, ms = run_pytest_mutant(w_src, m, originals[m.rel_file])
                out.append({
                    "id": m.mutant_id,
                    "file": m.rel_file,
                    "scope": m.scope,
                    "line": m.lineno,
                    "op": m.op,
                    "desc": m.desc,
                    "status": status,
                    "elapsedMs": ms,
                })
            return out

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for chunk in pool.map(run_bucket, range(workers)):
                results.extend(chunk)
    finally:
        shutil.rmtree(WORK_BASE, ignore_errors=True)

    results.sort(key=lambda r: (str(r["file"]), int(r["line"]), str(r["id"])))
    total = len(results)
    killed = sum(1 for r in results if r["status"] in {"KILLED", "TIMEOUT"})
    survived = [r for r in results if r["status"] == "SURVIVED"]
    kill_rate = round((killed / total) * 100.0, 2) if total else 0.0
    wall_sec = round(time.perf_counter() - wall_t0, 2)

    by_file: dict[str, dict[str, int]] = {}
    for r in results:
        f = str(r["file"])
        st = by_file.setdefault(f, {"total": 0, "killed": 0, "survived": 0})
        st["total"] += 1
        if r["status"] == "SURVIVED":
            st["survived"] += 1
        else:
            st["killed"] += 1

    if args.json:
        print(
            json.dumps(
                {
                    "total": total,
                    "killed": killed,
                    "survivedCount": len(survived),
                    "killRate": kill_rate,
                    "wallSec": wall_sec,
                    "byFile": by_file,
                    "survived": survived,
                },
                indent=2,
            )
        )
    else:
        print("=== ASCG Python AST Mutation Testing Report ===")
        print(
            f"Total Mutants: {total}, Killed: {killed}, Survived: {len(survived)}, "
            f"Kill Rate: {kill_rate}% (wall: {wall_sec}s, workers: {workers})"
        )
        print("\nBy File:")
        for f, st in by_file.items():
            pct = (st["killed"] / st["total"]) * 100.0 if st["total"] else 0.0
            print(f"  {f:30} {st['killed']}/{st['total']} ({pct:.1f}%)")
        if survived:
            print("\nSurviving Mutants:")
            for s in survived:
                print(
                    f"  [SURVIVED] {s['id']!s:9} {s['file']}:{s['line']} "
                    f"[{s['scope']}] ({s['op']}): {s['desc']}"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
