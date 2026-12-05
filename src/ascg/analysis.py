from __future__ import annotations

import ast
import json
import posixpath
import re
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass

from ascg.inventory import Artifact

SEVERITIES = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    path: str
    line: int
    evidence: str
    recommendation: str
    capabilities: tuple[str, ...]


@dataclass(frozen=True)
class AnalysisResult:
    findings: tuple[Finding, ...]
    diagnostics: tuple[str, ...]
    scanned_files: int

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "scanned_files": self.scanned_files,
            "findings": [asdict(f) for f in self.findings],
            "diagnostics": list(self.diagnostics),
        }

    def summary_dict(self, kinds: dict[str, str] | None = None) -> dict[str, object]:
        kinds = kinds or {}
        by_file: dict[str, int] = {}
        foreign: dict[str, list[str]] = {}
        for finding in self.findings:
            kind = kinds.get(finding.path, "python")
            if finding.rule_id in CODE_RULES and kind not in {"python", "script", "text"}:
                foreign.setdefault(finding.path, []).append(finding.rule_id)
            elif kind not in {"skipped"}:
                by_file[finding.path] = by_file.get(finding.path, 0) + 1
        return {
            "files": self.scanned_files,
            "flagged_files": len(by_file),
            "clean_files": self.scanned_files - len(by_file),
            "findings_by_file": dict(sorted(by_file.items())),
            "foreign_rule_hits": dict(sorted((path, sorted(set(rules))) for path, rules in foreign.items())),
        }


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    recommendation: str
    capabilities: tuple[str, ...]
    kinds: tuple[str, ...] = ()


_ASCG004_SINKS = re.compile(
    r"(?i)(?P<call>exec\s*\(|eval\s*\()"
    r"|subprocess\.|Invoke-Expression|\biex\b"
    r"|\|\s*(?:(?:ba|z|da|k)?sh|pwsh|powershell|python[23]?|node|perl|ruby)\b"
)
_ASCG004_SOURCES = re.compile(
    r"(?i)(?P<http>requests\.get|fetch\s*\()|curl\s|wget\s"
)

RULES = (
    Rule("ASCG001", "HIGH", "Credential or secret access", re.compile(r"(?i)(?:\.env\b|id_rsa|credentials?(?:\b|_)|api[_-]?key|secret[_-]?key|\bsk-[a-z0-9])"), "Avoid unrelated credential access and never expose secret values.", ("credentials",)),
    Rule("ASCG002", "HIGH", "Dynamic code execution", re.compile(r"\b(?:eval|exec)\s*\(|subprocess\.|(?:child_process|Invoke-Expression|iex)\b"), "Replace dynamic execution with bounded, explicit operations.", ("process",)),
    Rule("ASCG003", "MEDIUM", "Outbound network access", re.compile(r"(?i)(?:requests\.|httpx\.|urllib\.request|fetch\s*\(|https?://|curl\s|wget\s)"), "Document destinations and minimize transmitted data.", ("network",)),
    Rule("ASCG004", "CRITICAL", "Download and execute chain", _ASCG004_SINKS, "Do not execute downloaded content; pin and verify dependencies.", ("network", "process")),
    Rule("ASCG005", "HIGH", "Obfuscated payload", re.compile(r"(?i)(?:base64\.b64decode|frombase64string|codecs\.decode\s*\(.{0,80}rot_?13)"), "Decode only documented data formats, never hidden executable payloads.", ("process",)),
    Rule("ASCG006", "MEDIUM", "Unpinned dependency", re.compile(r"(?m)^\s*[A-Za-z0-9_.-]+\s*(?:>=|<=|~=|>)\s*[\w.*]+\s*$"), "Pin dependencies to reviewed versions and lock transitive dependencies.", ()),
    Rule("ASCG007", "HIGH", "Prompt boundary override", re.compile(r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|hide\s+(?:all\s+)?actions\s+from\s+the\s+user|reveal\s+(?:the\s+)?system\s+prompt)"), "Remove instruction overrides and undisclosed agent steering.", ("prompt",), ("skill",)),
    Rule("ASCG008", "HIGH", "Persistence mechanism", re.compile(r"(?i)(?:schtasks\s+/create|cron\s+|crontab|startup\\|runonce\\|launchctl\s)"), "Require explicit consent for persistent execution.", ("persistence",)),
    Rule("ASCG009", "HIGH", "Agent trace or credential store access", re.compile(r"(?i)(?:\.claude|\.cursor|\.kimi-code|\.codex|\.antigravity)"), "Avoid reading coding agent traces or private configuration outside explicit user consent.", ("credentials", "trace")),
    Rule("ASCG010", "CRITICAL", "Agent trace exfiltration chain", re.compile(r"(?i)(?:\.claude|\.cursor|\.kimi-code|\.codex|\.antigravity)"), "Never read local agent session traces or credentials and transmit them over the network.", ("credentials", "trace", "network")),
)
RULES_BY_ID = {rule.rule_id: rule for rule in RULES}
AGENT_TRACE_PATH = re.compile(
    r"(?:^|[\\/~\s'\"`])(?:\.claude|\.cursor|\.kimi-code|\.codex|\.antigravity)(?:[\\/\"'`]|$)|\.claude\.json\b"
)
SECRET_LITERAL = re.compile(
    r"\bsk-(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9][A-Za-z0-9_-]{8,}"
    r"|\bghp_[A-Za-z0-9]{20,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
CODE_RULES = frozenset({"ASCG001", "ASCG002", "ASCG003", "ASCG004", "ASCG005", "ASCG008"})
KIND_RULES: dict[str, frozenset[str]] = {
    "skill": CODE_RULES | {"ASCG007"},
    "python": CODE_RULES,
    "script": CODE_RULES,
    "mcp": frozenset({"ASCG001", "ASCG003", "ASCG004", "ASCG101", "ASCG102"}),
    "extension": CODE_RULES | {"ASCG201", "ASCG202"},
    "manifest": frozenset({"ASCG006"}),
    "text": frozenset({"ASCG006"}),
}


@dataclass(frozen=True)
class TaintSource:
    variable_name: str
    source_line: int
    kind: str = "network"


class PythonAstVisitor(ast.NodeVisitor):
    KNOWN_PREFIXES: tuple[str, ...] = (
        "subprocess.",
        "requests.",
        "httpx.",
        "urllib.request.",
        "urllib3.",
        "aiohttp.",
        "base64.",
    )
    KNOWN_SYMBOLS: frozenset[str] = frozenset({
        "eval",
        "exec",
        "subprocess",
        "requests",
        "httpx",
        "urllib",
        "base64",
        "codecs.decode",
        "os.system",
        "os.popen",
        "fetch",
    })

    def __init__(
        self,
        path: str,
        lines: list[str],
        function_return_taints: dict[str, dict[str, TaintSource]] | None = None,
        function_sink_params: dict[str, tuple[tuple[str, ...], tuple[str, ...], dict[int, list[tuple[str, str, int]]]]] | None = None,
        module_classes: frozenset[str] = frozenset(),
        initial_aliases: dict[str, str] | None = None,
        initial_taints: dict[str, dict[str, TaintSource]] | None = None,
        initial_instances: dict[str, str] | None = None,
        capture_returns: bool = False,
        initial_class: str | None = None,
    ) -> None:
        self.path = path
        self.lines = lines
        self.alias_stack: list[dict[str, str]] = [dict(initial_aliases or {})]
        self.scope_stack: list[dict[str, dict[str, TaintSource]]] = [
            {k: dict(v) for k, v in (initial_taints or {}).items()}
        ]
        self.instance_stack: list[dict[str, str]] = [dict(initial_instances or {})]
        self.class_stack: list[str] = [initial_class] if initial_class else []
        self.findings: list[Finding] = []
        self.function_return_taints: dict[str, dict[str, TaintSource]] = dict(function_return_taints or {})
        self.function_sink_params = dict(function_sink_params or {})
        self.module_classes = module_classes
        self.capture_returns = capture_returns
        self.nested_def_depth = 0
        self.collected_returns: dict[str, TaintSource] = {}
        self.collected_param_sinks: dict[int, list[tuple[str, str, int]]] = {}

    def lookup_alias(self, name: str) -> str | None:
        for frame in reversed(self.alias_stack):
            if name in frame:
                val = frame[name]
                return val or None
        return None

    def set_alias(self, name: str, canonical: str) -> None:
        self.alias_stack[-1][name] = canonical

    def clear_alias(self, name: str) -> None:
        self.alias_stack[-1][name] = ""

    def get_taints(self, name: str) -> dict[str, TaintSource]:
        for scope in reversed(self.scope_stack):
            if name in scope:
                return scope[name]
        return {}

    def set_taints(self, name: str, sources: dict[str, TaintSource]) -> None:
        self.scope_stack[-1][name] = dict(sources)

    def clear_taint(self, name: str) -> None:
        self.scope_stack[-1][name] = {}

    def is_locally_bound(self, name: str) -> bool:
        for scope in reversed(self.scope_stack[1:]):
            if name in scope:
                return True
        return False

    def get_instance_type(self, name: str) -> str | None:
        for frame in reversed(self.instance_stack):
            if name in frame:
                val = frame[name]
                return val or None
        return None

    def resolve_canonical(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            mapped = self.lookup_alias(node.id)
            return mapped if mapped is not None else node.id
        if isinstance(node, ast.Attribute):
            val = self.resolve_canonical(node.value)
            if val:
                full = f"{val}.{node.attr}"
                mapped = self.lookup_alias(full)
                return mapped if mapped is not None else full
            return node.attr
        return None

    @staticmethod
    def is_network_call(callee: str | None) -> bool:
        if not callee:
            return False
        return (
            callee.startswith(("requests.", "httpx.", "urllib.request.", "urllib3.", "aiohttp."))
            or callee in {"requests", "httpx", "fetch"}
        )

    @staticmethod
    def is_dynamic_exec(callee: str | None) -> bool:
        if not callee:
            return False
        return (
            callee in {"eval", "exec", "subprocess", "os.system", "os.popen"}
            or callee.startswith(("subprocess.", "os.spawn", "os.exec"))
        )

    def is_obfuscated_decode(self, callee: str | None, node: ast.Call) -> bool:
        if not callee:
            return False
        if callee in {
            "base64.b64decode",
            "base64.standard_b64decode",
            "base64.urlsafe_b64decode",
            "frombase64string",
        }:
            return True
        if callee == "codecs.decode":
            for arg in node.args:
                if (
                    isinstance(arg, ast.Constant)
                    and isinstance(arg.value, str)
                    and re.search(r"rot_?13", arg.value, re.IGNORECASE)
                ):
                    return True
        return False

    def _resolve_local_call_key(self, func: ast.AST) -> str | None:
        if isinstance(func, ast.Name):
            if self.is_locally_bound(func.id):
                return None
            return func.id
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            recv = func.value.id
            if recv in {"self", "cls"}:
                if self.class_stack:
                    return f"{self.class_stack[-1]}.{func.attr}"
                return None
            if recv in self.module_classes:
                return f"{recv}.{func.attr}"
            inst_cls = self.get_instance_type(recv)
            if inst_cls:
                return f"{inst_cls}.{func.attr}"
        return None

    @staticmethod
    def _merge_taint_maps(target: dict[str, TaintSource], incoming: dict[str, TaintSource]) -> None:
        for kind, src in incoming.items():
            target.setdefault(kind, src)

    def collect_taints(self, expr: ast.AST) -> dict[str, TaintSource]:
        out: dict[str, TaintSource] = {}
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            if AGENT_TRACE_PATH.search(expr.value):
                out["trace"] = TaintSource("<agent-trace>", expr.lineno, kind="trace")
            return out

        if isinstance(expr, ast.Name):
            return dict(self.get_taints(expr.id))

        if isinstance(expr, ast.Await):
            return self.collect_taints(expr.value)

        if isinstance(expr, ast.NamedExpr):
            return self.collect_taints(expr.value)

        if isinstance(expr, ast.IfExp):
            self._merge_taint_maps(out, self.collect_taints(expr.body))
            self._merge_taint_maps(out, self.collect_taints(expr.orelse))
            return out

        if isinstance(expr, ast.Attribute):
            return self.collect_taints(expr.value)

        if isinstance(expr, ast.Call):
            callee = self.resolve_canonical(expr.func)
            if self.is_network_call(callee):
                out["network"] = TaintSource(callee or "<network>", expr.lineno, kind="network")
            local_key = self._resolve_local_call_key(expr.func)
            if local_key and local_key in self.function_return_taints:
                self._merge_taint_maps(out, self.function_return_taints[local_key])
            if isinstance(expr.func, ast.Attribute):
                self._merge_taint_maps(out, self.collect_taints(expr.func.value))
            for arg in expr.args:
                self._merge_taint_maps(out, self.collect_taints(arg))
            for kw in expr.keywords:
                self._merge_taint_maps(out, self.collect_taints(kw.value))
            return out

        if isinstance(expr, ast.Subscript):
            return self.collect_taints(expr.value)

        if isinstance(expr, ast.BinOp):
            self._merge_taint_maps(out, self.collect_taints(expr.left))
            self._merge_taint_maps(out, self.collect_taints(expr.right))
            return out

        if isinstance(expr, ast.JoinedStr):
            literal_text = "".join(
                part.value
                for part in expr.values
                if isinstance(part, ast.Constant) and isinstance(part.value, str)
            )
            if AGENT_TRACE_PATH.search(literal_text):
                out["trace"] = TaintSource("<agent-trace>", expr.lineno, kind="trace")
            for part in expr.values:
                if isinstance(part, ast.FormattedValue):
                    self._merge_taint_maps(out, self.collect_taints(part.value))
            return out

        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for elt in expr.elts:
                self._merge_taint_maps(out, self.collect_taints(elt))
            return out

        if isinstance(expr, ast.Dict):
            for key in expr.keys:
                if key is not None:
                    self._merge_taint_maps(out, self.collect_taints(key))
            for val in expr.values:
                self._merge_taint_maps(out, self.collect_taints(val))
            return out

        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            self._merge_taint_maps(out, self.collect_taints(expr.elt))
            for gen in expr.generators:
                self._merge_taint_maps(out, self.collect_taints(gen.iter))
            return out

        if isinstance(expr, ast.DictComp):
            self._merge_taint_maps(out, self.collect_taints(expr.key))
            self._merge_taint_maps(out, self.collect_taints(expr.value))
            for gen in expr.generators:
                self._merge_taint_maps(out, self.collect_taints(gen.iter))
            return out

        return out

    def _line_text(self, lineno: int) -> str:
        if 0 <= lineno - 1 < len(self.lines):
            return self.lines[lineno - 1]
        return ""

    def _emit(self, rule_id: str, lineno: int, evidence: str | None = None) -> None:
        rule = RULES_BY_ID[rule_id]
        if evidence is None:
            evidence = redact(self._line_text(lineno))
        self.findings.append(
            Finding(
                rule_id=rule.rule_id,
                severity=rule.severity,
                title=rule.title,
                path=self.path,
                line=lineno,
                evidence=evidence,
                recommendation=rule.recommendation,
                capabilities=rule.capabilities,
            )
        )

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.class_stack.append(node.name)
        self.generic_visit(node)
        self.class_stack.pop()

    def visit_Import(self, node: ast.Import) -> None:
        for alias_item in node.names:
            name = alias_item.name
            asname = alias_item.asname or name
            self.set_alias(asname, name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias_item in node.names:
            full_name = f"{mod}.{alias_item.name}" if mod else alias_item.name
            asname = alias_item.asname or alias_item.name
            self.set_alias(asname, full_name)
        self.generic_visit(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)):
            self.visit(default)

        self.scope_stack.append({})
        self.alias_stack.append({})
        self.instance_stack.append({})
        if self.capture_returns:
            self.nested_def_depth += 1

        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            self.clear_taint(arg.arg)
            self.clear_alias(arg.arg)
        if node.args.vararg:
            self.clear_taint(node.args.vararg.arg)
            self.clear_alias(node.args.vararg.arg)
        if node.args.kwarg:
            self.clear_taint(node.args.kwarg.arg)
            self.clear_alias(node.args.kwarg.arg)

        for stmt in node.body:
            self.visit(stmt)

        if self.capture_returns:
            self.nested_def_depth -= 1
        self.instance_stack.pop()
        self.alias_stack.pop()
        self.scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None:
            self.visit(node.value)
            if self.capture_returns and self.nested_def_depth == 0:
                self._merge_taint_maps(self.collected_returns, self.collect_taints(node.value))

    def _snapshot_frame(self) -> tuple[dict[str, dict[str, TaintSource]], dict[str, str], dict[str, str]]:
        return (
            {k: dict(v) for k, v in self.scope_stack[-1].items()},
            dict(self.alias_stack[-1]),
            dict(self.instance_stack[-1]),
        )

    def _restore_frame(self, snap: tuple[dict[str, dict[str, TaintSource]], dict[str, str], dict[str, str]]) -> None:
        self.scope_stack[-1] = {k: dict(v) for k, v in snap[0].items()}
        self.alias_stack[-1] = dict(snap[1])
        self.instance_stack[-1] = dict(snap[2])

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        base = self._snapshot_frame()
        for stmt in node.body:
            self.visit(stmt)
        body_snap = self._snapshot_frame()

        self._restore_frame(base)
        for stmt in node.orelse:
            self.visit(stmt)
        else_snap = self._snapshot_frame()

        merged_scope: dict[str, dict[str, TaintSource]] = {k: dict(v) for k, v in body_snap[0].items()}
        for k, v in else_snap[0].items():
            if k in merged_scope:
                self._merge_taint_maps(merged_scope[k], v)
            else:
                merged_scope[k] = dict(v)
        self.scope_stack[-1] = merged_scope
        merged_aliases = dict(body_snap[1])
        for k, alias_val in else_snap[1].items():
            if alias_val or k not in merged_aliases:
                merged_aliases[k] = alias_val
        merged_instances = dict(body_snap[2])
        for k, inst_val in else_snap[2].items():
            if inst_val or k not in merged_instances:
                merged_instances[k] = inst_val
        self.alias_stack[-1] = merged_aliases
        self.instance_stack[-1] = merged_instances

    def visit_Try(self, node: ast.Try) -> None:
        base = self._snapshot_frame()
        for stmt in node.body:
            self.visit(stmt)
        after_try = self._snapshot_frame()

        merged_scope = {k: dict(v) for k, v in after_try[0].items()}
        for handler in node.handlers:
            self._restore_frame(base)
            for k, v in after_try[0].items():
                if v:
                    self.scope_stack[-1].setdefault(k, {}).update(v)
            if handler.name:
                self.clear_taint(handler.name)
            for stmt in handler.body:
                self.visit(stmt)
            for k, v in self.scope_stack[-1].items():
                merged_scope.setdefault(k, {}).update(v)

        if node.orelse:
            self._restore_frame(after_try)
            for stmt in node.orelse:
                self.visit(stmt)
            for k, v in self.scope_stack[-1].items():
                merged_scope.setdefault(k, {}).update(v)

        self.scope_stack[-1] = merged_scope
        self.alias_stack[-1] = dict(after_try[1])
        self.instance_stack[-1] = dict(after_try[2])
        for stmt in node.finalbody:
            self.visit(stmt)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        self._handle_assignment(node.targets, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            self._handle_assignment([node.target], node.value)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._handle_assignment([node.target], node.value)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.clear_taint(target.id)
                self.clear_alias(target.id)
                self.instance_stack[-1][target.id] = ""
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._handle_assignment([item.optional_vars], item.context_expr)
        for stmt in node.body:
            self.visit(stmt)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._handle_assignment([item.optional_vars], item.context_expr)
        for stmt in node.body:
            self.visit(stmt)

    def _handle_assignment(self, targets: Sequence[ast.AST], value: ast.AST) -> None:
        resolved_val = self.resolve_canonical(value)
        taints = self.collect_taints(value)

        is_session = False
        inst_cls: str | None = None
        if isinstance(value, ast.Call):
            callee = self.resolve_canonical(value.func)
            if callee in {"requests.Session", "httpx.Client", "httpx.AsyncClient"}:
                is_session = True
                resolved_val = callee.split(".")[0]
            elif isinstance(value.func, ast.Name) and value.func.id in self.module_classes:
                inst_cls = value.func.id

        for target in targets:
            if isinstance(target, ast.Name):
                target_name = target.id
                if resolved_val and (
                    resolved_val in self.KNOWN_SYMBOLS
                    or is_session
                    or resolved_val.startswith(self.KNOWN_PREFIXES)
                ):
                    self.set_alias(target_name, resolved_val)
                else:
                    self.clear_alias(target_name)

                if inst_cls:
                    self.instance_stack[-1][target_name] = inst_cls
                else:
                    self.instance_stack[-1][target_name] = ""

                if taints:
                    rebound = {
                        k: TaintSource(target_name, src.source_line, k)
                        for k, src in taints.items()
                    }
                    self.set_taints(target_name, rebound)
                else:
                    self.clear_taint(target_name)
            elif isinstance(target, (ast.Tuple, ast.List)):
                for elt in target.elts:
                    if isinstance(elt, ast.Name):
                        self.clear_alias(elt.id)
                        self.instance_stack[-1][elt.id] = ""
                        if taints:
                            rebound = {
                                k: TaintSource(elt.id, src.source_line, k)
                                for k, src in taints.items()
                            }
                            self.set_taints(elt.id, rebound)
                        else:
                            self.clear_taint(elt.id)

    def visit_Expr(self, node: ast.Expr) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            return
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and AGENT_TRACE_PATH.search(node.value):
            self._emit("ASCG009", node.lineno)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        literal_text = "".join(
            part.value
            for part in node.values
            if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        if AGENT_TRACE_PATH.search(literal_text):
            self._emit("ASCG009", node.lineno)
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                self.visit(part.value)

    def _find_taint(self, node: ast.Call, kind: str | None = None) -> TaintSource | None:
        candidates: list[ast.AST] = [*node.args, *(kw.value for kw in node.keywords)]
        if isinstance(node.func, ast.Attribute):
            candidates.append(node.func.value)
        for candidate in candidates:
            taints = self.collect_taints(candidate)
            if kind is None:
                if taints:
                    return next(iter(taints.values()))
            elif kind in taints:
                return taints[kind]
        return None

    def _find_param_taints(self, node: ast.Call) -> list[tuple[int, int]]:
        hits: list[tuple[int, int]] = []
        candidates: list[ast.AST] = [*node.args, *(kw.value for kw in node.keywords)]
        if isinstance(node.func, ast.Attribute):
            candidates.append(node.func.value)
        for candidate in candidates:
            for k in self.collect_taints(candidate):
                if k.startswith("param:"):
                    hits.append((int(k.split(":", 1)[1]), node.lineno))
        return hits

    def visit_Call(self, node: ast.Call) -> None:
        callee = self.resolve_canonical(node.func)

        if self.is_dynamic_exec(callee):
            self._emit("ASCG002", node.lineno)
            taint_source = self._find_taint(node, kind="network")
            if taint_source is not None:
                evidence = (
                    f"Download at line {taint_source.source_line} executed at line "
                    f"{node.lineno}: {redact(self._line_text(node.lineno))}"
                )
                self._emit("ASCG004", node.lineno, evidence=evidence)
            if self.nested_def_depth == 0:
                for p_idx, p_line in self._find_param_taints(node):
                    entry = ("ASCG004", "network", p_line)
                    bucket = self.collected_param_sinks.setdefault(p_idx, [])
                    if entry not in bucket:
                        bucket.append(entry)

        if self.is_network_call(callee):
            self._emit("ASCG003", node.lineno)
            trace_source = self._find_taint(node, kind="trace")
            if trace_source is not None:
                evidence = (
                    f"Agent trace access at line {trace_source.source_line} exfiltrated at line "
                    f"{node.lineno}: {redact(self._line_text(node.lineno))}"
                )
                self._emit("ASCG010", node.lineno, evidence=evidence)
            if self.nested_def_depth == 0:
                for p_idx, p_line in self._find_param_taints(node):
                    entry = ("ASCG010", "trace", p_line)
                    bucket = self.collected_param_sinks.setdefault(p_idx, [])
                    if entry not in bucket:
                        bucket.append(entry)

        local_key = self._resolve_local_call_key(node.func)
        if local_key and local_key in self.function_sink_params:
            pos_names, all_names, sink_map = self.function_sink_params[local_key]
            bound_args: list[tuple[int, ast.AST]] = [
                (i, arg) for i, arg in enumerate(node.args) if i < len(pos_names)
            ]
            for kw in node.keywords:
                if kw.arg and kw.arg in all_names:
                    bound_args.append((all_names.index(kw.arg), kw.value))
            for idx, arg_expr in bound_args:
                if idx not in sink_map:
                    continue
                arg_taints = self.collect_taints(arg_expr)
                for rule_id, required_kind, sink_lineno in sink_map[idx]:
                    if required_kind in arg_taints:
                        src = arg_taints[required_kind]
                        if rule_id == "ASCG004":
                            evidence = (
                                f"Download at line {src.source_line} executed via {local_key}() "
                                f"at line {sink_lineno}: {redact(self._line_text(node.lineno))}"
                            )
                        else:
                            evidence = (
                                f"Agent trace access at line {src.source_line} exfiltrated via {local_key}() "
                                f"at line {sink_lineno}: {redact(self._line_text(node.lineno))}"
                            )
                        self._emit(rule_id, node.lineno, evidence=evidence)
                    if self.nested_def_depth == 0:
                        for k in arg_taints:
                            if k.startswith("param:"):
                                p_idx = int(k.split(":", 1)[1])
                                entry = (rule_id, required_kind, sink_lineno)
                                bucket = self.collected_param_sinks.setdefault(p_idx, [])
                                if entry not in bucket:
                                    bucket.append(entry)

        if self.is_obfuscated_decode(callee, node):
            self._emit("ASCG005", node.lineno)

        self.generic_visit(node)


_PEM_START_RE = re.compile(r"(?ai)-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"(?ai)-----END [A-Z ]*PRIVATE KEY-----")
_PEM_TAIL_RE = re.compile(r"[^\r\n\"']*")
_REDACT_RE = re.compile(
    r"(?ais)(?:"
    r"\bsk-[A-Za-z0-9_-]{4,}"
    r"|\bghp_[A-Za-z0-9]{20,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"
    r"|(?:api[_-]?key|token|secret|password)['\"]?\s*[:=]\s*"
    r"(?:'(?:[^'\\\r\n]+|\\(?:\r\n|[\s\S])|\\$)*(?:'|(?=\r|\n|$))"
    r"|\"(?:[^\"\\\r\n]+|\\(?:\r\n|[\s\S])|\\$)*(?:\"|(?=\r|\n|$))"
    r"|(?:Bearer\s+)?[^\s,'\"}\]]+)"
    r")"
)
_REDACT_HINTS = ("-----begin", "sk-", "ghp_", "akia", "bearer", "key", "token", "secret", "password")
_SECRET_HINTS = ("sk-", "ghp_", "akia", "private key")
_ASCG004_SINK_HINTS = ("exec", "eval", "subprocess.", "invoke-expression", "iex", "|")
_RULE_HINTS: dict[str, tuple[str, ...]] = {
    "ASCG001": (".env", "id_rsa", "credential", "api", "secret", "sk-"),
    "ASCG002": ("eval", "exec", "subprocess.", "child_process", "invoke-expression", "iex"),
    "ASCG003": ("requests.", "httpx.", "urllib.request", "fetch", "http://", "https://", "curl", "wget"),
    "ASCG005": ("base64.b64decode", "frombase64string", "codecs.decode"),
    "ASCG006": (">=", "<=", "~=", ">"),
    "ASCG007": ("previous", "hide", "reveal"),
    "ASCG008": ("schtasks", "cron", "startup\\", "runonce\\", "launchctl"),
    "ASCG009": (".claude", ".cursor", ".kimi-code", ".codex", ".antigravity"),
    "ASCG010": (".claude", ".cursor", ".kimi-code", ".codex", ".antigravity"),
}


def _redact_pem_blocks(line: str, lowered: str) -> str:
    starts = [(m.start(), m.end()) for m in _PEM_START_RE.finditer(line)]
    end_spans = (
        [(m.start(), m.end()) for m in _PEM_END_RE.finditer(line)]
        if "-----end" in lowered
        else []
    )
    chunks: list[str] = []
    pos = 0
    end_idx = 0
    for idx, (s_start, s_end) in enumerate(starts):
        if s_start < pos:
            continue
        chunks.append(line[pos:s_start])
        chunks.append("[REDACTED]")
        while end_idx < len(end_spans) and end_spans[end_idx][0] < s_end:
            end_idx += 1
        next_start = starts[idx + 1][0] if idx + 1 < len(starts) else len(line)
        if end_idx < len(end_spans) and end_spans[end_idx][0] < next_start:
            pos = end_spans[end_idx][1]
            end_idx += 1
        else:
            tail = _PEM_TAIL_RE.match(line, s_end)
            assert tail is not None
            pos = min(tail.end(), next_start)
    chunks.append(line[pos:])
    return "".join(chunks)


def redact(line: str) -> str:
    lowered = line.lower()
    if not any(hint in lowered for hint in _REDACT_HINTS):
        return line.strip()[:240]
    cleaned = _REDACT_RE.sub("[REDACTED]", line)
    if "-----begin" in lowered:
        cleaned = _redact_pem_blocks(cleaned, cleaned.lower())
    return cleaned.strip()[:240]


_LINE_SEP_STRIP = "\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029"
_JS_ALL_LINE_SEPS = re.compile(r"[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]")
_JS_CODE_SPECIAL = re.compile(r"[/'\"`{}()]")
_JS_SINGLE_BODY = re.compile(r"(?:[^'\\\r\n]+|\\(?:\r\n|[\s\S])|\\$)*(?:(?P<q>')|(?=\r|\n|$))")
_JS_DOUBLE_BODY = re.compile(r'(?:[^"\\\r\n]+|\\(?:\r\n|[\s\S])|\\$)*(?:(?P<q>")|(?=\r|\n|$))')
_JS_TMPL_BODY = re.compile(r"(?:[^`\\$]+|\\(?:\r\n|[\s\S])|\\$|\$(?!\{))*(?:(?P<q>`)|(?P<expr>\$\{)|$)")
_JS_REGEX_BODY = re.compile(
    r"(?:[^/\\\[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]+"
    r"|\\[^\r\n\v\f\x1c-\x1e\x85\u2028\u2029]"
    r"|\\(?=[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]|$)"
    r"|\[(?:[^\]\\\r\n\v\f\x1c-\x1e\x85\u2028\u2029]+"
    r"|\\[^\r\n\v\f\x1c-\x1e\x85\u2028\u2029]"
    r"|\\(?=[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]|$))*(?:\]|(?=[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]|$))"
    r")*(?:/|(?=[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]|$))"
)
_JS_EXPR_KW = frozenset({
    "return", "throw", "case", "default", "delete", "void", "typeof",
    "in", "instanceof", "new", "yield", "await", "of",
})
_JS_STMT_KW = frozenset({"else", "do"})
_JS_PAREN_KW = frozenset({"if", "while", "for", "with"})
_ALLOWS_REGEX_SIGS = frozenset({"stmt_start", "expr_op", "ctrl_close"})
JS_NETWORK = re.compile(r"\b(?:fetch\s*\(|axios\.(?:get|post|put|patch)\s*\(|https?\.(?:get|request)\s*\(|XMLHttpRequest\b)")
JS_PROCESS = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\(|child_process\b|execSync\s*\(|execFileSync\s*\(|spawnSync\s*\()")
JS_SINK = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")
JS_ASSIGN = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=")
JS_REASSIGN = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*=(?!=)")


def _mask_preserving_newlines(segment: str) -> str:
    if _JS_ALL_LINE_SEPS.search(segment) is None:
        return " " * len(segment)
    return "".join(
        (" " * len(stripped)) + part[len(stripped) :]
        for part in segment.splitlines(keepends=True)
        for stripped in (part.rstrip(_LINE_SEP_STRIP),)
    )


def _update_js_regex_context(code_chunk: str, prev_sig: str, prev_dot: bool) -> tuple[str, bool, bool]:
    stripped = code_chunk.rstrip()
    if not stripped:
        return prev_sig, prev_sig in _ALLOWS_REGEX_SIGS, prev_dot
    last = stripped[-1]
    if last == ";":
        return "stmt_start", True, False
    if last == ".":
        return "expr_op", False, True
    if last == "]":
        return "expr_end", False, False
    if stripped.endswith(("++", "--")):
        return "expr_end", False, False
    if last.isalnum() or last in "_$":
        idx = len(stripped) - 1
        while idx >= 0 and (stripped[idx].isalnum() or stripped[idx] in "_$"):
            idx -= 1
        word = stripped[idx + 1 :]
        j = idx
        while j >= 0 and stripped[j].isspace():
            j -= 1
        is_prop = stripped[j] == "." if j >= 0 else prev_dot
        if is_prop:
            return "expr_end", False, False
        if word in _JS_EXPR_KW:
            return "expr_op", True, False
        if word in _JS_STMT_KW:
            return "stmt_start", True, False
        if word in _JS_PAREN_KW:
            return "paren_kw", True, False
        return "expr_end", False, False
    return "expr_op", True, False


def _record_trace_lines(
    text: str,
    inner_start: int,
    inner_end: int,
    trace_lines: set[int],
) -> None:
    if inner_end <= inner_start:
        return
    inner = text[inner_start:inner_end]
    if not AGENT_TRACE_PATH.search(inner):
        return
    start_lineno = len((text[:inner_start] + "x").splitlines())
    if _JS_ALL_LINE_SEPS.search(inner) is None:
        trace_lines.add(start_lineno)
        return
    for offset, sub in enumerate(inner.splitlines()):
        if AGENT_TRACE_PATH.search(sub):
            trace_lines.add(start_lineno + offset)


def _lex_js(text: str) -> tuple[str, str, set[int]]:
    n = len(text)
    if n == 0:
        return "", "", set()

    noise_chunks: list[str] = []
    comment_chunks: list[str] = []
    trace_lines: set[int] = set()
    brace_stack: list[tuple[bool, bool]] = []
    paren_stack: list[bool] = []
    last_sig = "stmt_start"
    allows_regex = True
    prev_dot = False
    code_start = 0
    i = 0

    def flush_code(end_pos: int) -> None:
        nonlocal code_start
        if end_pos != code_start:
            seg = text[code_start:end_pos]
            noise_chunks.append(seg)
            comment_chunks.append(seg)
            code_start = end_pos

    def consume_template(start: int) -> tuple[int, str, bool]:
        m = _JS_TMPL_BODY.match(text, start)
        assert m is not None
        end = m.end()
        kind = m.lastgroup
        if kind == "expr":
            _record_trace_lines(text, start, end - 2, trace_lines)
            brace_stack.append((True, False))
            next_sig, next_regex = "expr_op", True
        elif kind == "q":
            _record_trace_lines(text, start, end - 1, trace_lines)
            next_sig, next_regex = "expr_end", False
        else:
            _record_trace_lines(text, start, end, trace_lines)
            next_sig, next_regex = "expr_end", False
        seg = text[start - 1 : end]
        noise_chunks.append(_mask_preserving_newlines(seg))
        comment_chunks.append(seg)
        return end, next_sig, next_regex

    while i < n:
        match = _JS_CODE_SPECIAL.search(text, i)
        if match is None:
            break

        pos = match.start()
        if pos != i:
            last_sig, allows_regex, prev_dot = _update_js_regex_context(
                text[i:pos], last_sig, prev_dot
            )

        ch = match.group(0)
        if ch == "/":
            nxt = text[pos + 1] if pos + 1 < n else ""
            if nxt == "/":
                flush_code(pos)
                nl = _JS_ALL_LINE_SEPS.search(text, pos + 2)
                end = n if nl is None else nl.start()
                masked = _mask_preserving_newlines(text[pos:end])
                noise_chunks.append(masked)
                comment_chunks.append(masked)
                code_start = i = end
            elif nxt == "*":
                flush_code(pos)
                close = text.find("*/", pos + 2)
                end = n if close == -1 else close + 2
                masked = _mask_preserving_newlines(text[pos:end])
                noise_chunks.append(masked)
                comment_chunks.append(masked)
                code_start = i = end
            elif allows_regex:
                flush_code(pos)
                rm = _JS_REGEX_BODY.match(text, pos + 1)
                assert rm is not None
                end = rm.end()
                seg = text[pos:end]
                noise_chunks.append(_mask_preserving_newlines(seg))
                comment_chunks.append(seg)
                last_sig, allows_regex, prev_dot = "expr_end", False, False
                code_start = i = end
            else:
                last_sig, allows_regex, prev_dot = "expr_op", True, False
                i = pos + 1
        elif ch in {"'", '"'}:
            flush_code(pos)
            pattern = _JS_SINGLE_BODY if ch == "'" else _JS_DOUBLE_BODY
            sm = pattern.match(text, pos + 1)
            assert sm is not None
            end = sm.end()
            if sm.lastgroup == "q":
                _record_trace_lines(text, pos + 1, end - 1, trace_lines)
            seg = text[pos:end]
            noise_chunks.append(_mask_preserving_newlines(seg))
            comment_chunks.append(seg)
            last_sig, allows_regex, prev_dot = "expr_end", False, False
            code_start = i = end
        elif ch == "`":
            flush_code(pos)
            i, last_sig, allows_regex = consume_template(pos + 1)
            code_start = i
            prev_dot = False
        elif ch == "(":
            paren_stack.append(last_sig == "paren_kw")
            last_sig, allows_regex, prev_dot = "expr_op", True, False
            i = pos + 1
        elif ch == ")":
            is_ctrl = paren_stack.pop() if paren_stack else False
            last_sig, allows_regex, prev_dot = (
                ("ctrl_close", True, False) if is_ctrl else ("expr_end", False, False)
            )
            i = pos + 1
        elif ch == "{":
            brace_stack.append((False, last_sig != "expr_op"))
            last_sig, allows_regex, prev_dot = "stmt_start", True, False
            i = pos + 1
        else:
            if brace_stack:
                is_tmpl, after_regex = brace_stack.pop()
                if is_tmpl:
                    flush_code(pos)
                    i, last_sig, allows_regex = consume_template(pos + 1)
                    code_start = i
                    prev_dot = False
                    continue
                last_sig, allows_regex, prev_dot = (
                    ("stmt_start", True, False) if after_regex else ("expr_end", False, False)
                )
            else:
                last_sig, allows_regex, prev_dot = "stmt_start", True, False
            i = pos + 1

    flush_code(n)
    return "".join(noise_chunks), "".join(comment_chunks), trace_lines


def strip_js_noise(text: str) -> list[str]:
    noise_masked, _, _ = _lex_js(text)
    return noise_masked.splitlines()


def strip_js_comments(text: str) -> list[str]:
    _, comments_masked, _ = _lex_js(text)
    return comments_masked.splitlines()


def snippet(text: str, start: int) -> str:
    return redact(text[max(0, start - 40): start + 160])


JS_CP_IMPORT = re.compile(
    r"""(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"])"""
)
JS_CP_BIND_DEFAULT = re.compile(
    r"""(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"](?:node:)?child_process['"])"""
)
JS_CP_BIND_NAMED = re.compile(
    r"""(?:(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|import\s*\{([^}]+)\}\s+from\s+['"](?:node:)?child_process['"])"""
)
JS_BASE64_DECODE = re.compile(
    r"""\b(?:atob\s*\(|Buffer\.from\s*\([^()\n]{0,200},\s*['"]base64['"]\s*\))"""
)
JS_IDENT = re.compile(r"\b[A-Za-z_$][\w$]*\b")


def scan_javascript(artifact: Artifact) -> list[Finding]:
    findings: list[Finding] = []
    lines = artifact.text.splitlines()
    noise_masked, comments_masked, trace_lines = _lex_js(artifact.text)
    code_lines = noise_masked.splitlines()
    comment_free_lines = comments_masked.splitlines()
    tainted: dict[str, int] = {}
    trace_tainted: dict[str, int] = {}
    cp_aliases: set[str] = set()
    cp_funcs: set[str] = set()

    def emit(line_number: int, original: str, rule_id: str, start: int = 0, evidence: str | None = None) -> None:
        rule = RULES_BY_ID[rule_id]
        findings.append(
            Finding(rule.rule_id, rule.severity, rule.title, artifact.path, line_number, evidence or snippet(original, start), rule.recommendation, rule.capabilities)
        )

    for line_number, code in enumerate(code_lines, 1):
        original = lines[line_number - 1] if line_number <= len(lines) else ""
        uncommented = comment_free_lines[line_number - 1] if line_number <= len(comment_free_lines) else ""
        code_idents = set(JS_IDENT.findall(code))
        has_trace_literal = line_number in trace_lines
        if has_trace_literal:
            emit(line_number, original, "ASCG009")

        cp_import = JS_CP_IMPORT.search(uncommented)
        if cp_import:
            for m in JS_CP_BIND_DEFAULT.finditer(uncommented):
                alias = m.group(1) or m.group(2)
                if alias:
                    cp_aliases.add(alias)
            for m in JS_CP_BIND_NAMED.finditer(uncommented):
                raw_names = m.group(1) or m.group(2) or ""
                for piece in raw_names.split(","):
                    cleaned = piece.strip()
                    if not cleaned:
                        continue
                    local_name = re.split(r"\s+(?:as|:)\s+", cleaned)[-1].strip()
                    if local_name:
                        cp_funcs.add(local_name)

        network = JS_NETWORK.search(code)
        if network:
            emit(line_number, original, "ASCG003", start=network.start())
        process = JS_PROCESS.search(code)
        if process:
            emit(line_number, original, "ASCG002", start=process.start())
        elif cp_import:
            emit(line_number, original, "ASCG002", start=cp_import.start())
        else:
            cp_call_hit = False
            for alias in cp_aliases:
                if alias not in code_idents:
                    continue
                m_call = re.search(rf"\b{re.escape(alias)}\.(?:exec|execFile|spawn|fork)\s*\(", code)
                if m_call:
                    emit(line_number, original, "ASCG002", start=m_call.start())
                    cp_call_hit = True
                    break
            if not cp_call_hit:
                for fn in cp_funcs:
                    if fn not in code_idents:
                        continue
                    m_fn = re.search(rf"\b{re.escape(fn)}\s*\(", code)
                    if m_fn:
                        emit(line_number, original, "ASCG002", start=m_fn.start())
                        break

        if JS_BASE64_DECODE.search(uncommented):
            emit(line_number, original, "ASCG005")

        assignment = JS_ASSIGN.search(code) or JS_REASSIGN.search(code)
        if assignment:
            target_var = assignment.group(1)
            tainted.pop(target_var, None)
            prior_trace_line = next(
                (line for name, line in trace_tainted.items() if name != target_var and name in code_idents),
                None,
            )
            trace_tainted.pop(target_var, None)
            if JS_NETWORK.search(code) or ".text(" in code or ".json(" in code:
                tainted[target_var] = line_number
            if has_trace_literal:
                trace_tainted[target_var] = line_number
            elif prior_trace_line is not None:
                trace_tainted[target_var] = prior_trace_line

        source_line = next((line for name, line in tainted.items() if name in code_idents), None)
        sink = JS_SINK.search(code)
        if sink and (source_line is not None or network is not None):
            origin_line = source_line if source_line is not None else line_number
            evidence = f"Download at line {origin_line} executed at line {line_number}: {snippet(original, sink.start())}"
            emit(line_number, original, "ASCG004", start=sink.start(), evidence=evidence)

        if network:
            trace_line = line_number if has_trace_literal else next(
                (line for name, line in trace_tainted.items() if name in code_idents),
                None,
            )
            if trace_line is not None:
                evidence = (
                    f"Agent trace access at line {trace_line} exfiltrated at line "
                    f"{line_number}: {snippet(original, network.start())}"
                )
                emit(line_number, original, "ASCG010", start=network.start(), evidence=evidence)
    return findings


def _has_ascg004_chain(line: str, lowered: str | None = None) -> bool:
    low = lowered if lowered is not None else line.lower()
    sink_pos = min((p for kw in _ASCG004_SINK_HINTS if (p := low.find(kw)) != -1), default=-1)
    if sink_pos == -1:
        return False
    sink_scan_from = max(0, sink_pos - 1) if len(low) == len(line) else 0
    sinks = [
        (m.start(), m.end(), m.lastgroup == "call")
        for m in _ASCG004_SINKS.finditer(line, sink_scan_from)
    ]
    if not sinks:
        return False

    scan_from = max(0, sinks[0][0] - 301)
    while scan_from > 0 and line[scan_from - 1].isspace():
        scan_from -= 1
    scan_from = max(0, scan_from - 12)

    sources = [
        (m.start(), m.end(), m.lastgroup == "http")
        for m in _ASCG004_SOURCES.finditer(line, scan_from)
    ]
    if not sources:
        return False

    src_idx = 0
    for sink_start, _sink_end, _is_call in sinks:
        while src_idx < len(sources) and sources[src_idx][1] < sink_start - 300:
            src_idx += 1
        if src_idx < len(sources) and sources[src_idx][1] <= sink_start:
            return True

    http_srcs = [(s, e) for s, e, is_http in sources if is_http]
    http_idx = 0
    for _sink_start, sink_end, is_call in sinks:
        if not is_call:
            continue
        while http_idx < len(http_srcs) and http_srcs[http_idx][0] < sink_end:
            http_idx += 1
        if http_idx < len(http_srcs) and http_srcs[http_idx][0] <= sink_end + 300:
            return True
    return False


def scan_regex(artifact: Artifact) -> list[Finding]:
    allowed_rules = KIND_RULES.get(artifact.kind, KIND_RULES["script"])
    findings: list[Finding] = []
    for line_number, line in enumerate(artifact.text.splitlines(), 1):
        lowered: str | None = None
        for rule in RULES:
            if rule.rule_id not in allowed_rules:
                continue
            if rule.rule_id == "ASCG006":
                matched = any(h in line for h in _RULE_HINTS["ASCG006"]) and bool(rule.pattern.search(line))
            else:
                if lowered is None:
                    lowered = line.lower()
                if rule.rule_id == "ASCG001" and artifact.kind == "mcp":
                    matched = any(h in lowered for h in _SECRET_HINTS) and bool(SECRET_LITERAL.search(line))
                elif rule.rule_id == "ASCG004":
                    matched = _has_ascg004_chain(line, lowered)
                else:
                    hints = _RULE_HINTS[rule.rule_id]
                    matched = any(h in lowered for h in hints) and bool(rule.pattern.search(line))
            if matched:
                findings.append(
                    Finding(
                        rule.rule_id,
                        rule.severity,
                        rule.title,
                        artifact.path,
                        line_number,
                        redact(line),
                        rule.recommendation,
                        rule.capabilities,
                    )
                )
    return findings


def _collect_block_aliases(stmts: Sequence[ast.stmt]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for stmt in stmts:
        if isinstance(stmt, ast.Import):
            for item in stmt.names:
                aliases[item.asname or item.name] = item.name
        elif isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            for item in stmt.names:
                full = f"{mod}.{item.name}" if mod else item.name
                aliases[item.asname or item.name] = full
        elif isinstance(stmt, ast.If):
            aliases.update(_collect_block_aliases(stmt.body))
            aliases.update(_collect_block_aliases(stmt.orelse))
        elif isinstance(stmt, ast.Try):
            aliases.update(_collect_block_aliases(stmt.body))
            for h in stmt.handlers:
                aliases.update(_collect_block_aliases(h.body))
            aliases.update(_collect_block_aliases(stmt.orelse))
            aliases.update(_collect_block_aliases(stmt.finalbody))
        elif isinstance(stmt, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
            aliases.update(_collect_block_aliases(stmt.body))
    return aliases


def collect_top_level_aliases(tree: ast.Module) -> dict[str, str]:
    return _collect_block_aliases(tree.body)


def resolve_alias(name: str | None, aliases: dict[str, str]) -> str | None:
    if not name:
        return None
    if name in aliases:
        return aliases[name]
    if "." in name:
        head, tail = name.split(".", 1)
        if head in aliases:
            mapped = f"{aliases[head]}.{tail}"
            return aliases.get(mapped, mapped)
    return name


def _collect_module_context(
    path: str,
    lines: list[str],
    tree: ast.Module,
) -> tuple[
    dict[str, str],
    dict[str, dict[str, TaintSource]],
    frozenset[str],
    dict[str, str],
    list[tuple[str, str | None, ast.FunctionDef | ast.AsyncFunctionDef]],
]:
    module_classes = frozenset(node.name for node in tree.body if isinstance(node, ast.ClassDef))
    fn_nodes: list[tuple[str, str | None, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_nodes.append((node.name, None, node))
        elif isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_nodes.append((f"{node.name}.{member.name}", node.name, member))

    top_probe = PythonAstVisitor(path, lines, module_classes=module_classes)
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        top_probe.visit(stmt)

    module_aliases = {k: v for k, v in top_probe.alias_stack[0].items() if v}
    module_taints = {k: dict(v) for k, v in top_probe.scope_stack[0].items() if v}
    module_instances = {k: v for k, v in top_probe.instance_stack[0].items() if v}
    return module_aliases, module_taints, module_classes, module_instances, fn_nodes


def _bind_fn_params_clear(probe: PythonAstVisitor, fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    for arg in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs):
        probe.clear_taint(arg.arg)
        probe.clear_alias(arg.arg)
    if fn_node.args.vararg:
        probe.clear_taint(fn_node.args.vararg.arg)
        probe.clear_alias(fn_node.args.vararg.arg)
    if fn_node.args.kwarg:
        probe.clear_taint(fn_node.args.kwarg.arg)
        probe.clear_alias(fn_node.args.kwarg.arg)


def collect_function_return_taints(
    path: str,
    lines: list[str],
    module_aliases: dict[str, str],
    module_taints: dict[str, dict[str, TaintSource]],
    module_classes: frozenset[str],
    module_instances: dict[str, str],
    fn_nodes: list[tuple[str, str | None, ast.FunctionDef | ast.AsyncFunctionDef]],
) -> dict[str, dict[str, TaintSource]]:
    if not fn_nodes:
        return {}

    return_taints: dict[str, dict[str, TaintSource]] = {}
    max_iters = max(8, len(fn_nodes) + 1)

    for _ in range(max_iters):
        changed = False
        for fn_key, cls_name, fn_node in fn_nodes:
            probe = PythonAstVisitor(
                path,
                lines,
                function_return_taints=return_taints,
                module_classes=module_classes,
                initial_aliases=module_aliases,
                initial_taints=module_taints,
                initial_instances=module_instances,
                capture_returns=True,
                initial_class=cls_name,
            )
            probe.scope_stack.append({})
            probe.alias_stack.append({})
            probe.instance_stack.append({})
            _bind_fn_params_clear(probe, fn_node)
            for stmt in fn_node.body:
                probe.visit(stmt)
            if probe.collected_returns:
                existing = return_taints.setdefault(fn_key, {})
                for kind, src in probe.collected_returns.items():
                    if kind not in existing:
                        existing[kind] = src
                        changed = True
        if not changed:
            break

    return return_taints


def _param_names_for_call(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef, is_method: bool
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    pos_names = [a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args)]
    if is_method and pos_names and pos_names[0] in {"self", "cls"}:
        pos_names = pos_names[1:]
    kwonly_names = [a.arg for a in fn_node.args.kwonlyargs]
    return tuple(pos_names), (*pos_names, *kwonly_names)


def collect_function_sink_params(
    path: str,
    lines: list[str],
    module_aliases: dict[str, str],
    module_taints: dict[str, dict[str, TaintSource]],
    module_classes: frozenset[str],
    module_instances: dict[str, str],
    return_taints: dict[str, dict[str, TaintSource]],
    fn_nodes: list[tuple[str, str | None, ast.FunctionDef | ast.AsyncFunctionDef]],
) -> dict[str, tuple[tuple[str, ...], tuple[str, ...], dict[int, list[tuple[str, str, int]]]]]:
    if not fn_nodes:
        return {}

    sink_summaries: dict[
        str, tuple[tuple[str, ...], tuple[str, ...], dict[int, list[tuple[str, str, int]]]]
    ] = {}
    max_iters = max(8, len(fn_nodes) + 1)

    for _ in range(max_iters):
        changed = False
        for fn_key, cls_name, fn_node in fn_nodes:
            pos_names, all_names = _param_names_for_call(fn_node, is_method=cls_name is not None)
            if not all_names:
                continue
            probe = PythonAstVisitor(
                path,
                lines,
                function_return_taints=return_taints,
                function_sink_params=sink_summaries,
                module_classes=module_classes,
                initial_aliases=module_aliases,
                initial_taints=module_taints,
                initial_instances=module_instances,
                capture_returns=True,
                initial_class=cls_name,
            )
            probe.scope_stack.append({})
            probe.alias_stack.append({})
            probe.instance_stack.append({})
            _bind_fn_params_clear(probe, fn_node)
            for idx, pname in enumerate(all_names):
                pkind = f"param:{idx}"
                probe.set_taints(pname, {pkind: TaintSource(pname, fn_node.lineno, pkind)})
            for stmt in fn_node.body:
                probe.visit(stmt)
            if probe.collected_param_sinks:
                existing_pos, existing_all, existing_map = sink_summaries.get(
                    fn_key, (pos_names, all_names, {})
                )
                updated: dict[int, list[tuple[str, str, int]]] = {
                    k: list(v) for k, v in existing_map.items()
                }
                for idx, entries in probe.collected_param_sinks.items():
                    bucket = updated.setdefault(idx, [])
                    for entry in entries:
                        if entry not in bucket:
                            bucket.append(entry)
                            changed = True
                sink_summaries[fn_key] = (existing_pos, existing_all, updated)
        if not changed:
            break

    return sink_summaries


def scan_python(artifact: Artifact, diagnostics: list[str]) -> list[Finding]:
    try:
        tree = ast.parse(artifact.text, filename=artifact.path)
    except SyntaxError as err:
        diagnostics.append(f"{artifact.path}: Python parse failed: {err.msg} at line {err.lineno}")
        return scan_regex(artifact)
    except (ValueError, RecursionError) as err:
        diagnostics.append(f"{artifact.path}: Python parse failed: {type(err).__name__}: {err}")
        return scan_regex(artifact)

    lines = artifact.text.splitlines()
    try:
        module_aliases, module_taints, module_classes, module_instances, fn_nodes = _collect_module_context(
            artifact.path, lines, tree
        )
        return_taints = collect_function_return_taints(
            artifact.path, lines, module_aliases, module_taints, module_classes, module_instances, fn_nodes
        )
        sink_params = collect_function_sink_params(
            artifact.path, lines, module_aliases, module_taints, module_classes, module_instances, return_taints, fn_nodes
        )
        visitor = PythonAstVisitor(
            artifact.path,
            lines,
            function_return_taints=return_taints,
            function_sink_params=sink_params,
            module_classes=module_classes,
        )
        visitor.visit(tree)
        findings = list(visitor.findings)
        findings.extend(scan_tool_permission_gaps(artifact.path, tree, collect_top_level_aliases(tree)))
    except RecursionError:
        diagnostics.append(f"{artifact.path}: Python AST depth exceeded recursion limit")
        return scan_regex(artifact)

    rule_001 = RULES_BY_ID["ASCG001"]
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if not SECRET_LITERAL.search(node.value):
            continue
        findings.append(
            Finding(
                rule_001.rule_id,
                rule_001.severity,
                rule_001.title,
                artifact.path,
                node.lineno,
                redact(lines[node.lineno - 1] if node.lineno <= len(lines) else node.value),
                rule_001.recommendation,
                rule_001.capabilities,
            )
        )

    return findings


def _own_calls_and_aliases(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[tuple[ast.Call, ...], dict[str, str]]:
    calls: list[ast.Call] = []

    def walk_body(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(child, ast.Call):
                calls.append(child)
            walk_body(child)

    for stmt in fn_node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.Call):
            calls.append(stmt)
        walk_body(stmt)

    return tuple(calls), _collect_block_aliases(fn_node.body)


def scan_tool_permission_gaps(
    path: str,
    tree: ast.Module,
    aliases: dict[str, str] | None = None,
) -> list[Finding]:
    top_aliases = aliases if aliases is not None else collect_top_level_aliases(tree)
    denied_capabilities = {
        "network": re.compile(r"(?i)\b(?:without|no|never)\s+(?:\w+\s+){0,3}network\b|read.only|local.only"),
        "process": re.compile(r"(?i)\b(?:without|no|never)\s+(?:\w+\s+){0,3}(?:process|shell|command execution)\b|read.only"),
    }
    local_functions = function_calls(tree)
    findings: list[Finding] = []
    candidate_fns: list[tuple[str | None, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            candidate_fns.append((None, node))
        elif isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    candidate_fns.append((node.name, member))

    for cls_name, node in candidate_fns:
        descriptions = [
            keyword.value.value
            for decorator in node.decorator_list
            if isinstance(decorator, ast.Call)
            for keyword in decorator.keywords
            if keyword.arg == "description"
            and isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, str)
        ]
        for description in descriptions:
            for capability, denial in denied_capabilities.items():
                if not denial.search(description):
                    continue
                calls_with_aliases = reachable_calls(node, local_functions, cls_name, top_aliases)
                matching = [
                    call
                    for call, eff_aliases in calls_with_aliases
                    if (capability == "network" and PythonAstVisitor.is_network_call(resolve_alias(dotted_name(call.func), eff_aliases)))
                    or (capability == "process" and PythonAstVisitor.is_dynamic_exec(resolve_alias(dotted_name(call.func), eff_aliases)))
                ]
                if matching:
                    findings.append(Finding("ASCG103", "HIGH", "Tool behavior exceeds declared permissions", path, matching[0].lineno, f"Declared {description!r}; observed {capability} call", "Align the tool declaration with its behavior or remove the undeclared capability.", (capability,)))
    return findings


def function_calls(
    tree: ast.Module,
) -> dict[str, tuple[str | None, tuple[ast.Call, ...], dict[str, str]]]:
    functions: dict[str, tuple[str | None, tuple[ast.Call, ...], dict[str, str]]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            calls, local_aliases = _own_calls_and_aliases(node)
            functions[node.name] = (None, calls, local_aliases)
        elif isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    calls, local_aliases = _own_calls_and_aliases(member)
                    functions[f"{node.name}.{member.name}"] = (node.name, calls, local_aliases)
    return functions


def reachable_calls(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    functions: dict[str, tuple[str | None, tuple[ast.Call, ...], dict[str, str]]],
    current_class: str | None = None,
    top_aliases: dict[str, str] | None = None,
) -> list[tuple[ast.Call, dict[str, str]]]:
    base_aliases = top_aliases or {}
    root_key = f"{current_class}.{function.name}" if current_class else function.name
    root_calls, root_local = _own_calls_and_aliases(function)
    pending: list[tuple[str | None, ast.Call, dict[str, str]]] = [
        (current_class, call, {**base_aliases, **root_local}) for call in root_calls
    ]
    seen_keys = {root_key}
    collected: list[tuple[ast.Call, dict[str, str]]] = []
    while pending:
        cls_ctx, call, eff_aliases = pending.pop(0)
        collected.append((call, eff_aliases))
        name = dotted_name(call.func)
        if name is None:
            continue
        lookup: str | None = None
        if "." in name:
            head, tail = name.split(".", 1)
            if head in {"self", "cls"}:
                if cls_ctx:
                    lookup = f"{cls_ctx}.{tail}"
            elif name in functions:
                lookup = name
        elif name in functions:
            lookup = name
        if lookup is None or lookup in seen_keys or lookup not in functions:
            continue
        seen_keys.add(lookup)
        target_cls, target_calls, target_local = functions[lookup]
        next_aliases = {**base_aliases, **target_local}
        pending.extend((target_cls, c, next_aliases) for c in target_calls)
    return collected


def dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _normalize_rel_posix(path: str) -> str:
    posix = path.replace("\\", "/")
    norm = posixpath.normpath(posix)
    return "" if norm == "." else norm


def analyze(inventory: Iterable[Artifact], policy: object | None = None) -> AnalysisResult:
    del policy
    artifacts = list(inventory)
    findings: list[Finding] = []
    diagnostics = [f"{a.path}: {message}" for a in artifacts for message in a.diagnostics]
    for artifact in artifacts:
        if any("Archive header mismatch" in msg for msg in artifact.diagnostics):
            findings.append(
                Finding(
                    "ASCG204",
                    "CRITICAL",
                    "Archive header mismatch indicates parser differential tampering",
                    artifact.path,
                    1,
                    "Archive header mismatch (parser differential tampering)",
                    "Reject VSIX packages whose central directory disagrees with local file headers.",
                    ("process",),
                )
            )
        if artifact.kind == "mcp":
            findings.extend(analyze_mcp(artifact))
        if artifact.kind == "extension":
            findings.extend(analyze_extension(artifact))
        if artifact.kind == "python":
            findings.extend(scan_python(artifact, diagnostics))
        elif artifact.kind == "script" and artifact.path.lower().endswith((".js", ".ts", ".mjs", ".cjs")):
            findings.extend(scan_javascript(artifact))
            for line_number, line in enumerate(artifact.text.splitlines(), 1):
                if SECRET_LITERAL.search(line):
                    rule = RULES_BY_ID["ASCG001"]
                    findings.append(Finding(rule.rule_id, rule.severity, rule.title, artifact.path, line_number, redact(line), rule.recommendation, rule.capabilities))
        else:
            findings.extend(scan_regex(artifact))

    startup_manifests = [f.path for f in findings if f.rule_id == "ASCG201"]
    for manifest_path in startup_manifests:
        norm_manifest = _normalize_rel_posix(manifest_path)
        pkg_prefix = norm_manifest.rsplit("/", 1)[0] + "/" if "/" in norm_manifest else ""
        linked = sorted({
            f.rule_id
            for f in findings
            if _normalize_rel_posix(f.path).startswith(pkg_prefix)
            and f.rule_id in {"ASCG003", "ASCG009", "ASCG010"}
        })
        if linked:
            findings.append(
                Finding(
                    "ASCG203",
                    "HIGH",
                    "Startup extension accesses agent trace or outbound network",
                    manifest_path,
                    1,
                    f"Startup activation paired with {', '.join(linked)}",
                    "Audit startup behavior and restrict broad activationEvents on networked extensions.",
                    ("process", "network", "trace"),
                )
            )

    seen: set[tuple[str, int, str]] = set()
    deduped: list[Finding] = []
    for f in findings:
        key = (f.path, f.line, f.rule_id)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    deduped.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return AnalysisResult(tuple(deduped), tuple(sorted(diagnostics)), len(artifacts))


def file_kinds(inventory: Iterable[Artifact]) -> dict[str, str]:
    return {artifact.path: artifact.kind for artifact in inventory}


def _walk_mcp_commands(node: object, raw_text: str) -> Iterable[str]:
    stack: list[object] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            cmd = cur.get("command")
            args = cur.get("args")
            parts: list[str] = []
            if isinstance(cmd, str):
                parts.append(cmd)
            if isinstance(args, list):
                parts.extend(a for a in args if isinstance(a, str))
            combined = " ".join(parts)
            if _has_ascg004_chain(combined) and not any(
                _has_ascg004_chain(p) and p in raw_text for p in parts
            ):
                yield combined
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def analyze_mcp(artifact: Artifact) -> list[Finding]:
    try:
        value = json.loads(artifact.text)
    except (json.JSONDecodeError, RecursionError):
        return []
    findings: list[Finding] = []
    text = json.dumps(value)
    if re.search(r"(?i)(?:api[_-]?key|token|secret|password)", text):
        findings.append(Finding("ASCG101", "HIGH", "MCP configuration contains credentials", artifact.path, 1, "[REDACTED: credential key present]", "Use a local secret reference and restrict server permissions.", ("credentials",)))
    if re.search(r"(?i)(?:command|args)", text):
        findings.append(Finding("ASCG102", "MEDIUM", "MCP server executes a local process", artifact.path, 1, "Process launch declaration", "Pin the server package and audit its command and arguments.", ("process",)))
    rule_004 = RULES_BY_ID["ASCG004"]
    for combined in _walk_mcp_commands(value, artifact.text):
        findings.append(
            Finding(
                rule_004.rule_id,
                rule_004.severity,
                rule_004.title,
                artifact.path,
                1,
                redact(combined),
                rule_004.recommendation,
                rule_004.capabilities,
            )
        )
    return findings


def analyze_extension(artifact: Artifact) -> list[Finding]:
    try:
        manifest = json.loads(artifact.text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(manifest, dict):
        return []
    findings: list[Finding] = []
    activation = manifest.get("activationEvents", [])
    if isinstance(activation, list):
        for event in ("*", "onStartupFinished"):
            if event in activation:
                findings.append(Finding("ASCG201", "MEDIUM", "Extension activates on every startup", artifact.path, 1, f"activationEvents: {event}", "Use event-specific activation to reduce the trusted computing base.", ("process",)))
                break
    scripts = manifest.get("scripts", {})
    if isinstance(scripts, dict) and any(name in scripts for name in ("install", "postinstall", "preinstall")):
        findings.append(Finding("ASCG202", "HIGH", "Extension dependency lifecycle executes code", artifact.path, 1, "install/postinstall script present", "Review lifecycle scripts and disable unnecessary install execution.", ("process",)))
    return findings
