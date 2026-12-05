# Python AST Analysis Design (Candidate A: Single-Pass NodeVisitor)

## Context
Agent Supply Chain Guard currently scans Python source using per-line regular expressions in `src/ascg/analysis.py`.
This regex approach triggers false positives on comments and string literals discussing sensitive operations (`# eval(user_input)`), while missing or misattributing multi-line chains such as variable-assigned network responses subsequently executed (`res = requests.get(...); exec(res.text)`).
The goal is to upgrade Python scanning to an AST-backed approach while preserving the public `analyze(inventory, policy)` contract, immutable sorted `AnalysisResult`, and JSON output schema version 1.

## Guiding Principles
This design is grounded in three core principles:
1. **Model the Domain (`principle-model-the-domain`).** Real Python syntax represents execution via call expressions and assignment bindings, not arbitrary substring hits. We model semantic call kinds, taint origins, and visitor tracking state explicitly instead of branching on scattered regexes.
2. **Boundary Discipline (`principle-boundary-discipline`).** AST parsing and syntax diagnostics occur at the entry point of Python artifact handling. Code inside the AST visitor trusts structured nodes and operates purely on AST node models without runtime side-effects or external dependencies.
3. **Type System Discipline (`principle-type-system-discipline`).** Internal types use immutable dataclasses with explicit types for symbol states, call categories, and visitor findings. Illegal states (e.g. executing unscanned code, missing line numbers) are prevented by construction.

---

## Internal Data Shapes

```python
from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Final, Literal


TaintOrigin = Literal["network_response", "network_text"]
CallCategory = Literal[
    "dynamic_exec",      # eval, exec
    "subprocess_call",  # subprocess.run, Popen, etc.
    "network_request",  # requests.get, httpx.post, urllib.request.urlopen, etc.
    "crypto_decode",    # base64.b64decode, codecs.decode
    "credential_env",   # os.environ.get, os.getenv
]


@dataclass(frozen=True)
class CalleeRef:
    """Resolved call target representation."""
    full_name: str
    category: CallCategory | None


@dataclass(frozen=True)
class TaintSource:
    """Tracks a variable holding a network response or derived body text."""
    origin: TaintOrigin
    source_line: int
    variable_name: str


@dataclass(frozen=True)
class RawFinding:
    """Unsorted, un-redacted finding emitted during visitor traversal."""
    rule_id: str
    line: int
    raw_evidence: str
    category: str


@dataclass(frozen=True)
class AstScanState:
    """Internal tracking state for a single Python module traversal."""
    path: str
    lines: tuple[str, ...]
    aliases: dict[str, str]                       # local name -> canonical name (e.g. b64 -> base64.b64decode)
    tainted_vars: dict[str, TaintSource]          # variable name -> taint metadata
    raw_findings: list[RawFinding]
    diagnostics: list[str]
```

---

## Function Signatures and Visitor Architecture

The design introduces a specialized `ast.NodeVisitor` subclass and a pure top-level helper function within `src/ascg/analysis.py` (or a private internal submodule within `ascg` without deep import exposure).

```python
class PythonAstVisitor(ast.NodeVisitor):
    """
    Traverses Python AST to detect dangerous function calls, credential access,
    and cross-line download-to-execution data flows.
    """

    def __init__(self, path: str, source_lines: tuple[str, ...]) -> None:
        self.state = AstScanState(
            path=path,
            lines=source_lines,
            aliases={},
            tainted_vars={},
            raw_findings=[],
            diagnostics=[],
        )

    def visit_Import(self, node: ast.Import) -> None:
        """Tracks aliased module imports, e.g. import subprocess as sp."""
        ...

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Tracks symbol imports, e.g. from base64 import b64decode."""
        ...

    def visit_Assign(self, node: ast.Assign) -> None:
        """
        Tracks data flow:
        1. var = requests.get(...) -> marks var as TaintSource(origin='network_response')
        2. payload = res.text / res.content -> marks payload as TaintSource(origin='network_text')
        3. Re-assignment clears taint on overwritten variable names.
        """
        ...

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        """Handles annotated assignments (e.g. resp: Response = requests.get(...))."""
        ...

    def visit_Call(self, node: ast.Call) -> None:
        """
        Evaluates function invocations against security categories:
        1. Resolves callee canonical name using current alias table.
        2. Evaluates arguments for tainted variable references (e.g. exec(resp.text)).
        3. Emits ASCG002 (exec/eval/subprocess), ASCG003 (network), ASCG005 (b64decode).
        4. When a tainted expression is passed to dynamic_exec/subprocess, emits ASCG004.
        """
        ...

    def visit_Subscript(self, node: ast.Subscript) -> None:
        """
        Detects credential reads through os.environ[...] or os.environ.get(...).
        Flags ASCG001 when accessing sensitive environment variables or credentials.
        """
        ...


def resolve_callee(node: ast.AST, aliases: dict[str, str]) -> CalleeRef:
    """
    Pure helper to unroll ast.Attribute and ast.Name into a dotted string,
    resolving imports against alias mappings.
    Example: `req.get` with `req -> requests` resolves to `requests.get`.
    """
    ...


def scan_python_artifact(artifact: Artifact) -> tuple[list[Finding], list[str]]:
    """
    Pure scanner entry point for Python artifacts.
    1. Attempts `ast.parse(artifact.text, filename=artifact.path)`.
    2. On SyntaxError:
       - Emits diagnostic: f"{artifact.path}: Python parse failed: {error.msg} at line {error.lineno}".
       - Invokes `scan_regex_fallback(artifact)` to retain safety guarantees.
    3. On successful parse:
       - Runs `PythonAstVisitor`.
       - Scans comments and string tokens (via tokenize) strictly for static credential tokens (sk-..., id_rsa).
       - Converts raw findings into canonical `Finding` objects with proper redaction.
       - Returns findings and diagnostics.
    """
    ...
```

---

## Rule Deduplication Strategy

When AST analysis detects composite threats, multiple rules could technically fire on the same source line. For example, `exec(requests.get(url).text)` triggers:
- ASCG002 (Dynamic code execution)
- ASCG003 (Outbound network access)
- ASCG004 (Download and execute chain)

### Deduplication Rules:
1. **Co-existence vs. Suppression:**
   - Existing project baseline tests (`test_detects_dynamic_execution_and_network`) explicitly mandate that inline composite patterns assert `{"ASCG002", "ASCG003", "ASCG004"} <= ids`.
   - Therefore, inline download-to-exec retains all three rules to satisfy backwards compatibility and capability auditing (`network` and `process` capabilities).
2. **Cross-line Taint Disambiguation:**
   - On the download line (`resp = requests.get(...)`): emit ASCG003 (`Outbound network access`).
   - On the execution line (`exec(resp.text)`): emit ASCG002 (`Dynamic code execution`) AND ASCG004 (`Download and execute chain`).
   - This ensures the download action is accounted for in inventory capability maps, while the critical execution receives ASCG004 attribution pointing directly to the sink.
3. **Identity Key Deduplication:**
   - Findings in an artifact are keyed by `(path, line, rule_id)`.
   - Multiple AST subnodes on the exact same line triggering the same rule ID (e.g. `eval(a); eval(b)`) are deduplicated to a single `Finding` on that line, retaining full line text in `evidence`.
4. **Final Canonical Sorting:**
   - Deduplicated findings undergo stable sorting matching current behavior: `findings.sort(key=lambda f: (f.path, f.line, f.rule_id))`.

---

## Cross-line Data Flow Scheme (Single-Pass Forward Flow)

### 1. Scope & Execution Model
Target agent scripts and skill entrypoints typically follow linear or simple procedural control flow. To keep the analyzer robust, predictable, and memory-bounded without evaluating code:
- Tracking operates within intra-procedural / module scope in lexical order.
- No symbolic execution or SAT solving; purely syntactic name-binding propagation.

### 2. Taint Origin Identification (Source)
When visiting an `ast.Assign` or `ast.AnnAssign`:
- The right-hand side (`value`) is evaluated.
- If `value` is a Call to a known network source (`requests.get`, `requests.post`, `httpx.get`, `urllib.request.urlopen`, etc.):
  - Every target variable name in `targets` is added to `state.tainted_vars` as `TaintOrigin: network_response`.
- If `value` is an Attribute or Method Call derived from a tainted variable:
  - Example: `payload = res.text`, `payload = res.content`, or `payload = res.json()`
  - Target variable `payload` is registered in `state.tainted_vars` as `TaintOrigin: network_text`.

### 3. Taint Invalidation (Kill-Gen)
- If a variable in `state.tainted_vars` is re-assigned to a literal, constant, or untainted call (e.g. `res = "safe"`), its name is removed from `state.tainted_vars`.
- Deletions (`del res`) remove the variable from `state.tainted_vars`.

### 4. Sink Matching & Evidence Generation
When visiting an `ast.Call`:
- If the callee resolves to a dynamic execution sink (`eval`, `exec`, `subprocess.run`, `subprocess.Popen`, `os.system`):
  - Check positional arguments and keyword arguments.
  - Case A (Direct response object): Argument is a `Name` whose identifier is in `state.tainted_vars` with `origin="network_response"`.
  - Case B (Response attribute/method): Argument is an `Attribute` (`var.text`, `var.content`) where `var` is in `state.tainted_vars`.
  - Case C (Derived text variable): Argument is a `Name` whose identifier is in `state.tainted_vars` with `origin="network_text"`.
- If any match occurs:
  - Trigger **ASCG004** (`CRITICAL`, "Download and execute chain").
  - Construct evidence linking source and sink lines:
    ```
    Download at line <source_line> ('<source_var>') executed dynamically at line <sink_line>: <redacted_sink_line>
    ```

---

## Handling Invalid Python & Comments

1. **Comments and String Literals:**
   - In regex scanning, a line like `# eval(user_input)` triggered ASCG002.
   - In AST scanning, comments and docstrings are discarded by `ast.parse` into non-Call nodes (comments do not appear in AST; bare string literals become `ast.Expr(value=ast.Constant)`).
   - AST visitor visits only `ast.Call` nodes for dynamic calls. Comments discussing `eval` or string constants containing `'subprocess.run(cmd)'` are completely ignored for execution rules.
2. **Static Secrets in Comments/Strings (ASCG001):**
   - High-entropy secrets and explicit key prefixes (e.g. `sk-[a-z0-9]`) must still be caught even if placed in string literals or comments.
   - Standard `tokenize.generate_tokens` scans string tokens and comment tokens specifically for `ASCG001` (Credential or secret access), retaining high-precision secret detection without misclassifying them as dynamic calls.
3. **Parse Failure Recovery:**
   - If `ast.parse()` raises `SyntaxError`, the parser catches it immediately.
   - It records a diagnostic: `f"{artifact.path}: Python parse failed: {err.msg} at line {err.lineno}"`.
   - The scanner falls back to the existing regex scan engine for that specific artifact, ensuring zero regression in security coverage on malformed files.

---

## Rejected Alternatives

### 1. External Third-Party Static Analysis Frameworks (e.g. Bandit, Semgrep, Pyre)
- **Why Rejected:** Violates project constraints and `docs/ast-grounding.md` directive ("Prefer simple visitor or normalized event structures over speculative frameworks"). Adds hefty binary dependencies, subprocess overhead, and fragile external configurations that break offline deterministic scans.

### 2. Full Control Flow Graph (CFG) & Static Single Assignment (SSA) Engine
- **Why Rejected:** Building a complete inter-procedural CFG/SSA engine with branch sensitivity and phi-node resolution introduces excessive complexity for supply-chain guard verification. Agent scripts are typically short linear bootstrap or tool files. Full CFG would significantly increase reader load and runtime latency while providing negligible marginal recall on common threat patterns.

### 3. Pure `tokenize`-based Stream Scanner
- **Why Rejected:** Scanning token streams with state machines avoids AST parsing but requires hand-crafting a parser for Python expressions, nested parentheses, and attribute lookups. It is brittle and fails on complex nested syntax (`exec(getattr(requests, 'get')(url).text)`). The standard library `ast` module is fast, battle-tested, and natively maintains line and column numbers.

### 4. Concrete Syntax Tree (CST) via LibCST
- **Why Rejected:** LibCST preserves formatting and comments for refactoring and codemods. However, ASCG is a read-only security analyzer; preserving whitespace and comment CST nodes adds memory and performance overhead without improving detection fidelity. Standard `ast` plus `tokenize` provides the exact required precision.
