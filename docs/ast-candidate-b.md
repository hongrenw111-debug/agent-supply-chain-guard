# Candidate B: AST Normalized Event Table and Taint Sequence

## Summary

This proposal upgrades Python artifact scanning in `ascg` from regex matching to an AST-driven normalized event pipeline.
The design preserves the public `analyze(inventory, policy)` contract, `Finding` shape, and JSON schema version 1.
Instead of implementing an monolithic AST visitor class with nested mutable branches, this candidate decomposes Python AST analysis into three pure functional steps:
1. AST parse and linear event emission (`extract_events`).
2. Single-pass definition-use sequence evaluation (`track_dataflow`).
3. Declarative rule evaluation and deduplication table (`evaluate_rules`).

---

## Architectural Principles Applied

- **principle-model-the-domain**: Replaced scattered branching across AST node types with a discrete domain model: semantic events (`ASTEvent`) representing capability invocations and assignments.
- **principle-type-system-discipline**: Modeled event categories and data payloads as explicit typed dataclasses and literal string enums, ensuring illegal event states are unrepresentable.
- **principle-laziness-protocol**: Kept the design strictly bounded to single-file lexical scopes and local forward data flows, avoiding overweight symbolic execution or whole-program CFG frameworks.

---

## Data Shapes

```python
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

EventKind = Literal[
    "CALL_EXEC",          # eval, exec, compile
    "CALL_PROCESS",       # subprocess.run, Popen, os.system, os.popen
    "CALL_NETWORK",       # requests.get, httpx.post, urllib.request.urlopen
    "CALL_DECODE",        # base64.b64decode, codecs.decode('rot13')
    "ENV_READ",           # os.environ, os.getenv
    "ASSIGN_NETWORK_RESP",# target = requests.get(...)
    "ASSIGN_ALIAS",       # target = aliased_func
    "PERSIST_CALL",       # winreg, crontab, launchctl invocation
]


@dataclass(frozen=True)
class EventSubject:
    target_name: str | None           # e.g., variable receiving value
    callee_name: str                  # normalized name, e.g., 'requests.get'
    arg_names: tuple[str, ...]        # variable names passed as positional arguments
    string_constants: tuple[str, ...] # string literals passed directly in call


@dataclass(frozen=True)
class ASTEvent:
    event_id: str                     # UUID or deterministic index: f"{path}:{line}:{col}"
    kind: EventKind
    path: str
    line: int
    column: int
    subject: EventSubject
    raw_source: str                   # redacted line or slice for evidence display
    scope_id: int                     # lexical scope nesting identifier


@dataclass(frozen=True)
class TaintOrigin:
    origin_event_id: str
    var_name: str
    line: int
    kind: EventKind                   # e.g., ASSIGN_NETWORK_RESP
    evidence: str


@dataclass(frozen=True)
class TaintState:
    """Local forward taint tracking table for an AST event sequence."""
    tainted_vars: dict[str, TaintOrigin]
    alias_map: dict[str, str]
```

---

## Function Signatures

```python
def extract_events(path: str, code: str) -> tuple[tuple[ASTEvent, ...], tuple[str, ...]]:
    """Parse Python source into AST and extract an ordered sequence of normalized AST events.

    Returns:
        (events, diagnostics): Emitted events and any syntax error or parser warning diagnostics.
        If syntax parsing fails, events is empty and diagnostics contains the error.
    """
    ...


def resolve_callee(node: ast.AST, alias_map: dict[str, str]) -> str | None:
    """Resolve AST call targets into a normalized dotted string (e.g., 'subprocess.Popen').

    Handles Attribute and Name chains while resolving known alias mappings.
    """
    ...


def track_dataflow(events: tuple[ASTEvent, ...]) -> tuple[ASTEvent, ...]:
    """Decorate or augment events using a deterministic forward def-use traversal.

    Tracks:
    - Assignment of network call responses to variable names.
    - Subsequent access to '.text', '.content', or the response variable itself.
    When a tainted variable reaches a CALL_EXEC or CALL_PROCESS, promotes or produces
    a compound event with linked provenance evidence.
    """
    ...


def evaluate_rules(events: tuple[ASTEvent, ...]) -> tuple[Finding, ...]:
    """Map normalized and dataflow-augmented events against security rules.

    Emits immutable Finding objects.
    """
    ...


def analyze_python_ast(artifact: Artifact) -> tuple[tuple[Finding, ...], tuple[str, ...]]:
    """Safe driver for Python artifacts.

    Attempts AST analysis. On SyntaxError or recursion limits, safely records
    a diagnostic and falls back to line-based regex scanning to preserve complete coverage.
    """
    ...
```

---

## Deduplication Strategy

Regex scanning often emits multiple redundant findings on the same line (e.g., `requests.get("http://...")` triggers both `ASCG003` network and a string regex).
Candidate B implements a strict two-stage deduplication table:

1. **Precedence Hierarchy for Compound Invocations**:
   - `ASCG004` (Download-and-execute chain) **supersedes** individual `ASCG002` (Dynamic code execution) and `ASCG003` (Outbound network access) when they originate from the same tainted sequence.
   - Specific environment credential access (`ASCG001`) takes precedence over general dictionary lookups.

2. **Per-Location Identity Deduplication Key**:
   - Key: `(path: str, line: int, capability_set: frozenset[str], rule_id: str)`.
   - When multiple events match the same rule at the same file line, only the event with the highest semantic precision is preserved.
   - Final results maintain deterministic ordering: `findings.sort(key=lambda f: (f.path, f.line, f.rule_id))`.

---

## Cross-Line Data Flow Scheme

```
Line 10: res = requests.get(url)  ──>  Event: ASSIGN_NETWORK_RESP (target="res")
                                            │
                                            ▼ (TaintState: {"res": TaintOrigin(line=10)})
Line 11: payload = res.text       ──>  Event: Propagate taint ("payload" inherits "res")
                                            │
                                            ▼ (TaintState: {"payload": TaintOrigin(line=10)})
Line 14: exec(payload)            ──>  Event: CALL_EXEC (arg="payload")
                                            │
                                            ▼ Matched Taint
                                       Synthesize ASCG004 finding:
                                       Line: 14
                                       Evidence: "res = requests.get(url) -> exec(payload)"
```

### Flow Mechanics:
1. **Scope Boundary**: Taint tables reset per function/class scope boundary (`scope_id`). No speculative cross-function interprocedural state is tracked.
2. **Assignment Ingestion**:
   - `target = requests.get(...)` marks `target` as tainted with origin line.
   - `target = target.text` or `target = target.content` propagates the taint marker to the new target.
3. **Sink Encounter**:
   - When `eval(x)`, `exec(x)`, or `subprocess.run(x, shell=True)` is called, the argument symbols are queried against `TaintState.tainted_vars`.
   - If present, an `ASCG004` finding is emitted at the sink line, embedding both definition line and sink line into `evidence`.
4. **Invalidation**:
   - Reassigning `target = "constant"` deletes the key from `TaintState.tainted_vars`.

---

## Rejected Alternatives

### 1. Monolithic NodeVisitor Class
- **Description**: Subclassing `ast.NodeVisitor` with 20+ `visit_Call`, `visit_Assign`, `visit_Import` methods holding internal mutable lists.
- **Reason Rejected**:
  - Tight coupling between AST traversal and rule inspection.
  - High cyclomatic complexity and hidden mutable state across visitor instances.
  - Hard to unit-test data flow logic without mocking full AST hierarchies.

### 2. Full Control Flow Graph (CFG) & Abstract Interpretation Engine
- **Description**: Constructing full basic blocks, SSA forms, and fixpoint iterative solvers.
- **Reason Rejected**:
  - Violates `principle-laziness-protocol`.
  - Massive runtime performance penalty on large Python source trees.
  - High risk of divergence or parser crashes on dynamic Python constructs (e.g., decorators, dynamic imports).

### 3. Pure AST Pattern Matching (e.g., `ast.match` or Structural Pattern Matching)
- **Description**: Using Python 3.10 `match / case` patterns directly on AST trees without intermediate event extraction.
- **Reason Rejected**:
  - Does not solve cross-line state propagation cleanly without an external state table.
  - Leaves AST node representation leaking into rule evaluation definitions.
