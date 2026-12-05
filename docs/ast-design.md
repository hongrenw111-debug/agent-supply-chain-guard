# Python AST design

Use Candidate A as the base. A single visitor owns canonical call resolution, local taint bindings and emission of existing Finding values. Do not add an event IR or external analysis dependency.

Internal shapes are `TaintSource(variable_name, source_line)` and visitor state `aliases`, scope-local `tainted_vars`, `findings`. Scope boundaries use a stack for functions and async functions. Assignment from a network response taints a name. Assignment from `.text`, `.content`, or `.json()` propagates it. Other assignment and deletion clear it. A dynamic execution sink with a tainted argument emits ASCG004 at the sink, with download and sink line evidence. Existing ASCG002 and ASCG003 findings remain for capability accounting.

Python comments and strings do not trigger process, network, obfuscation, persistence or prompt rules. High-confidence secret tokens still use line-level scanning. SyntaxError returns a diagnostic containing `Python parse failed` and invokes the existing regex fallback for that artifact. Valid Python uses AST rules plus ASCG001 secret scanning and manifest-specific rules. Deduplicate by `(path, line, rule_id)` and retain deterministic sorting.

Cross-judge selected A at 46/50 versus B at 36.5/50. Grafts are function scope isolation and concise source-to-sink evidence. No public interface or JSON schema change.
