# Python AST integration grounding

The public `analyze(inventory, policy)` interface and JSON schema stay unchanged. Python artifacts currently pass through line regexes in `src/ascg/analysis.py`. Findings contain rule id, severity, title, path, line, redacted evidence, recommendation and capability tags. Results are immutable and sorted.

The next behavior must ignore comments and string literals that merely discuss dangerous calls. It must still detect actual `eval`, `exec`, subprocess, requests, credential environment reads and base64 decoding. It must add cross-line download-to-exec evidence when a variable receives a network response and a later call executes its text/content. Invalid Python must produce a diagnostic and retain safe fallback scanning. No execution of target code.

Design candidates should sketch internal data shapes and function signatures, not implementation. Keep one small public interface. Prefer simple visitor or normalized event structures over speculative frameworks. Tests use public analyze and CLI only.
