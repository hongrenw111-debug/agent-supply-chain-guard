# ADR 001: Static, local-first scanning

Status: accepted.

The scanner handles untrusted Skills, MCP configuration, and extension manifests as data. It never executes target scripts and does not require network or an LLM. Findings are evidence, not proof of malicious intent. Semantic review remains necessary for contextual verdicts. Secret-like values are redacted before evidence reaches any output.
