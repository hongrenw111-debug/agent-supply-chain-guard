# Architecture

`inventory.discover(target)` produces immutable artifacts without executing target content. `analysis.analyze(inventory, policy)` produces findings and capability gaps. `reporting.render(result, format)` returns a report string. `cli.main(argv)` composes them.

Artifacts use normalized relative POSIX paths. Files are read as bounded text with replacement decoding. Binary, oversized, unreadable, and escaping-symlink files become diagnostics rather than scan aborts. Results are deterministically ordered. Reports carry schema version 1 and redacted evidence.

Public interfaces are frozen as agreed in `task_plan.md`. Internal rules and parsers are private. `tests/test_boundaries.py` statically rejects deep imports and reversed dependencies; it also verifies a deliberate violation is detected and then reverted.

Severity order is INFO, LOW, MEDIUM, HIGH, CRITICAL. CLI exit codes are 0 below threshold, 1 at/above threshold, and 2 for usage/scan errors.
