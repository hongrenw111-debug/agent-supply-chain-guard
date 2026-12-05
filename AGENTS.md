# Project conventions

The public modules are `ascg.inventory`, `ascg.analysis`, `ascg.reporting`, and `ascg.cli`. Their root functions are the only cross-module seams. Private implementation lives behind those modules; callers and behavior tests must not deep-import it.

Dependency direction: `cli -> inventory/analysis/reporting`; `reporting -> analysis` for result types. Analysis must not read targets itself, render reports, or implement CLI behavior. Keep findings deterministic and paths relative. Never execute scanned code or include secret values in reports.

Run `python scripts/check.py` before delivery. It runs lint, types, tests (including the module-boundary negative test), and build. See `docs/architecture.md` for contracts.
