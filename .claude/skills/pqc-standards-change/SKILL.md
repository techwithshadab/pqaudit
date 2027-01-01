---
name: pqc-standards-change
description: Rules for changing how pqaudit classifies algorithms or tracks standards. Use when editing pqaudit/classify.py, pqaudit/standards.py, rules in pqaudit/rules/ (including community JSON rules), or adding a language, algorithm, server config type or detection.
---

Commands below use the project virtualenv at `.venv` (created with `pip install -e ".[dev]"` or `uv pip install -e ".[dev]"`). If the environment lives elsewhere, use its `python` instead.

## Classification and standards changes
- Cite a primary source for every change to `pqaudit/classify.py` or `pqaudit/standards.py`: NIST (FIPS 203/204/205, SP 800-208, IR 8547), NSA CNSA 2.0, IETF RFCs/drafts, ISO, BSI, ANSSI or NCSC. Put the citation in the code comment or docstring and in the PR description. Explain the reasoning to the user in PQC terms (what breaks under Shor/Grover, which deadline applies).
- Record the change in `docs/PQC_STANDARDS_LOG.md`. If standards were re-reviewed, update `STANDARDS_LAST_REVIEWED` in `pqaudit/standards.py` (the monthly `standards-watch.yml` checks its age).
- Fail closed: an algorithm pqaudit does not recognise is `Exposure.UNKNOWN`, never assumed safe.
- Never read, log or serialise private key material. Inspect public parameters only.
- Stdlib only: no new runtime dependency, even an optional one.

## Tests
- A change to `classify.py` needs a change under `tests/` (the PR gatekeeper fails otherwise). `tests/test_release.py` checks the rule and alias invariants.
- Detection fixtures in `tests/detection/` are read, not run: tag lines `expect: ...` or `miss: ...`. Check the effect with `.venv/bin/python scripts/measure_detection.py --verbose`.
- If accuracy moved, regenerate the tables: `.venv/bin/python scripts/update_accuracy_tables.py` (a test runs it with `--check`).
- Validate community rule JSON with `.venv/bin/python -m pqaudit check-rules <file.json>`.
- If output shape changed, update the schemas in `docs/schemas/` (tested against generated output).

## Keep the counts in sync (not tested)
When adding a language, manifest, lockfile or server/DB config type, update every copy of the counts: README.md ("twelve languages", "12 languages", "7 server/DB configs", "9 manifests + 7 lockfiles"), the `audit_path` tool description in `pqaudit/mcp.py`, and docs/. Grep for the old number before finishing.

## Finish
Add a line under `## [Unreleased]` in CHANGELOG.md, then run `.venv/bin/python -m pytest -q` and `.venv/bin/python -m pqaudit audit --no-env --path . --fail-on p0`.
