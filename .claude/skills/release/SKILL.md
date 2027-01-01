---
name: release
description: Prepare and ship a pqaudit release (version bump, CHANGELOG, notices, server.json, tag, Homebrew formula follow-up). Use only when the user asks to cut a release.
disable-model-invocation: true
---

Release pqaudit version $ARGUMENTS (if empty, use the version in `pqaudit/__init__.py` without its `.devN` suffix, and confirm it with the user).

Work on a branch named `release/X.Y.Z` cut from an up-to-date `main`. Ask before every commit, push, tag and PR.

Commands below use the project virtualenv at `.venv` (`uv venv .venv && uv pip install -e ".[dev]"`, or `python -m venv .venv && .venv/bin/pip install -e ".[dev]"`). If the environment lives elsewhere, use its `python` instead.

## 1. Prepare the release commit
1. `pqaudit/__init__.py`: set `__version__ = "X.Y.Z"` (drop `.devN`).
2. `CHANGELOG.md`: rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` (today), and add a fresh empty `## [Unreleased]` above it. Keep the plain, short-sentence style and the "When you upgrade" notes if there are breaking behaviour changes.
3. Remove the "This page describes the next release, X.Y.Z." notice from `README.md`, `docs/index.md` and `docs/guides/mcp-server.md`.
4. `server.json`: set both `version` fields to X.Y.Z and make sure the named `--root` package argument is present (isRequired false, isRepeated true). Keep `description` at 100 characters or less.
5. Check the hand-kept counts ("12 languages"/"twelve languages", "7 server/DB configs", manifest/lockfile counts) in README.md, the `audit_path` description in `pqaudit/mcp.py` and docs/ against what the release actually supports.
6. Regenerate if stale: `.venv/bin/python scripts/update_accuracy_tables.py`, `.venv/bin/python scripts/update_leaderboard.py --render-only`.

## 2. Verify
Run, and stop on any failure:
- `.venv/bin/ruff check .`
- `.venv/bin/python -m pytest -q`
- `.venv/bin/python -m pqaudit audit --no-env --path . --fail-on p0`
- `uv build --out-dir /tmp/pqaudit-dist-check` (or `.venv/bin/python -m build --no-isolation --outdir /tmp/pqaudit-dist-check`)
- `NO_MKDOCS_2_WARNING=1 mkdocs build --strict` (if mkdocs is installed)

## 3. Ship (ask first)
1. Open the PR (title `chore: prepare release X.Y.Z`). Required checks: `test (3.10)`, `test (3.11)`, `test (3.12)`, `self-audit`, `pr-lint`; the branch must be up to date with `main`. It lands as a merge commit.
2. On the merged `main`, push tag `vX.Y.Z`. `release.yml` checks the tag against the version, publishes to PyPI, moves the floating `vN` tag and creates the GitHub release. `docker.yml` pushes the GHCR image.

## 4. After PyPI publishes
1. `.venv/bin/python scripts/update_homebrew_formula.py X.Y.Z` and open a `chore/homebrew-X.Y.Z` PR. `install-check.yml` runs `brew audit --strict` on it.
2. Remind the user about anything manual: publishing `server.json` to the MCP registry, and the `.wiki/` copy.
3. Start the next cycle: bump to `X.Y.(Z+1).dev0` (or the planned version), put the "This page describes the next release, NEXT." notice back on the three pages, and remove `--root` from `server.json`, since `test_a_release_is_not_half_prepared` requires that state.
