# Contributing

Thanks for helping improve the Security Engineering Lab. Contributions should remain small, reviewable, defensive in purpose, and supported by evidence.

## Development setup

The project supports Python 3.10 and newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Before opening a change

1. Read the README and the relevant module implementation.
2. Keep network-facing behavior passive and limited to authorized targets.
3. Add or update tests for changed behavior, including invalid inputs and failure paths.
4. Avoid tests that depend on public internet availability; mock network boundaries.
5. Do not commit credentials, private target data, generated output, local databases, or environment files.
6. Keep public interfaces and error messages stable unless the change explicitly requires a documented breaking change.

## Local verification

Run the same checks used by the GitHub Actions workflow:

```bash
python -m ruff check src tests
python -m compileall -q src tests
python -m pytest -q
```

The CI workflow runs Ruff, compilation, and the test suite across Python 3.10–3.13. A local pass on one interpreter does not replace the full CI matrix.

## Pull request expectations

A pull request should explain:

- the problem being addressed;
- the behavior changed and why;
- relevant security and compatibility considerations;
- tests added or updated;
- commands executed and their actual results;
- known limitations or follow-up work.

Prefer one focused change per pull request. Do not claim a security improvement, test pass, or compatibility result without evidence.

## Commit messages

Use concise, imperative messages with a consistent type prefix where practical:

- `feat:` for user-visible functionality;
- `fix:` for bug fixes;
- `test:` for test-only changes;
- `docs:` for documentation;
- `ci:` for automation and workflow changes;
- `refactor:` for behavior-preserving restructuring.

## Responsible use

Only run network checks against systems you own or are explicitly authorized to assess. Do not add exploit payloads, stealth behavior, credential collection, or disruptive scanning functionality.
