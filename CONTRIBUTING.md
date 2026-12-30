# Contributing

Use Python 3.12 or newer and create a virtual environment.

```bash
python -m pip install -r requirements-dev.txt -e .
python -m ruff check .
python -m pytest
python scripts/evaluate.py
```

For a rule change, include a positive example, a benign counterexample, a failed-action example and a link to the relevant official AWS request schema. Explain what the event establishes and what still requires investigation. Update the catalogue documentation and synthetic expectations when behavior changes.

Keep fixtures synthetic. Use documentation IP addresses and example account IDs. Never attach credentials, real customer logs, private tenant identifiers or production incident material.

Keep model baseline and evaluation windows separate. Report measured results and missed cases without converting synthetic smoke checks into real-world accuracy claims.

Public API and CLI changes should include a reproducible example. Run tests from the installed package as well as from the source checkout when changing resource loading or packaging.

Dependency pins can be regenerated with:

```bash
uv pip compile pyproject.toml --extra app --extra model --universal --python-version 3.12 -o requirements.txt
uv pip compile pyproject.toml --extra app --extra model --extra dev --universal --python-version 3.12 -o requirements-dev.txt
```

Preserve upstream attribution and historical notes. Pull requests should state the problem, resulting behavior, tests and any limitations.
