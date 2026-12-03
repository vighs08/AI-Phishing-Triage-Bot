# Contributing

## Setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pre-commit install
```

Before opening a pull request, run `make lint test`. Without make, run `ruff check .`, `black --check .`, `mypy` and `pytest --cov`.

## Adding a heuristic rule

1. Write a generator in `src/inboxverdict/heuristics/engine.py` that yields a `Finding`, and add it to `RULES`.
2. Give it the next free ID in its group, such as `IV-URL-05`, and update `RULE_COUNT`.
3. Defang the evidence text.
4. List raw indicators in `implicated` only if blocking them would be right. A URL shortener's domain, for example, is not.
5. Add one test where the rule fires and one where similar, legitimate mail stays quiet.

## Ground rules

- **Never commit a real email**, even a redacted one. `.gitignore` blocks `.eml` files outside `samples/`.
- Samples use fictional brands, the `.example` and `.test` domains, and documentation IP ranges. Edit `scripts/build_samples.py`, not the `.eml` files.
- Tests must not touch the network.
- Use [Conventional Commits](https://www.conventionalcommits.org): `feat:`, `fix:`, `docs:`, `test:`, `chore:`.
- Numbers in the docs come from `scripts/measure.py`.
