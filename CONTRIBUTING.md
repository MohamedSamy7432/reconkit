# Contributing

Thanks for looking. Issues and pull requests are welcome.

## Setup

```bash
git clone https://github.com/MohamedSamy7432/reconkit
cd reconkit
python -m pip install -e ".[dev]"
```

Runtime code uses the standard library only. Please keep it that way: a new third-party
dependency has to be worth the install.

## Before you open a pull request

```bash
ruff check .
pytest -q
python reconkit.py --help
```

- Keep the tests offline. The suite uses a local fixture server (`tests/conftest.py`);
  nothing in CI touches the internet.
- Add a test for new logic, especially anything that decides whether a finding is real.
- Keep the CLI stable. Options that exist today keep their names; if a change has to
  break one, say so in the pull request and in `CHANGELOG.md`.
- Only scan systems you are allowed to test. A pull request that adds a feature whose
  only use is against systems without permission will be declined.

## Style

Line length 100, type hints on public functions, docstrings that say what the function
decides rather than restating its name.
