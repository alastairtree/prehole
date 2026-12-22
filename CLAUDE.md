# Working on prehole

Read `docs/developing/design.md` first: the module map, the contracts and the security rules.

- Python 3.11+, `uv` only. Before you call something done, all of these pass:

  ```bash
  uv run ruff check . && uv run ruff format --check . && uv run ty check src && uv run pytest -n 4
  ```

- Prehole is a **general purpose** proxy. Nothing about one product (Prefect included) belongs
  outside `recipes.py` and the guides. If a product needs something, add a generic feature.
- `engine/`, `auth/` and `logs/` never import `tui` or `cli`.
- Never log, print, put in an exception message, or put in an argv a token, password or secret.
- Tests use real sockets and real files (`tmp_path`, port 0), not mocks of our own modules. No
  sleeps to wait for things: wait on the event. No network beyond loopback.
- Comments say why, briefly. Docstrings are one plain sentence unless there is more to know.
