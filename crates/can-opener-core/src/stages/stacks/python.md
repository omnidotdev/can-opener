# Stack: Python

FastAPI, SQLAlchemy with Postgres, and Jinja templates for server-rendered pages.

## Layout

- `app/` package with `main.py`, `routes/`, `models.py`, `services/`, and `templates/`
- Alembic migrations in `migrations/`, dependencies pinned in `pyproject.toml`
- Type hints throughout
- Tests under `tests/` as `test_*.py`, run with `pytest -q`

## Conventions

- Ship a `docker-compose.yml` that starts the app and its database, and an `.env.example` listing every environment variable with a safe placeholder value
- Read all configuration from the environment and fail fast with a clear message when a required value is missing
- Write one test per acceptance criterion and name each test after its feature id, for example `F3 rejects an empty title`
- Run the whole suite with the test command before reporting the build done
- Add a short README covering setup, run, and test commands
