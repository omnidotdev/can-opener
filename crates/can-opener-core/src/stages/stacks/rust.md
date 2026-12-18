# Stack: Rust

Axum for HTTP, sqlx with Postgres, and askama templates or a Vite front end.

## Layout

- A Cargo workspace or a single crate with `src/main.rs`, `src/routes/`, `src/db/`, and `migrations/` for sqlx
- Errors through `thiserror` in libraries and `anyhow` at the binary edge, no panics in request paths
- Unit tests inline, integration tests under `tests/`, run with `cargo test`
- Code must pass `cargo clippy -- -D warnings`

## Conventions

- Ship a `docker-compose.yml` that starts the app and its database, and an `.env.example` listing every environment variable with a safe placeholder value
- Read all configuration from the environment and fail fast with a clear message when a required value is missing
- Write one test per acceptance criterion and name each test after its feature id, for example `F3 rejects an empty title`
- Run the whole suite with the test command before reporting the build done
- Add a short README covering setup, run, and test commands
