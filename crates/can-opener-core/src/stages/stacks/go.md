# Stack: Go

net/http with chi for routing, pgx or sqlc for Postgres, and html/template or templ for pages.

## Layout

- `cmd/<app>/main.go` as the entry point, packages under `internal/`, SQL in `migrations/`
- Return errors with context, no panics in request paths
- Tests as `*_test.go` next to the code, run with `go test ./...`
- Code must pass `go vet ./...`

## Conventions

- Ship a `docker-compose.yml` that starts the app and its database, and an `.env.example` listing every environment variable with a safe placeholder value
- Read all configuration from the environment and fail fast with a clear message when a required value is missing
- Write one test per acceptance criterion and name each test after its feature id, for example `F3 rejects an empty title`
- Run the whole suite with the test command before reporting the build done
- Add a short README covering setup, run, and test commands
