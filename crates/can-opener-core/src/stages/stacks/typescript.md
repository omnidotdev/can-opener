# Stack: TypeScript

Bun runtime, Elysia API, React with Vite for the front end, Postgres through Drizzle.

## Layout

- `src/server/` for the API (routes, services, db schema), `src/web/` for the React app
- Drizzle schema in `src/server/db/schema.ts`, generated migrations in `drizzle/`
- Tests next to the code as `*.test.ts`, run with `bun test`
- Strict TypeScript, no `any`

## Conventions

- Ship a `docker-compose.yml` that starts the app and its database, and an `.env.example` listing every environment variable with a safe placeholder value
- Read all configuration from the environment and fail fast with a clear message when a required value is missing
- Write one test per acceptance criterion and name each test after its feature id, for example `F3 rejects an empty title`
- Run the whole suite with the test command before reporting the build done
- Add a short README covering setup, run, and test commands
