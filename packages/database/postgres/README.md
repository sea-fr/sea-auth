# @sea-auth/postgres

Official PostgreSQL database adapter for Sea Auth compatible with `pg` (`Pool` / `Client`), `@neondatabase/serverless`, and PGlite.

## Features

- Strictly positional `$1, $2, ...` parameterized queries (zero SQL string interpolation)
- Atomic `UPDATE ... RETURNING *` single-use verification token consumption
- Dedicated connection transactions (`BEGIN` / `COMMIT` / `ROLLBACK` + guaranteed `release()`)
- `JSONB`, `TIMESTAMPTZ`, `ON DELETE CASCADE`, and built-in `SqlMigrationRunner`

## License

MIT
