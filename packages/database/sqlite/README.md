# @sea-auth/sqlite

Official SQLite database adapter for Sea Auth compatible with Node.js `node:sqlite` (`DatabaseSync`), `better-sqlite3`, and `bun:sqlite`.

## Features

- Strictly parameterized `?` prepared statements
- Native `PRAGMA foreign_keys = ON` cascading deletes
- Atomic single-use token consumption
- `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK` transaction support (with nested `SAVEPOINT`s)
- Built-in versioned `SqlMigrationRunner`

## License

MIT
