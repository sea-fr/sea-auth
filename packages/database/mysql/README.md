# @sea-auth/mysql

Official MySQL & MariaDB adapter for Sea Auth compatible with `mysql2/promise`.

## Features

- Strictly parameterized `?` prepared statements
- InnoDB transaction support (`getConnection`, `beginTransaction`, `commit`, `rollback`, `release`)
- Atomic single-use token consumption verified via `affectedRows === 1`
- Built-in versioned `SqlMigrationRunner`

## License

MIT
