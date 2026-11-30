# @sea-auth/mongodb

Official MongoDB adapter for Sea Auth compatible with the official Node.js `mongodb` driver.

## Features

- Strict primitive string validation blocking NoSQL operator injection (`{ $gt: "" }`, `{ $ne: null }`)
- Atomic `findOneAndUpdate` single-use verification token consumption
- Explicit `ensureIndexes()` creating unique `email`, unique `tokenHash`, and TTL indexes
- Optional multi-document transactions via MongoDB `ClientSession`

## License

MIT
