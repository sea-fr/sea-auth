# @sea-auth/redis

Official Redis high-speed session store, distributed `RateLimitStore`, and hybrid adapter wrapper for Sea Auth compatible with `ioredis`, `node-redis`, and Web/Upstash Redis clients.

## Features

- Sub-millisecond hashed-verifier session lookup with automatic Redis TTL expiration
- Secondary per-user session index (`SADD`/`SMEMBERS`/`SREM`) enabling instant `revokeAllSessions` & `listSessions`
- Distributed `createRedisRateLimitStore()` for multi-instance production deployments
- `createHybridRedisAdapter(primaryAdapter, redis)` combining durable SQL/Mongo user persistence with Redis session velocity

## License

MIT
