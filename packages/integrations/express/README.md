# @sea-auth/express

Official Express (`4.x` / `5.x`) integration for **Sea Auth**.

```ts
import express from 'express';
import { createExpressAuthHandler, createExpressAuthMiddleware, requireExpressAuth } from '@sea-auth/express';
import { auth } from './auth';

const app = express();
app.all('/api/auth/*', createExpressAuthHandler(auth));
app.use(createExpressAuthMiddleware(auth));

app.get('/api/me', requireExpressAuth(), (req, res) => {
  res.json({ user: req.seaAuth?.user });
});
```
