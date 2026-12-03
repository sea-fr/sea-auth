import express from 'express';
import {
  createExpressAuthHandler,
  createExpressAuthMiddleware,
  requireExpressAuth,
  type ExpressRequestLike,
} from '@sea-auth/express';
import { auth } from './auth';

await auth.init();

const app = express();
app.use(express.json());
app.use(createExpressAuthMiddleware(auth));

app.all('/api/auth/*', createExpressAuthHandler(auth));
app.all('/api/auth', createExpressAuthHandler(auth));

app.get('/api/profile', requireExpressAuth(), (req: express.Request, res: express.Response) => {
  const seaReq = req as ExpressRequestLike;
  res.json({
    user: seaReq.seaAuth?.user ?? null,
    session: seaReq.seaAuth?.session ?? null,
  });
});

const port = Number(process.env['PORT'] ?? 4000);
app.listen(port, () => {
  console.log(`Sea Auth Express + Prisma + MySQL starter running at http://localhost:${port}`);
});
