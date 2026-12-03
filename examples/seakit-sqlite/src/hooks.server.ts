import type { Handle } from '@sea/kit';
import { sequence } from '@sea/kit';
import { createSeaAuthHandle, requireSession } from '@sea-auth/seakit';
import { auth } from '$lib/server/auth';

await auth.init();

const seaAuthHandle = createSeaAuthHandle(auth);

export const handle: Handle = sequence(seaAuthHandle, async ({ event, resolve }) => {
  if (event.url.pathname.startsWith('/dashboard')) {
    requireSession(event, { redirectTo: '/login' });
  }
  return resolve(event);
});
