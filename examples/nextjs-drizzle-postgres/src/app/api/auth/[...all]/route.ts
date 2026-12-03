import { createNextRouteHandler } from '@sea-auth/nextjs';
import { auth } from '@/lib/auth';

export const { GET, POST, PUT, PATCH, DELETE } = createNextRouteHandler(auth);
