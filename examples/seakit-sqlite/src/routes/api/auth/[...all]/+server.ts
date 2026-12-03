import { createSeaAuthEndpoint } from '@sea-auth/seakit';
import { auth } from '$lib/server/auth';

export const { GET, POST, PUT, PATCH, DELETE, OPTIONS } = createSeaAuthEndpoint(auth);
