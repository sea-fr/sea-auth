import { requireServerSession } from '@sea-auth/nextjs';
import { headers } from 'next/headers';
import { redirect } from 'next/navigation';
import { auth } from '@/lib/auth';

export default async function DashboardPage() {
  await auth.init();

  const { user, session } = await requireServerSession(auth, headers, {
    redirectTo: '/login',
    redirect,
  });

  return (
    <main style={{ padding: '2rem', fontFamily: 'system-ui, sans-serif' }}>
      <h1>Welcome back, {user.name ?? user.email}</h1>
      <p>Verified Session ID: {session.id}</p>
      <p>Expires: {session.expiresAt.toISOString()}</p>
    </main>
  );
}
