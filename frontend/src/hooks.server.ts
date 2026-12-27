import { PUBLIC_API_URL } from '$app/env/public';
import type { Handle } from '@sveltejs/kit/hooks';

export const handle: Handle = async ({ event, resolve }) => {
  const response = await resolve(event);
  let apiOrigin = 'http://localhost:8000';
  try {
    const parsed = new URL(PUBLIC_API_URL);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') apiOrigin = parsed.origin;
  } catch {
    // Keep the safe local default when deployment configuration is malformed.
  }

  const contentSecurityPolicy = response.headers.get('Content-Security-Policy');
  if (contentSecurityPolicy) {
    response.headers.set(
      'Content-Security-Policy',
      contentSecurityPolicy.replace(
        /connect-src ([^;]+)/,
        (_directive, sources: string) => `connect-src ${sources} ${apiOrigin}`
      )
    );
  }
  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('Referrer-Policy', 'no-referrer');
  response.headers.set('X-Frame-Options', 'DENY');
  return response;
};
