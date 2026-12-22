import { createAuthClient } from 'better-auth/react';

export const authClient = createAuthClient({
  // In development Vite proxies /api to the local Worker; production uses the same origin.
  baseURL: window.location.origin,
});
