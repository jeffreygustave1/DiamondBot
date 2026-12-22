import { createAuthClient } from 'better-auth/react';
import { usernameClient } from 'better-auth/client/plugins';

export const authClient = createAuthClient({
  // In development Vite proxies /api to the local Worker; production uses the same origin.
  baseURL: window.location.origin,
  plugins: [usernameClient()],
});
