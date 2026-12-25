-- Staged registration; disabled until the new Lounge BFF, exact Cloud routing,
-- existing-account registry and independent integration tests are reviewed.
-- No existing client, account, consent, access token or session is modified.
INSERT OR IGNORE INTO oauthClient (
  id, clientId, disabled, skipConsent, enableEndSession, subjectType, scopes,
  userId, createdAt, updatedAt, name, uri, icon, redirectUris,
  postLogoutRedirectUris, tokenEndpointAuthMethod, applicationType,
  grantTypes, responseTypes, requirePKCE, dpopBoundAccessTokens, referenceId
) VALUES (
  'diamondlounge-secure-first-party', 'd11ad08b6574ac9636e6fbe66fad5ba7abe349db68ff3399b7464fcefa1f92bf',
  1, 0, 0, 'public', '["openid","profile"]', NULL, datetime('now'), datetime('now'),
  'Diamond Lounge', 'https://diamond-lounge.pages.dev', 'https://diamondbot.pages.dev/diamond.gif',
  '["https://diamond-lounge.pages.dev/login.html?diamond_secure_callback=1","https://diamond-lounge.pages.dev/account-linking.html?diamond_link_callback=1"]',
  '[]', 'none', 'web', '["authorization_code"]', '["code"]', 1, 0, 'diamond-first-party-secure'
);
