-- Pre-register the four first-party Diamond relying-party clients.
-- These are public clients: they use authorization code + PKCE and never ship a client secret.

INSERT OR IGNORE INTO oauthClient (
  id, clientId, disabled, skipConsent, enableEndSession, subjectType, scopes,
  userId, createdAt, updatedAt, name, uri, icon, redirectUris,
  postLogoutRedirectUris, tokenEndpointAuthMethod, applicationType,
  grantTypes, responseTypes, requirePKCE, dpopBoundAccessTokens, referenceId
) VALUES (
  'diamondchat-first-party', 'BHmD7n2Hj6lutrs6rDHs9p8TIQTmGWx3', 0, 0, 1, 'public',
  '["openid","profile"]', NULL, datetime('now'), datetime('now'),
  'DiamondChat', 'https://diamondchat.pages.dev', 'https://diamondbot.pages.dev/diamond.gif',
  '["https://diamondchat.pages.dev/?diamond_auth_callback=1"]',
  '["https://diamondchat.pages.dev/?diamond_auth_logout=1"]',
  'none', 'web', '["authorization_code"]', '["code"]', 1, 0, 'diamond-first-party'
);

INSERT OR IGNORE INTO oauthClient (
  id, clientId, disabled, skipConsent, enableEndSession, subjectType, scopes,
  userId, createdAt, updatedAt, name, uri, icon, redirectUris,
  postLogoutRedirectUris, tokenEndpointAuthMethod, applicationType,
  grantTypes, responseTypes, requirePKCE, dpopBoundAccessTokens, referenceId
) VALUES (
  'diamondsite-first-party', 'xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc', 0, 0, 1, 'public',
  '["openid","profile"]', NULL, datetime('now'), datetime('now'),
  'DiamondSite', 'https://diamondsite.pages.dev', 'https://diamondbot.pages.dev/diamond.gif',
  '["https://diamondsite.pages.dev/?diamond_auth_callback=1"]',
  '["https://diamondsite.pages.dev/?diamond_auth_logout=1"]',
  'none', 'web', '["authorization_code"]', '["code"]', 1, 0, 'diamond-first-party'
);

INSERT OR IGNORE INTO oauthClient (
  id, clientId, disabled, skipConsent, enableEndSession, subjectType, scopes,
  userId, createdAt, updatedAt, name, uri, icon, redirectUris,
  postLogoutRedirectUris, tokenEndpointAuthMethod, applicationType,
  grantTypes, responseTypes, requirePKCE, dpopBoundAccessTokens, referenceId
) VALUES (
  'diamondlounge-first-party', '2zX1FarFbtg1dn5mgru4acm0cFGOSXvn', 0, 0, 1, 'public',
  '["openid","profile"]', NULL, datetime('now'), datetime('now'),
  'Diamond Lounge', 'https://diamond-lounge.pages.dev', 'https://diamondbot.pages.dev/diamond.gif',
  '["https://diamond-lounge.pages.dev/login.html?diamond_auth_callback=1"]',
  '["https://diamond-lounge.pages.dev/?diamond_auth_logout=1"]',
  'none', 'web', '["authorization_code"]', '["code"]', 1, 0, 'diamond-first-party'
);

INSERT OR IGNORE INTO oauthClient (
  id, clientId, disabled, skipConsent, enableEndSession, subjectType, scopes,
  userId, createdAt, updatedAt, name, uri, icon, redirectUris,
  postLogoutRedirectUris, tokenEndpointAuthMethod, applicationType,
  grantTypes, responseTypes, requirePKCE, dpopBoundAccessTokens, referenceId
) VALUES (
  'diamondlux-first-party', 'QJABHzWBTzeyHTSd4aXgZ0uLcJXSNS3h', 0, 0, 1, 'public',
  '["openid","profile"]', NULL, datetime('now'), datetime('now'),
  'DiamondLux', 'https://diamondlux.pages.dev', 'https://diamondbot.pages.dev/diamond.gif',
  '["https://diamondlux.pages.dev/?diamond_auth_callback=1"]',
  '["https://diamondlux.pages.dev/?diamond_auth_logout=1"]',
  'none', 'web', '["authorization_code"]', '["code"]', 1, 0, 'diamond-first-party'
);
