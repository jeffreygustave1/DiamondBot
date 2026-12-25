-- Dedicated public PKCE client, not the ordinary identity or community client.
-- Staged disabled. Scope is advertised only while the reviewed issuer flag is enabled.
INSERT OR IGNORE INTO oauthClient (
  id,clientId,disabled,skipConsent,enableEndSession,subjectType,scopes,userId,
  createdAt,updatedAt,name,uri,redirectUris,tokenEndpointAuthMethod,applicationType,
  grantTypes,responseTypes,requirePKCE,dpopBoundAccessTokens,referenceId
) VALUES (
 'diamondsite-profile-photo','AgB4VQm1xL3k9C0fN6wR2vP7dY5sH8zU',1,0,0,'public',
 '["openid","profile","profile_photo:write"]',NULL,datetime('now'),datetime('now'),
 'DiamondSite profile picture','https://diamondsite.pages.dev',
 '["https://diamondsite.pages.dev/api/profile-photo/callback?diamond_auth_callback=1"]',
 'none','web','["authorization_code"]','["code"]',1,0,'diamond-profile-photo'
);
