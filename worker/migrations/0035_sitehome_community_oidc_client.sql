-- First-party owned DiamondSite Global community. Public IPv4-pinned exact HTTPS proof reviewed 2026-12-25.
-- Create only this new public PKCE client, disabled until exact Cloud gateway and app binding are verified.
INSERT INTO oauthClient (
 id,clientId,disabled,skipConsent,enableEndSession,subjectType,scopes,userId,createdAt,updatedAt,name,uri,icon,redirectUris,
 postLogoutRedirectUris,tokenEndpointAuthMethod,applicationType,grantTypes,responseTypes,requirePKCE,dpopBoundAccessTokens,referenceId
) VALUES (
 'diamondsite-community-first-party','b809eca62a276f0850e34a2a4c6c5047d7f950503f27b7014167b9dcd6f9adc5',1,0,0,'public','["openid","profile"]',NULL,datetime('now'),datetime('now'),
 'DiamondSite Global Community','https://diamondsite.pages.dev','https://diamondsite.pages.dev/assets/diamondsite-tab.gif',
 '["https://diamondsite.pages.dev/api/community-auth/callback?diamond_auth_callback=1"]','[]','none','web',
 '["authorization_code"]','["code"]',1,0,'diamond-first-party-community'
);
