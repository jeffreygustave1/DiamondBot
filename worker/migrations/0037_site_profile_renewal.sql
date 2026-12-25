-- Add explicit renewal permission only to the dedicated previously reviewed
-- profile client. Existing issued grants and all other clients are unchanged.
-- Issuer's provider and refresh wrapper remain disabled until coordinated flag.
UPDATE oauthClient
 SET scopes='["openid","profile","profile_photo:write","offline_access"]',
     grantTypes='["authorization_code","refresh_token"]',updatedAt=datetime('now')
 WHERE id='diamondsite-profile-photo'
   AND clientId='AgB4VQm1xL3k9C0fN6wR2vP7dY5sH8zU'
   AND scopes='["openid","profile","profile_photo:write"]'
   AND grantTypes='["authorization_code"]'
   AND redirectUris='["https://diamondsite.pages.dev/api/profile-photo/callback?diamond_auth_callback=1"]'
   AND requirePKCE=1 AND skipConsent=0 AND tokenEndpointAuthMethod='none';
