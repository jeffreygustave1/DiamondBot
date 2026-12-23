import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';

const base = process.env.DIAMOND_BASE_URL || 'http://127.0.0.1:8787';
const appOrigin = process.env.DIAMOND_APP_ORIGIN || 'http://localhost:5173';
const cookiePath = process.env.DIAMOND_COOKIE_JAR || '/tmp/diamond-id-cookies.txt';
const expectedDiamondId = process.env.DIAMOND_USERNAME;
assert.ok(expectedDiamondId, 'DIAMOND_USERNAME is required');

function readCookies(path) {
  return readFileSync(path, 'utf8').split(/\r?\n/).flatMap((line) => {
    if (!line || line.startsWith('#') && !line.startsWith('#HttpOnly_')) return [];
    const normalized = line.startsWith('#HttpOnly_') ? line.slice('#HttpOnly_'.length) : line;
    const fields = normalized.split('\t');
    if (fields.length < 7) return [];
    return [`${fields[5]}=${fields[6]}`];
  }).join('; ');
}

const cookie = readCookies(cookiePath);
assert.ok(cookie.includes('better-auth'), 'DIAMOND ID session cookie is missing');
const headers = { cookie, origin: appOrigin, referer: `${appOrigin}/` };
const authPath = '/api/auth';
const discoveryResponse = await fetch(`${base}${authPath}/.well-known/openid-configuration`, { headers });
assert.equal(discoveryResponse.status, 200, 'OpenID discovery endpoint must respond');
const discovery = await discoveryResponse.json();
assert.ok(discovery.issuer?.endsWith('/api/auth'), 'Issuer must use the canonical auth base path');
assert.ok(discovery.scopes_supported.includes('openid'));
assert.ok(discovery.scopes_supported.includes('profile'));
assert.ok(!discovery.scopes_supported.includes('email'), 'Recovery email must not be exposed as a default sign-in scope');
assert.ok(discovery.token_endpoint_auth_methods_supported.includes('none'), 'Public PKCE clients must be advertised');
assert.ok(discovery.jwks_uri, 'OIDC issuer must publish signing keys');

for (const origin of [
  'https://diamondchat.pages.dev',
  'https://diamondsite.pages.dev',
  'https://diamond-lounge.pages.dev',
  'https://diamondlux.pages.dev',
]) {
  const preflight = await fetch(`${base}${authPath}/oauth2/userinfo`, {
    method: 'OPTIONS',
    headers: {
      origin,
      'access-control-request-method': 'GET',
      'access-control-request-headers': 'authorization',
    },
  });
  assert.ok([200, 204].includes(preflight.status), `OIDC UserInfo CORS preflight failed for ${origin}`);
  assert.equal(preflight.headers.get('access-control-allow-origin'), origin);
}

const firstPartyClients = [
  { name: 'DiamondChat', clientId: 'BHmD7n2Hj6lutrs6rDHs9p8TIQTmGWx3' },
  { name: 'DiamondSite', clientId: 'xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc' },
  { name: 'Diamond Lounge', clientId: '2zX1FarFbtg1dn5mgru4acm0cFGOSXvn' },
  { name: 'DiamondLux', clientId: 'QJABHzWBTzeyHTSd4aXgZ0uLcJXSNS3h' },
];
for (const firstParty of firstPartyClients) {
  const response = await fetch(`${base}${authPath}/oauth2/public-client?client_id=${encodeURIComponent(firstParty.clientId)}`, { headers });
  const payload = await response.json();
  assert.equal(response.status, 200, `${firstParty.name} must be registered as a public OIDC client: ${JSON.stringify(payload)}`);
  const client = payload.client || payload;
  assert.equal(client.name || client.client_name, firstParty.name);
  assert.ok((client.clientId || client.client_id) === firstParty.clientId, 'The public client record must match the registered client ID');
}
const clientId = firstPartyClients[1].clientId;
const redirectUri = 'https://diamondsite.pages.dev/?diamond_auth_callback=1';

const verifier = randomBytes(32).toString('base64url');
const challenge = createHash('sha256').update(verifier).digest('base64url');
const state = randomBytes(18).toString('base64url');
const nonce = randomBytes(18).toString('base64url');
const authorize = new URL(`${base}${authPath}/oauth2/authorize`);
for (const [key, value] of Object.entries({
  response_type: 'code',
  client_id: clientId,
  redirect_uri: redirectUri,
  scope: 'openid profile',
  state,
  nonce,
  code_challenge: challenge,
  code_challenge_method: 'S256',
})) authorize.searchParams.set(key, value);

const authorizationResponse = await fetch(authorize, { headers: { ...headers, accept: 'application/json' }, redirect: 'manual' });
let authorizationLocation = authorizationResponse.headers.get('location');
if (!authorizationLocation) {
  const authorizationBody = await authorizationResponse.clone().json().catch(() => null);
  authorizationLocation = authorizationBody?.url || authorizationBody?.data?.url || null;
}
assert.ok(authorizationLocation, `Authorize must provide the consent redirect. HTTP ${authorizationResponse.status}: ${(await authorizationResponse.clone().text()).slice(0, 1200)}`);
const consentUrl = new URL(authorizationLocation, base);
assert.equal(consentUrl.pathname, '/consent', 'A new public client must require explicit consent');

const consentInfoResponse = await fetch(`${base}/api/identity/consent-info${consentUrl.search}`, { headers });
assert.equal(consentInfoResponse.status, 200, 'Consent details must be verified server-side');
const consentInfo = await consentInfoResponse.json();
assert.equal(consentInfo.clientName, 'DiamondSite');
assert.deepEqual(new Set(consentInfo.scopes), new Set(['openid', 'profile']));

const params = consentUrl.searchParams;
const signedKeys = new Set(['sig', 'ba_param', ...params.getAll('ba_param')]);
const oauthQuery = new URLSearchParams([...params].filter(([key]) => signedKeys.has(key))).toString();
const consentResponse = await fetch(`${base}${authPath}/oauth2/consent`, {
  method: 'POST',
  headers: { ...headers, 'content-type': 'application/json' },
  body: JSON.stringify({ accept: true, oauth_query: oauthQuery }),
});
const consentBody = await consentResponse.json();
assert.equal(consentResponse.status, 200, `Consent failed: ${JSON.stringify(consentBody)}`);
assert.ok(consentBody.url, 'Consent must return the next authorization URL');
const callback = new URL(consentBody.url, base);
assert.equal(callback.origin, 'https://diamondsite.pages.dev');
assert.equal(callback.pathname, '/');
assert.equal(callback.searchParams.get('diamond_auth_callback'), '1');
assert.equal(callback.searchParams.get('state'), state, 'OAuth state must round-trip');
const code = callback.searchParams.get('code');
assert.ok(code, 'Authorization code must be returned');

const tokenResponse = await fetch(`${base}${authPath}/oauth2/token`, {
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: clientId,
    redirect_uri: redirectUri,
    code,
    code_verifier: verifier,
  }),
});
const tokens = await tokenResponse.json();
assert.equal(tokenResponse.status, 200, `PKCE token exchange failed: ${JSON.stringify(tokens)}`);
assert.ok(tokens.access_token && tokens.id_token, 'OIDC token response must include access and ID tokens');

const jwksPath = new URL(discovery.jwks_uri).pathname;
const jwksResponse = await fetch(`${base}${jwksPath}`);
assert.equal(jwksResponse.status, 200, 'Issuer JWKS endpoint must respond');
const jwks = await jwksResponse.json();
assert.ok(jwks.keys?.length > 0, 'Issuer must publish at least one signing key');
const idTokenHeader = JSON.parse(Buffer.from(tokens.id_token.split('.')[0], 'base64url').toString('utf8'));
assert.ok(jwks.keys.some((key) => key.kid === idTokenHeader.kid), 'ID token signing key must be present in JWKS');

const readinessResponse = await fetch(`${base}/api/ready`);
assert.equal(readinessResponse.status, 200, 'API readiness must verify the Identity schema, first-party clients and signing keys');
const readiness = await readinessResponse.json();
assert.equal(readiness.ready, true);
assert.equal(readiness.identity, 'ready');


const idClaims = JSON.parse(Buffer.from(tokens.id_token.split('.')[1], 'base64url').toString('utf8'));
assert.equal(idClaims.aud, clientId);
assert.equal(idClaims.nonce, nonce);
assert.equal(idClaims.preferred_username, expectedDiamondId);
assert.equal(idClaims['https://diamondbot.pages.dev/claims/diamond_id'], expectedDiamondId);

const userInfoResponse = await fetch(`${base}${authPath}/oauth2/userinfo`, {
  headers: { authorization: `Bearer ${tokens.access_token}` },
});
assert.equal(userInfoResponse.status, 200, 'UserInfo must accept the issued access token');
const userInfo = await userInfoResponse.json();
assert.ok(userInfo.sub);
assert.equal(userInfo.preferred_username, expectedDiamondId);
assert.equal(userInfo['https://diamondbot.pages.dev/claims/diamond_id'], expectedDiamondId);
assert.ok(!('email' in userInfo), 'Recovery email must remain private unless separately and explicitly requested');

const replayResponse = await fetch(`${base}${authPath}/oauth2/token`, {
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: clientId,
    redirect_uri: redirectUri,
    code,
    code_verifier: verifier,
  }),
});
assert.equal(replayResponse.status, 400, 'Authorization codes must be single-use');

console.log('DIAMOND ID OIDC discovery, PKCE, consent, ID token, UserInfo, recovery-email privacy and code-replay checks passed.');
