# DIAMOND ID: shared identity architecture

## Product contract

DIAMOND ID is a first-class account identifier, not an email alias.

- A member chooses a unique DIAMOND ID (username) and password. The server rejects new account creation if the DIAMOND ID is missing or invalid, including email-based sign-up.
- The ID is a username, not an email address. It has no @diamond.com requirement.
- A recovery email is stored separately by the identity service.
- The recovery email is not shared with relying-party apps by default.
- The current OIDC grants expose only openid profile; they do not expose the email scope.
- The OIDC identity includes the standard preferred_username claim and the DIAMOND claim https://diamondbot.pages.dev/claims/diamond_id.

## Canonical issuer

Current issuer URL:

https://diamondbot.pages.dev/api/auth

The issuer is hosted by the DiamondBot API Worker and proxied through the DiamondBot Pages application. When a first-party Diamond domain is available, the issuer can be moved behind a dedicated identity hostname with an issuer migration plan.

## Protocol and security

- OpenID Connect over OAuth 2.1-compatible authorization code flow.
- Public first-party clients use PKCE with S256 and token_endpoint_auth_method=none.
- Authorization requests include state and nonce.
- Authorization codes are single-use.
- ID tokens are signed using the Better Auth JWT/JWKS integration.
- Each client has exact registered redirect URIs.
- The consent page verifies the signed authorization request server-side.
- First-party clients request only openid profile by default.
- Recovery email and password are never sent to the relying-party sites.

## First-party applications

| App | OIDC client ID | Callback |
|---|---|---|
| DiamondChat | BHmD7n2Hj6lutrs6rDHs9p8TIQTmGWx3 | https://diamondchat.pages.dev/?diamond_auth_callback=1 |
| DiamondSite | xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc | https://diamondsite.pages.dev/?diamond_auth_callback=1 |
| Diamond Lounge | 2zX1FarFbtg1dn5mgru4acm0cFGOSXvn | https://diamond-lounge.pages.dev/login.html?diamond_auth_callback=1 |
| DiamondLux | QJABHzWBTzeyHTSd4aXgZ0uLcJXSNS3h | https://diamondlux.pages.dev/?diamond_auth_callback=1 |

These are public client identifiers, not secrets. Client secrets are not shipped to browsers.

## Shared client SDK

public/diamond-identity.js is the common browser SDK hosted by DiamondBot. First-party apps load the same script and supply their own registered client ID. It handles PKCE, state, nonce, ID-token signature verification against the issuer JWKS, UserInfo validation, and the app's callback return path.

The SDK stores only the minimal identity profile in sessionStorage. It does not persist access tokens in localStorage. Apps may request an app-specific server session or a Firebase custom-token bridge after the issuer has validated the access token.

## Application session bridges

- **DiamondChat:** the Pages Function validates the issuer access token through UserInfo, links the stable OIDC subject to a local DiamondChat account, and creates a secure local session. Existing email accounts can be linked while signed in. The recovery email is not copied into DiamondChat.
- **Diamond Lounge:** the premium Worker bridge source validates the issuer access token and mints a Firebase custom token using the existing Firebase service-account secret. The Firebase UID is deterministically derived from the OIDC subject, so the same DIAMOND ID resolves to the same Firebase account across devices. The custom Firebase claims include diamondId and identityProvider=diamond, not the recovery email. Its isolated RSA-signature test passes, and the production Worker is deployed through the DiamondBot shared deployment workflow. The live endpoint smoke test confirms strict origin checks and rejection of invalid issuer tokens.
- **DiamondSite:** the shared OIDC client and profile entry point are deployed for browser identity and profile personalization. A server-backed account session can be added when DiamondSite adds account-owned data.
- **DiamondLux:** the shared OIDC client and profile entry point are deployed for browser identity and future order/profile personalization. Checkout can continue to request a separate billing email when needed; the recovery email is not automatically disclosed.

## Future DIAMOND phone

The identity service is designed around standard OIDC rather than a one-off web login, so native DIAMOND phone software can become another relying party.

Recommended phone path:
1. Native Authorization Code + PKCE using the system browser.
2. Store refresh credentials only in iOS Keychain or Android Keystore after refresh-token support is enabled.
3. Use device biometrics to unlock the local credential, not as a replacement for the DIAMOND ID.
4. Add a device registry and revocation screen so members can see and remove trusted phones.
5. Add OAuth Device Authorization for pairing a device that cannot conveniently open a browser.
6. Add device attestation and recovery protections before using DIAMOND ID as a system-wide phone identity.

## Verification and rollout gates

The repository's local integration test covers:
- OIDC discovery and JWKS publication.
- Public first-party client registration.
- PKCE authorization-code flow.
- Signed consent request validation.
- ID token audience and nonce.
- UserInfo and the standard DIAMOND ID claim.
- Recovery-email privacy (no email claim in the default profile).
- Authorization-code replay rejection.

Production database migration must succeed before the issuer is enabled on the live API. As verified on 2026-12-23, the production `/api/health` endpoint responds, but OIDC discovery and JWKS requests return HTTP 500. The live D1 inventory is missing the `jwks` and `oauthClient` tables, and the scheduled production migration failed with Cloudflare D1 free-tier daily row-read limit error 7500. The API deployment workflow is now manual-only and requires both `DEPLOY` and `MIGRATE` confirmations; no push or schedule can mutate the live identity database. A new `/api/ready` endpoint verifies the full auth schema, all four registered first-party clients and at least one signing key, and the production workflow requires it to pass before OIDC discovery/JWKS verification. The local full OIDC integration test continues to cover PKCE, consent, ID token, UserInfo, preferred_username, recovery-email privacy and code-replay checks. The Diamond Lounge bridge remains separately deployed. Do not mark production identity as live until the production migration and post-deploy readiness/discovery/JWKS checks succeed.
