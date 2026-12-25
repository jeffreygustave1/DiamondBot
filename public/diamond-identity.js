(() => {
  'use strict';

  const script = document.currentScript;
  if (!script || script.dataset.diamondIdentityLoaded === 'true') return;
  script.dataset.diamondIdentityLoaded = 'true';

  const issuer = 'https://diamondcloud.pages.dev/identity';
  const claimName = 'https://diamondbot.pages.dev/claims/diamond_id';
  const clientId = script.dataset.clientId || '';
  const buttonId = script.dataset.buttonId || 'diamondIdButton';
  const statusId = script.dataset.statusId || 'diamondIdStatus';
  const callbackMarker = script.dataset.callbackMarker || 'diamond_auth_callback';
  const callbackValue = script.dataset.callbackValue || '1';
  const redirectUri = script.dataset.redirectUri || `${location.origin}/?diamond_auth_callback=1`;
  const identityKey = 'diamond.identity.v1';
  const pendingKey = 'diamond.identity.pending.v1';
  let accessTokenMemory = null;
  let identityMemory = null;

  const button = document.getElementById(buttonId);
  const status = document.getElementById(statusId);
  const setStatus = (message, isError = false) => {
    if (!status) return;
    status.textContent = message || '';
    status.dataset.state = isError ? 'error' : 'normal';
  };
  const base64url = (bytes) => {
    let binary = '';
    for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  };
  const decodeBase64url = (value) => {
    const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
    return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
  };
  const randomValue = (length = 32) => {
    const bytes = crypto.getRandomValues(new Uint8Array(length));
    return base64url(bytes);
  };
  const readIdentity = () => {
    if (identityMemory) return identityMemory;
    try {
      const saved = JSON.parse(sessionStorage.getItem(identityKey) || 'null');
      if (saved && saved.expiresAt > Date.now() && saved.diamondId) {
        identityMemory = saved;
        return saved;
      }
      sessionStorage.removeItem(identityKey);
    } catch {}
    return null;
  };
  const updateButton = () => {
    if (!button) return;
    const identity = readIdentity();
    button.textContent = identity ? `@${identity.diamondId}` : 'Continue with DIAMOND';
    button.setAttribute('aria-label', identity ? `Signed in with DIAMOND ID ${identity.diamondId}` : 'Continue with DIAMOND');
    button.dataset.signedIn = identity ? 'true' : 'false';
  };

  async function signIn(options = {}) {
    if (!clientId) {
      setStatus('DIAMOND ID is not configured for this app yet.', true);
      return;
    }
    const verifier = randomValue(48);
    const challenge = base64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
    const state = randomValue(24);
    const nonce = randomValue(24);
    sessionStorage.setItem(pendingKey, JSON.stringify({ verifier, challenge, state, nonce, redirectUri, returnUrl: location.href, createdAt: Date.now() }));
    const url = new URL(`${issuer}/authorize`);
    url.search = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: redirectUri,
      scope: 'openid profile',
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    }).toString();
    if(options?.create === true) url.searchParams.set('cloud_signup','1');
    location.assign(url.href);
  }

  async function verifyIdToken(token, expectedNonce) {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) throw new Error('The DIAMOND identity token is malformed.');
    const header = JSON.parse(new TextDecoder().decode(decodeBase64url(parts[0])));
    const claims = JSON.parse(new TextDecoder().decode(decodeBase64url(parts[1])));
    if (header.alg !== 'EdDSA' && header.alg !== 'RS256' && header.alg !== 'ES256' && header.alg !== 'PS256') {
      throw new Error('The DIAMOND issuer used an unsupported signing algorithm.');
    }
    const [discoveryResponse,jwksResponse] = await Promise.all([
      fetch(`${issuer}/metadata`, {cache:'no-store'}),
      fetch(`${issuer}/keys`, {cache:'no-store'})
    ]);
    if (!discoveryResponse.ok) throw new Error('Could not load DIAMOND identity discovery metadata.');
    const discovery = await discoveryResponse.json();
    if (!jwksResponse.ok) throw new Error('Could not load DIAMOND signing keys.');
    const jwks = await jwksResponse.json();
    const jwk = jwks.keys?.find((key) => key.kid === header.kid && (!key.alg || key.alg === header.alg));
    if (!jwk) throw new Error('The DIAMOND signing key was not found.');
    let importAlgorithm;
    let verifyAlgorithm;
    if (header.alg === 'EdDSA') {
      importAlgorithm = { name: 'Ed25519' };
      verifyAlgorithm = { name: 'Ed25519' };
    } else if (header.alg === 'RS256') {
      importAlgorithm = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
      verifyAlgorithm = { name: 'RSASSA-PKCS1-v1_5' };
    } else if (header.alg === 'ES256') {
      importAlgorithm = { name: 'ECDSA', namedCurve: 'P-256' };
      verifyAlgorithm = { name: 'ECDSA', hash: 'SHA-256' };
    } else {
      importAlgorithm = { name: 'RSA-PSS', hash: 'SHA-256' };
      verifyAlgorithm = { name: 'RSA-PSS', saltLength: 32 };
    }
    const publicKey = await crypto.subtle.importKey('jwk', jwk, importAlgorithm, false, ['verify']);
    const signedBytes = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const valid = await crypto.subtle.verify(verifyAlgorithm, publicKey, decodeBase64url(parts[2]), signedBytes);
    if (!valid) throw new Error('The DIAMOND identity token signature is invalid.');
    const now = Math.floor(Date.now() / 1000);
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (claims.iss !== discovery.issuer || !audiences.includes(clientId) || claims.exp <= now || claims.iat > now + 60 || claims.nonce !== expectedNonce) {
      throw new Error('The DIAMOND identity token could not be validated.');
    }
    return claims;
  }

  async function completeSignIn() {
    const url = new URL(location.href);
    if (url.searchParams.get(callbackMarker) !== callbackValue) return;
    const error = url.searchParams.get('error');
    if (error) {
      setStatus(url.searchParams.get('error_description') || 'DIAMOND sign-in was not completed.', true);
      return;
    }
    const code = url.searchParams.get('code');
    const returnedState = url.searchParams.get('state');
    let pending;
    try { pending = JSON.parse(sessionStorage.getItem(pendingKey) || 'null'); } catch {}
    if (!code || !pending || pending.state !== returnedState || pending.redirectUri !== redirectUri || Date.now() - pending.createdAt > 10 * 60 * 1000) {
      setStatus('This DIAMOND sign-in request expired or could not be verified. Please try again.', true);
      return;
    }
    setStatus('Verifying your DIAMOND ID…');
    const tokenResponse = await fetch(`${issuer}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        redirect_uri: redirectUri,
        code,
        code_verifier: pending.verifier,
      }),
      cache: 'no-store',
    });
    const tokens = await tokenResponse.json();
    if (!tokenResponse.ok || !tokens.access_token || !tokens.id_token) throw new Error(tokens.error_description || 'DIAMOND could not complete the sign-in.');
    const idClaims = await verifyIdToken(tokens.id_token, pending.nonce);
    let firebaseCustomToken = null;
    const firebaseBridgeUrl = script.dataset.firebaseBridgeUrl || '';
    if (firebaseBridgeUrl) {
      const bridgeResponse = await fetch(firebaseBridgeUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ accessToken: tokens.access_token }),
        credentials: 'omit',
        cache: 'no-store',
      });
      const bridgeResult = await bridgeResponse.json();
      if (!bridgeResponse.ok || !bridgeResult.customToken) throw new Error(bridgeResult.error || 'The DIAMOND-to-Firebase bridge could not complete sign-in.');
      firebaseCustomToken = bridgeResult.customToken;
    }
    const sessionEndpoint = script.dataset.sessionEndpoint || '';
    if (sessionEndpoint) {
      const sessionResponse = await fetch(sessionEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ accessToken: tokens.access_token }),
        credentials: 'same-origin',
        cache: 'no-store',
      });
      const sessionResult = await sessionResponse.json();
      if (!sessionResponse.ok) throw new Error(sessionResult.error || 'The app could not create your DIAMOND session.');
    }
    const userInfoResponse = await fetch(`${issuer}/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
      cache: 'no-store',
    });
    const userInfo = await userInfoResponse.json();
    if (!userInfoResponse.ok || userInfo.sub !== idClaims.sub) throw new Error('DIAMOND could not verify the account profile.');
    const diamondId = userInfo.preferred_username || userInfo[claimName] || idClaims.preferred_username || idClaims[claimName];
    if (!diamondId) throw new Error('This account does not have a DIAMOND ID yet.');
    const identity = {
      sub: userInfo.sub,
      diamondId,
      name: userInfo.name || diamondId,
      picture: userInfo.picture || '',
      expiresAt: Date.now() + Math.max(60, Number(tokens.expires_in) || 600) * 1000,
    };
    identityMemory = identity;
    accessTokenMemory = tokens.access_token;
    sessionStorage.setItem(identityKey, JSON.stringify(identity));
    sessionStorage.removeItem(pendingKey);
    const returnUrl = new URL(pending.returnUrl || location.origin + '/', location.origin);
    if (returnUrl.origin === location.origin) {
      history.replaceState(history.state, '', returnUrl.pathname + returnUrl.search + returnUrl.hash);
    } else {
      url.searchParams.delete(callbackMarker);
      url.searchParams.delete('code');
      url.searchParams.delete('state');
      url.searchParams.delete('iss');
      history.replaceState(history.state, '', url.pathname + url.search + url.hash);
    }
    updateButton();
    setStatus(`Connected as @${diamondId}`);
    const authEventDetail = { ...identity, firebaseCustomToken };
    window.__diamondIdentityLastAuthEvent = authEventDetail;
    window.dispatchEvent(new CustomEvent('diamond:authenticated', { detail: authEventDetail }));
  }

  function signOut() {
    identityMemory = null;
    accessTokenMemory = null;
    sessionStorage.removeItem(identityKey);
    sessionStorage.removeItem(pendingKey);
    updateButton();
    setStatus('Signed out of this app. Your DIAMOND account remains active.');
    window.dispatchEvent(new CustomEvent('diamond:signedout'));
  }

  window.DiamondIdentity = {
    signIn,
    signOut,
    getIdentity: readIdentity,
    getAccessToken: () => accessTokenMemory,
    isSignedIn: () => Boolean(readIdentity()),
  };

  if (button) button.addEventListener('click', () => {
    if (readIdentity()) {
      window.dispatchEvent(new CustomEvent('diamond:identity-clicked', { detail: { ...readIdentity() } }));
      return;
    }
    signIn().catch((error) => setStatus(error instanceof Error ? error.message : 'DIAMOND sign-in failed.', true));
  });

  updateButton();
  completeSignIn().catch((error) => setStatus(error instanceof Error ? error.message : 'DIAMOND sign-in failed.', true));
})();
