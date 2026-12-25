import { useEffect, useState } from 'react';
import { authClient } from '../lib/auth-client';

type ConsentInfo = {
  clientName: string;
  clientWebsite: string | null;
  destination: string;
  scopes: string[];
};

const scopeLabels: Record<string, string> = {
  openid: 'Confirm your DIAMOND account identity',
  profile: 'Share your display name and profile picture',
};

export function OAuthConsentPage({ cloudContinuation = false }: {cloudContinuation?: boolean} = {}) {
  const [info, setInfo] = useState<ConsentInfo | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/identity/consent-info${window.location.search}`, {
      credentials: 'same-origin',
      cache: 'no-store',
    }).then(async (response) => {
      if (response.status === 401) {
        window.location.replace(`/sign-in${window.location.search}`);
        return null;
      }
      const data = await response.json() as ConsentInfo & { error?: string };
      if (!response.ok) throw new Error(data.error || 'This sign-in request could not be verified.');
      return data;
    }).then((data) => {
      if (!cancelled && data) setInfo(data);
    }).catch((cause: unknown) => {
      if (!cancelled) setError(cause instanceof Error ? cause.message : 'Could not load the authorization request.');
    });
    return () => { cancelled = true; };
  }, []);

  async function decide(accept: boolean) {
    setBusy(true);
    setError('');
    try {
      if (!cloudContinuation) {
        const result = await authClient.oauth2.consent({ accept });
        if (result.error) setError(result.error.message || 'The authorization decision could not be completed.');
      } else {
        const params = new URLSearchParams(window.location.search);
        const signedKeys = new Set(['sig', 'ba_param', ...params.getAll('ba_param')]);
        const oauth_query = new URLSearchParams([...params].filter(([k]) => signedKeys.has(k))).toString();
        const response = await fetch('/api/auth/oauth2/consent', { method: 'POST', credentials: 'same-origin', headers: {'content-type':'application/json'}, body: JSON.stringify({accept, oauth_query}) });
        const payload = await response.json() as {url?:string,error?:string};
        if (!response.ok || !payload.url) throw new Error(payload.error || 'This consent request could not be completed.');
        const destination = new URL(payload.url);
        const expected = new URL(params.get('redirect_uri') || '');
        // Provider must validate its signed registered redirect; browser also
        // verifies origin/path and fixed registered callback query parameters.
        if (destination.protocol !== 'https:' || destination.origin !== expected.origin || destination.pathname !== expected.pathname || expected.hash || destination.hash || destination.username || destination.password || [...expected.searchParams].some(([k,v])=>destination.searchParams.get(k)!==v) || destination.searchParams.get('state')!==params.get('state')) throw new Error('The authorization destination could not be verified.');
        window.location.assign(destination.href);
      }
    } catch {
      setError('The DIAMOND identity service could not be reached. Please try again.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="oauth-consent-page">
      <section className="oauth-consent-card" aria-labelledby="oauth-consent-title">
        <img className="oauth-consent-diamond" src="/diamond.gif" alt="" />
        <div className="eyebrow">DIAMOND IDENTITY</div>
        <h1 id="oauth-consent-title">Connect your DIAMOND ID</h1>
        <p className="oauth-consent-intro">Review what this application is asking to access before you continue.</p>
        {error && <div className="auth-error" role="alert">{error}</div>}
        {!info && !error ? <p>Verifying this request…</p> : null}
        {info && (
          <>
            <div className="oauth-client-summary">
              <span className="oauth-client-kicker">APPLICATION</span>
              <strong>{info.clientName}</strong>
              <span>Redirect destination: {info.destination}</span>
            </div>
            <div className="oauth-scope-list">
              <span className="oauth-client-kicker">REQUESTED ACCESS</span>
              {info.scopes.map((scope) => (
                <div className="oauth-scope-item" key={scope}>
                  <span aria-hidden="true">✓</span>
                  <span>{scopeLabels[scope] || scope}</span>
                </div>
              ))}
            </div>
            <p className="oauth-consent-privacy">Your recovery email and DIAMOND password are not shared with this application.</p>
            <div className="oauth-consent-actions">
              <button type="button" className="primary-button" disabled={busy} onClick={() => void decide(true)}>
                {busy ? 'Please wait…' : 'Approve and continue'}
              </button>
              <button type="button" className="oauth-deny-button" disabled={busy} onClick={() => void decide(false)}>
                Deny
              </button>
            </div>
          </>
        )}
      </section>
    </main>
  );
}
