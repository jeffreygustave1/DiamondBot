import { FormEvent, useState } from 'react';
import { authClient } from '../lib/auth-client';

type Props = { onClose: () => void };
type Method = 'choose' | 'email' | 'diamond';

export function AuthDialog({ onClose }: Props) {
  const [method, setMethod] = useState<Method>('choose');
  const [mode, setMode] = useState<'sign-in' | 'sign-up'>(() => window.location.pathname === '/sign-in' ? 'sign-in' : 'sign-up');
  const [name, setName] = useState('');
  const [diamondId, setDiamondId] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  function changeMethod(next: Method) {
    setError('');
    setMethod(next);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    setBusy(true);
    try {
      if (method === 'diamond' && mode === 'sign-in') {
        const response = await fetch('/api/auth/sign-in/username', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          credentials: 'same-origin',
          body: JSON.stringify({ username: diamondId.trim(), password }),
        });
        const payload = await response.json().catch(() => ({})) as { message?: string; error?: string };
        if (!response.ok) {
          setError(payload.message || payload.error || 'We could not sign in with that DIAMOND ID.');
          return;
        }
        onClose();
        return;
      }

      const result = method === 'diamond'
        ? await authClient.signUp.email({
            name: name.trim(),
            email: email.trim(),
            password,
            username: diamondId.trim(),
            displayUsername: diamondId.trim(),
          })
        : mode === 'sign-up'
          ? await authClient.signUp.email({ name: name.trim(), email: email.trim(), password, username: diamondId.trim(), displayUsername: diamondId.trim() })
          : await authClient.signIn.email({ email: email.trim(), password });

      if (result.error) {
        setError(result.error.message || 'We could not complete that request.');
        return;
      }
      onClose();
    } catch {
      setError('The Diamond identity service could not be reached. Please try again.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <section className="auth-dialog" role="dialog" aria-modal="true" aria-labelledby="auth-title">
        <button className="auth-close" type="button" onClick={onClose} aria-label="Close">×</button>
        <img className="auth-diamond" src="/diamond.gif" alt="" />
        <div className="eyebrow">YOUR DIAMOND ACCOUNT</div>
        <h2 id="auth-title">{method === 'choose' ? 'Sign in, sign up' : mode === 'sign-up' ? 'Create your account' : 'Welcome back'}</h2>
        {method === 'choose' ? (
          <>
            <p>One DIAMOND ID for the Diamond ecosystem. Choose your sign-in method or create your account.</p>
            <div className="auth-switch" role="group" aria-label="Account action">
              <button type="button" aria-pressed={mode === 'sign-in'} onClick={() => { setError(''); setMode('sign-in'); }}>Sign in</button>
              <span aria-hidden="true"> · </span>
              <button type="button" aria-pressed={mode === 'sign-up'} onClick={() => { setError(''); setMode('sign-up'); }}>Sign up</button>
            </div>
            <div className="auth-provider-list">
              <button type="button" className="auth-provider auth-provider-diamond" onClick={() => changeMethod('diamond')}><span className="auth-provider-icon"><img src="/diamond.gif" alt="" /></span><span>Continue with DIAMOND ID</span><small>Full DIAMOND ID and password</small></button>
              <button type="button" className="auth-provider" onClick={() => changeMethod('email')}><span className="auth-provider-icon">✉</span><span>Continue with email</span><small>Email and password</small></button>
              <button type="button" className="auth-provider" disabled aria-disabled="true"><span className="auth-provider-icon google-mark">G</span><span>Continue with Google</span><small>Not configured</small></button>
              <button type="button" className="auth-provider" disabled aria-disabled="true"><span className="auth-provider-icon apple-mark">●</span><span>Continue with Apple</span><small>Not configured</small></button>
              <button type="button" className="auth-provider" disabled aria-disabled="true"><span className="auth-provider-icon" aria-hidden="true">☎</span><span>Continue with phone</span><small>Not configured</small></button>
            </div>
            <small className="auth-footnote">Your DIAMOND sign-in ID ends in @Diamond.com. It is not an external mailbox. Choose any recovery email.</small>
          </>
        ) : (
          <>
            <p>{method === 'diamond' ? (mode === 'sign-in' ? 'Enter your full DIAMOND ID, including @Diamond.com.' : 'Choose your DIAMOND username. Your recovery email can use any domain.') : mode === 'sign-up' ? 'Choose your DIAMOND ID and add any valid recovery email. Your ID is not an email address.' : 'Sign in with your recovery email. It does not need to be Gmail or iCloud.'}</p>
            <form onSubmit={submit}>
              {mode === 'sign-up' && <label>Your name<input autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} placeholder="Your display name" /></label>}
              {(method === 'diamond' || mode === 'sign-up') ? (
                <label>DIAMOND ID<input autoComplete="username" value={diamondId} onChange={(e) => setDiamondId(e.target.value)} required minLength={3} maxLength={mode === 'sign-in' ? 44 : 32} pattern={mode === 'sign-in' ? "[A-Za-z0-9._\\-]{3,32}@[Dd][Ii][Aa][Mm][Oo][Nn][Dd]\\.[Cc][Oo][Mm]" : "[A-Za-z0-9._\\-]+"} title={mode === 'sign-in' ? "Enter your full ID, for example name@Diamond.com." : "Use 3–32 letters, numbers, dots, underscores, or hyphens."} placeholder={mode === 'sign-in' ? 'name@Diamond.com' : 'Choose your DIAMOND ID'} /></label>
              ) : null}
              {(method === 'email' || mode === 'sign-up') && (
                <label>{mode === 'sign-up' ? 'Recovery email' : 'Email address'}<input type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required placeholder={method === 'diamond' ? 'you@example.com' : 'you@example.com'} /></label>
              )}
              <label>Password<input type="password" autoComplete={mode === 'sign-up' ? 'new-password' : 'current-password'} value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} maxLength={128} placeholder="At least 12 characters" /></label>
              {error && <div className="auth-error" role="alert">{error}</div>}
              <button className="primary-button auth-submit" type="submit" disabled={busy}>{busy ? 'Please wait…' : mode === 'sign-up' ? 'Create account' : 'Sign in'} <span>→</span></button>
            </form>
            <div className="auth-switch">{mode === 'sign-up' ? 'Already have an account?' : 'New here?'} <button type="button" onClick={() => { setError(''); setMode(mode === 'sign-up' ? 'sign-in' : 'sign-up'); }}>{mode === 'sign-up' ? 'Sign in' : 'Create an account'}</button></div>
            <div className="auth-switch"><button type="button" onClick={() => changeMethod('choose')}>← All sign-in options</button></div>
          </>
        )}
      </section>
    </div>
  );
}
